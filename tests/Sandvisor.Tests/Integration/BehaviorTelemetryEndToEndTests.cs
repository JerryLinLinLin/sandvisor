using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.App.Services;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Services;
using Sandvisor.GuestAgent.WinFsp;
using Sandvisor.Matcher.Matching;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

/// <summary>
/// Full real-payload end-to-end integration test exercising the complete Behavior Inspector pipeline:
/// real test payload execution via <see cref="GuestControlServer"/> (real <c>explorer.exe</c> parent
/// process spoofing, real grandchild process spawn, real file creation/modification/deletion, real
/// temporary HKCU registry write + cleanup, real loopback TCP beacon), live single-process
/// <c>MiniDumpWriteDump</c> + chunked <c>ReadFile</c> streaming back to host, offline directory +
/// binary Windows Registry hive diffing via <see cref="VhdxOfflineDiffer"/>, and safe host
/// <c>.zip</c> artifact extraction + SHA-256 verification via <see cref="SandboxTelemetryCoordinator"/>.
/// </summary>
public sealed partial class BehaviorTelemetryEndToEndTests
{
    private const uint KeyAllAccess = 0x000F003Fu;
    private const uint RegProcessAppKey = 0x00000001u;
    private const uint RegSz = 1u;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public nint Reserved1;
        public nint PebBaseAddress;
        public nint Reserved2_0;
        public nint Reserved2_1;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

    [LibraryImport("ntdll.dll")]
    private static partial int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        ref ProcessBasicInformation processInformation,
        int processInformationLength,
        out int returnLength);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegLoadAppKeyW(
        string lpFile,
        out nint phkResult,
        uint samDesired,
        uint dwOptions,
        uint reserved);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegCreateKeyExW(
        nint hKey,
        string lpSubKey,
        uint reserved,
        string? lpClass,
        uint dwOptions,
        uint samDesired,
        nint lpSecurityAttributes,
        out nint phkResult,
        out uint lpdwDisposition);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegSetValueExW(
        nint hKey,
        string? lpValueName,
        uint reserved,
        uint dwType,
        byte[] lpData,
        uint cbData);

    [LibraryImport("advapi32.dll")]
    private static partial int RegCloseKey(nint hKey);

    [Fact]
    public async Task RealTestPayloadExercisesExplorerParentMemoryDumpTelemetryOfflineDiffAndArtifactZipEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorRealPayloadE2E_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        // Simulate baseline (Template) and post-execution (Active Sandbox) Windows disk roots.
        string templateRoot = Path.Combine(workspace, "template-root");
        string activeRoot = Path.Combine(workspace, "active-root");
        string activeUserDownloads = Path.Combine(activeRoot, "Users", "admin", "Downloads");
        string templateUserDownloads = Path.Combine(templateRoot, "Users", "admin", "Downloads");
        string activeAppData = Path.Combine(activeRoot, "Users", "admin", "AppData", "Local", "PayloadDrop");
        string templateAppData = Path.Combine(templateRoot, "Users", "admin", "AppData", "Local", "PayloadDrop");
        Directory.CreateDirectory(activeUserDownloads);
        Directory.CreateDirectory(templateUserDownloads);
        Directory.CreateDirectory(activeAppData);
        Directory.CreateDirectory(templateAppData);

        // Baseline file that exists before payload execution and will be modified by the real payload.
        string templateConfigPath = Path.Combine(templateAppData, "config.ini");
        string activeConfigPath = Path.Combine(activeAppData, "config.ini");
        string baselineConfigText = "mode=clean\r\nversion=1\r\n";
        await File.WriteAllTextAsync(templateConfigPath, baselineConfigText, ct);
        await File.WriteAllTextAsync(activeConfigPath, baselineConfigText, ct);

        // Build real baseline and post-payload binary Windows NTUSER.DAT hives via RegLoadAppKeyW.
        string templateHivePath = Path.Combine(templateRoot, "Users", "admin", "NTUSER.DAT");
        string activeHivePath = Path.Combine(activeRoot, "Users", "admin", "NTUSER.DAT");
        CreateTestRegistryHive(
            templateHivePath,
            ("Environment", "SANDVISOR_STAGE", "baseline"));
        CreateTestRegistryHive(
            activeHivePath,
            ("Environment", "SANDVISOR_STAGE", "payload-mutated"),
            (@"Software\Microsoft\Windows\CurrentVersion\Run", "PayloadPersistence", @"C:\Users\admin\AppData\Local\PayloadDrop\dropped-beacon.bin"));

        // Local TCP beacon sink simulating an outbound network connection made by the real payload.
        using var tcpSink = new TcpListener(IPAddress.Loopback, 0);
        tcpSink.Start();
        int sinkPort = ((IPEndPoint)tcpSink.LocalEndpoint).Port;
        string? receivedBeaconBanner = null;
        Task acceptBeaconTask = Task.Run(async () =>
        {
            using TcpClient accepted = await tcpSink.AcceptTcpClientAsync(ct);
            using NetworkStream stream = accepted.GetStream();
            byte[] buffer = new byte[128];
            int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), ct);
            receivedBeaconBanner = Encoding.ASCII.GetString(buffer, 0, read);
        }, ct);

        // Stage a real Windows batch/PowerShell test payload script executed as an actual child process.
        string droppedArtifactPath = Path.Combine(activeAppData, "dropped-beacon.bin");
        string transientScratchPath = Path.Combine(activeAppData, "transient.tmp");
        string grandchildMarkerPath = Path.Combine(activeAppData, "grandchild-ran.txt");
        string readySentinelPath = Path.Combine(workspace, "payload-ready.flag");
        string releaseSentinelPath = Path.Combine(workspace, "payload-release.flag");
        string tempHkcuSubKey = $@"Software\SandvisorE2ETest_{Guid.NewGuid():N}";
        string payloadScriptPath = Path.Combine(activeUserDownloads, "e2e-test-payload.ps1");

        byte[] expectedArtifactBytes = Encoding.UTF8.GetBytes("SANDVISOR-REAL-PAYLOAD-ARTIFACT-V140\nMZ-SIMULATED-BEACON-DATA-0123456789ABCDEF");
        string expectedArtifactBase64 = Convert.ToBase64String(expectedArtifactBytes);
        string expectedArtifactSha256 = Convert.ToHexString(SHA256.HashData(expectedArtifactBytes)).ToLowerInvariant();

        string payloadScript = $$"""
            $ErrorActionPreference = 'Stop'

            # 1. Create a real dropped artifact file, modify an existing baseline file, and create+delete a transient file.
            [System.IO.File]::WriteAllBytes('{{droppedArtifactPath}}', [System.Convert]::FromBase64String('{{expectedArtifactBase64}}'))
            [System.IO.File]::WriteAllText('{{activeConfigPath}}', "mode=infected`r`nversion=2`r`n")
            [System.IO.File]::WriteAllText('{{transientScratchPath}}', 'ephemeral-scratch')
            Remove-Item -LiteralPath '{{transientScratchPath}}' -Force

            # 2. Spawn a real grandchild process (cmd.exe) writing proof of execution.
            $childStartInfo = [System.Diagnostics.ProcessStartInfo]::new($env:ComSpec, "/c echo GRANDCHILD_OK > `"{{grandchildMarkerPath}}`"")
            $childStartInfo.UseShellExecute = $false
            $childStartInfo.CreateNoWindow = $true
            $child = [System.Diagnostics.Process]::Start($childStartInfo)
            $child.WaitForExit()
            $child.Dispose()

            # 3. Perform a real HKCU registry write and clean up cleanly before exit.
            $regPath = 'HKCU:\{{tempHkcuSubKey}}'
            New-Item -Path $regPath -Force | Out-Null
            Set-ItemProperty -Path $regPath -Name 'BeaconState' -Value 'Active' -Type String
            Remove-Item -Path $regPath -Recurse -Force

            # 4. Perform a real outbound loopback TCP connection to the test beacon listener.
            $client = [System.Net.Sockets.TcpClient]::new()
            $client.Connect('127.0.0.1', {{sinkPort}})
            $stream = $client.GetStream()
            $bytes = [System.Text.Encoding]::ASCII.GetBytes('SANDVISOR-E2E-PING')
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush()
            $client.Close()

            # 5. Signal readiness and hold alive briefly so host can verify parent PID + take a real MiniDumpWriteDump.
            [System.IO.File]::WriteAllText('{{readySentinelPath}}', $PID.ToString())
            $deadline = (Get-Date).AddSeconds(60)
            while (-not (Test-Path -LiteralPath '{{releaseSentinelPath}}') -and (Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 50
            }
            """;
        await File.WriteAllTextAsync(payloadScriptPath, payloadScript, ct);

        string dataRoot = Path.Combine(workspace, "sandvisor-data");
        string? guestDumpPath = null;
        Process? payloadProcess = null;
        string hostStreamedDumpPath = Path.Combine(workspace, "host-streamed-payload.dmp");
        string outputZipPath = Path.Combine(workspace, "extracted-artifacts.zip");

        using var telemetryCollector = new KernelTelemetryCollector();
        await using var guestServer = new GuestControlServer(
            telemetryCollector: telemetryCollector,
            ownsTelemetryCollector: false,
            railTrackerPipeName: null,
            launchProcessesWithoutWindow: true);
        telemetryCollector.Start();

        try
        {
            // Confirm Ping reports dynamic AgentVersion and executable SHA-256 identity.
            GuestControlResponse ping = await guestServer.HandleRequestAsync(
                new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.Ping),
                ct);
            Assert.True(ping.Success, ping.ErrorMessage);
            Assert.Equal(GuestControlServer.AgentVersion, ping.GuestAgentVersion);
            Assert.NotNull(ping.AgentSha256);
            Assert.Equal(GuestControlServer.AgentSha256, ping.AgentSha256);
            if (!string.IsNullOrWhiteSpace(Environment.ProcessPath) && File.Exists(Environment.ProcessPath))
            {
                Assert.Equal(64, ping.AgentSha256.Length);
                Assert.All(ping.AgentSha256, c => Assert.True(char.IsAsciiHexDigit(c)));
            }

            // Launch the REAL test payload via GuestControlServer.LaunchProcess (uses explorer.exe parent spoofing).
            string powershellExe = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                @"WindowsPowerShell\v1.0\powershell.exe");

            // Configure lineage-scoped telemetry cleanly via GuestControlCommands.ConfigureTelemetry.
            GuestControlResponse configureResp = await guestServer.HandleRequestAsync(
                new GuestControlRequest(
                    Guid.NewGuid().ToString("N"),
                    GuestControlCommands.ConfigureTelemetry,
                    TelemetryEnabled: true,
                    TrackInteractiveShellChildren: false,
                    WatchLaunchPaths: [payloadScriptPath]),
                ct);
            Assert.True(configureResp.Success, configureResp.ErrorMessage);

            // Spawn an unrelated background process outside the sandbox launch lineage; it must NOT leak into telemetry.
            int unrelatedPid;
            using (Process? unrelatedProc = Process.Start(new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "whoami.exe"),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            }))
            {
                Assert.NotNull(unrelatedProc);
                unrelatedPid = unrelatedProc.Id;
                await unrelatedProc.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(5), ct);
            }

            GuestControlResponse launchResp = await guestServer.HandleRequestAsync(
                new GuestControlRequest(
                    Guid.NewGuid().ToString("N"),
                    GuestControlCommands.LaunchProcess,
                    ExecutablePath: powershellExe,
                    Arguments: $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{payloadScriptPath}\"",
                    WorkingDirectory: activeUserDownloads),
                ct);

            Assert.True(launchResp.Success, launchResp.ErrorMessage);
            Assert.NotNull(launchResp.LaunchedProcessId);
            int payloadPid = launchResp.LaunchedProcessId.Value;
            Assert.True(payloadPid > 0);

            // Wait for the real payload to finish all 4 actions and signal readiness.
            DateTimeOffset readyDeadline = DateTimeOffset.UtcNow.AddSeconds(30);
            while (!File.Exists(readySentinelPath) && DateTimeOffset.UtcNow < readyDeadline)
            {
                await Task.Delay(50, ct);
            }

            Assert.True(File.Exists(readySentinelPath), "Real test payload did not reach its ready state in time.");

            // Pin an OS process handle while the payload is held at its readiness barrier
            // so waiting for exit cannot race with termination after releaseSentinelPath is written.
            payloadProcess = Process.GetProcessById(payloadPid);
            _ = payloadProcess.SafeHandle;

            await acceptBeaconTask.WaitAsync(TimeSpan.FromSeconds(5), ct);
            Assert.Equal("SANDVISOR-E2E-PING", receivedBeaconBanner);
            Assert.True(File.Exists(grandchildMarkerPath));
            Assert.True(File.Exists(droppedArtifactPath));
            Assert.False(File.Exists(transientScratchPath));

            // Verify real explorer.exe parent process spoofing when interactive explorer.exe is running.
            int? explorerPid = GuestProcessStarter.TryFindInteractiveExplorerProcessId();
            if (explorerPid is int expectedExplorerPid)
            {
                int actualParentPid = QueryParentProcessId(payloadProcess);
                Assert.Equal(expectedExplorerPid, actualParentPid);
            }

            // Verify live process chain tracking & GetTelemetry return the tracked root payload process.
            GuestControlResponse activeResp = await guestServer.HandleRequestAsync(
                new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetActiveProcesses),
                ct);
            Assert.True(activeResp.Success, activeResp.ErrorMessage);
            Assert.True((activeResp.ActiveProcessCount ?? 0) >= 1);
            Assert.False(activeResp.ProcessTreeExited);

            GuestControlResponse liveTelemetryResp = await guestServer.HandleRequestAsync(
                new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetTelemetry, AfterSequence: 0),
                ct);
            Assert.True(liveTelemetryResp.Success, liveTelemetryResp.ErrorMessage);
            Assert.NotNull(liveTelemetryResp.Telemetry);
            Assert.Contains(liveTelemetryResp.Telemetry.Processes, p => p.ProcessId == payloadPid && p.IsTrackedRoot);
            Assert.DoesNotContain(liveTelemetryResp.Telemetry.Processes, p => p.ProcessId == unrelatedPid);
            Assert.DoesNotContain(liveTelemetryResp.Telemetry.Processes, p => p.ProcessId == Environment.ProcessId);
            Assert.DoesNotContain(
                liveTelemetryResp.Telemetry.Processes,
                p => string.Equals(p.ImageName, "svchost.exe", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(p.ImageName, "tzsync.exe", StringComparison.OrdinalIgnoreCase));

            // Perform a REAL MiniDumpWriteDump on the live running payload process!
            GuestControlResponse dumpResp = await guestServer.HandleRequestAsync(
                new GuestControlRequest(
                    Guid.NewGuid().ToString("N"),
                    GuestControlCommands.DumpProcessMemory,
                    ProcessId: payloadPid),
                ct);
            Assert.True(dumpResp.Success, dumpResp.ErrorMessage);
            Assert.False(string.IsNullOrWhiteSpace(dumpResp.ResolvedGuestPath));
            guestDumpPath = dumpResp.ResolvedGuestPath;
            Assert.True(File.Exists(guestDumpPath));
            Assert.True((dumpResp.TotalFileBytes ?? 0) > 65536, "Expected a real full-memory minidump > 64 KiB.");

            // Stream the first chunks of the live memory dump back over GuestControlServer.ReadFile and verify "MDMP" header!
            GuestControlResponse firstChunk = await guestServer.HandleRequestAsync(
                new GuestControlRequest(
                    Guid.NewGuid().ToString("N"),
                    GuestControlCommands.ReadFile,
                    FilePath: guestDumpPath,
                    FileOffset: 0,
                    MaxChunkBytes: 65536),
                ct);
            Assert.True(firstChunk.Success, firstChunk.ErrorMessage);
            byte[] headerBytes = Convert.FromBase64String(firstChunk.ContentBase64!);
            Assert.True(headerBytes.Length >= 4);
            Assert.Equal("MDMP", Encoding.ASCII.GetString(headerBytes, 0, 4));
            await File.WriteAllBytesAsync(hostStreamedDumpPath, headerBytes, ct);

            // Release the test payload and wait for clean process exit on the pre-acquired handle.
            await File.WriteAllTextAsync(releaseSentinelPath, "release", ct);
            using (var exitTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                exitTimeoutCts.CancelAfter(TimeSpan.FromSeconds(10));
                try
                {
                    await payloadProcess.WaitForExitAsync(exitTimeoutCts.Token);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    Assert.Fail("Test payload process did not exit cleanly after release.");
                }
            }

            payloadProcess.Dispose();
            payloadProcess = null;

            // Now run the REAL offline file-only diff via VhdxOfflineDiffer!
            var differ = new VhdxOfflineDiffer();
            OfflineDiffResult offlineDiff = VhdxOfflineDiffer.DiffDirectories(
                templateRootDir: templateRoot,
                activeRootDir: activeRoot,
                createdAfterUtc: DateTimeOffset.UtcNow.AddMinutes(-10),
                cancellationToken: ct);

            TelemetryFileEvent droppedFileEvent = Assert.Single(
                offlineDiff.Files,
                f => f.Path.EndsWith(@"\PayloadDrop\dropped-beacon.bin", StringComparison.OrdinalIgnoreCase));
            Assert.Equal("Created", droppedFileEvent.Action);
            Assert.Equal(expectedArtifactBytes.Length, droppedFileEvent.SizeBytes);
            Assert.Equal(expectedArtifactSha256, droppedFileEvent.Sha256);
            Assert.True(droppedFileEvent.CanExtract);
            Assert.Equal(TelemetrySource.DiskDiff, droppedFileEvent.Source);

            TelemetryFileEvent modifiedConfigEvent = Assert.Single(
                offlineDiff.Files,
                f => f.Path.EndsWith(@"\PayloadDrop\config.ini", StringComparison.OrdinalIgnoreCase));
            Assert.Equal("Modified", modifiedConfigEvent.Action);
            Assert.True(modifiedConfigEvent.CanExtract);

            // Transient deleted file should not appear as a dropped artifact, while grandchild marker SHOULD appear!
            Assert.DoesNotContain(
                offlineDiff.Files,
                f => f.Path.EndsWith("transient.tmp", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                offlineDiff.Files,
                f => f.Path.EndsWith("grandchild-ran.txt", StringComparison.OrdinalIgnoreCase));

            // Wire everything through SandboxTelemetryCoordinator -> merge live + offline artifacts -> extract safe .zip!
            using var configStore = new SandvisorConfigStore(dataRoot);
            _ = await configStore.GetStateAsync(ct);

            string dummyActiveVhdx = Path.Combine(configStore.SandboxesDirectory, "sbx-e2e-payload.vhdx");
            await File.WriteAllBytesAsync(dummyActiveVhdx, [0x01, 0x02, 0x03], ct);

            DateTimeOffset now = DateTimeOffset.UtcNow;
            var profile = new SandboxProfile(
                Id: "sbx-e2e-payload",
                Name: "Real Payload E2E",
                TemplateId: "tpl-e2e",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: dummyActiveVhdx,
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: now.AddMinutes(-1),
                LastUsedAtUtc: now);
            await configStore.UpsertSandboxAsync(profile, ct);

            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var vhdx = new VhdxManager();
            await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
            var runtime = new SandboxRuntimeCoordinator(configStore, hcs, hcn, vhdx, standby, new GuestControlClient(), NullLogger.Instance);
            var caller = new CallerIdentityInfo(Environment.ProcessId, ProcessTokenHelper.GetCurrentUserSid());

            using var telemetryCoordinator = new SandboxTelemetryCoordinator(
                configStore,
                new GuestControlClient(),
                runtime,
                differ,
                openOfflineVolumeAsync: (_, _) => Task.FromResult<IOfflineVolumeMount>(new DirectoryVolumeMount(activeRoot)));

            // Merge live batch + offline artifacts into SQLite store (offline artifacts MUST stay out of realtime Files/Registry timelines).
            telemetryCoordinator.MergeGuestBatch(profile.Id, profile.Name, liveTelemetryResp.Telemetry);
            telemetryCoordinator.MergeOfflineArtifacts(profile.Id, profile.Name, offlineDiff, DateTimeOffset.UtcNow);

            IpcResponse summaryResp = await telemetryCoordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                profile.Id,
                caller,
                ct);
            Assert.True(summaryResp.Success, summaryResp.ErrorMessage);
            Assert.NotNull(summaryResp.TelemetrySummary);
            Assert.True(summaryResp.TelemetrySummary.HasOfflineScan);
            Assert.True(summaryResp.TelemetrySummary.HasExtractableArtifacts);
            Assert.Contains(summaryResp.TelemetrySummary.GraphProcesses, p => p.ProcessId == payloadPid);

            IpcResponse artifactPageResp = await telemetryCoordinator.HandleQuerySandboxTelemetryPageAsync(
                Guid.NewGuid().ToString("N"),
                new TelemetryPageQueryRequest(profile.Id, TelemetryPageTab.Artifacts, Page: 1, PageSize: 50),
                caller,
                ct);
            Assert.True(artifactPageResp.Success, artifactPageResp.ErrorMessage);
            Assert.NotNull(artifactPageResp.TelemetryPage?.Artifacts);
            Assert.Contains(artifactPageResp.TelemetryPage.Artifacts, a => a.Sha256 == expectedArtifactSha256 && a.IsFromDiskScan);

            // Offline scan must NOT pollute realtime Files or Registry tables with DiskDiff rows.
            IpcResponse snapshotResp = await telemetryCoordinator.HandleGetSandboxTelemetryAsync(
                Guid.NewGuid().ToString("N"),
                profile.Id,
                afterSequence: null,
                caller,
                ct);
            Assert.True(snapshotResp.Success, snapshotResp.ErrorMessage);
            Assert.NotNull(snapshotResp.Telemetry);
            Assert.True(snapshotResp.Telemetry.HasOfflineScan);
            Assert.Contains(snapshotResp.Telemetry.Processes, p => p.ProcessId == payloadPid);
            Assert.DoesNotContain(snapshotResp.Telemetry.Files, f => f.Source == TelemetrySource.DiskDiff);
            Assert.DoesNotContain(snapshotResp.Telemetry.Registry, r => r.Source == TelemetrySource.DiskDiff);

            // Extract the dropped payload artifact into a safe host .zip and verify manifest + byte-exact SHA-256!
            IpcResponse extractResp = await telemetryCoordinator.HandleExtractArtifactsAsync(
                Guid.NewGuid().ToString("N"),
                new ExtractArtifactsRequest(
                    SandboxId: profile.Id,
                    GuestPaths: [droppedFileEvent.Path],
                    OutputZipPath: outputZipPath),
                caller,
                ct);
            Assert.True(extractResp.Success, extractResp.ErrorMessage);
            Assert.Equal(outputZipPath, extractResp.ExtractedArtifactPath);
            Assert.True(File.Exists(outputZipPath));

            using (ZipArchive archive = EncryptedZipTestReader.OpenDecrypted(outputZipPath, ArtifactArchiveFormat.Password))
            {
                ZipArchiveEntry? manifestEntry = archive.GetEntry("manifest.txt");
                Assert.NotNull(manifestEntry);
                using (var reader = new StreamReader(manifestEntry.Open(), Encoding.UTF8))
                {
                    string manifest = await reader.ReadToEndAsync(ct);
                    Assert.Contains(expectedArtifactSha256, manifest, StringComparison.OrdinalIgnoreCase);
                    Assert.Contains("dropped-beacon.bin", manifest, StringComparison.OrdinalIgnoreCase);
                }

                ZipArchiveEntry artifactEntry = Assert.Single(
                    archive.Entries,
                    e => e.FullName.StartsWith("files/", StringComparison.OrdinalIgnoreCase) &&
                         e.FullName.EndsWith(".artifact", StringComparison.OrdinalIgnoreCase));

                await using Stream artifactStream = artifactEntry.Open();
                using var ms = new MemoryStream();
                await artifactStream.CopyToAsync(ms, ct);
                Assert.Equal(expectedArtifactBytes, ms.ToArray());
            }
        }
        finally
        {
            if (payloadProcess is not null)
            {
                try
                {
                    if (!payloadProcess.HasExited)
                    {
                        payloadProcess.Kill(entireProcessTree: true);
                    }
                }
                catch (InvalidOperationException)
                {
                }
                catch (Win32Exception)
                {
                }
                finally
                {
                    payloadProcess.Dispose();
                }
            }

            if (!string.IsNullOrWhiteSpace(guestDumpPath) && File.Exists(guestDumpPath))
            {
                try { File.Delete(guestDumpPath); } catch { /* best effort */ }
            }

            try
            {
                if (Directory.Exists(workspace))
                {
                    Directory.Delete(workspace, recursive: true);
                }
            }
            catch
            {
                // Best-effort temp cleanup.
            }
        }
    }

    [Fact]
    public void Round4SqliteProcessStartKeyPidReuseAndMultiConditionFilterEngineWorkEndToEnd()
    {
        const string SandboxId = "sbx-round4-sqlite";
        const string SandboxName = "Round4 SQLite Filter Box";

        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorRound4Sqlite_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, SandboxId);

        try
        {
            DateTimeOffset t0 = new(2026, 12, 8, 10, 0, 0, TimeSpan.Zero);

            var batch = new GuestTelemetryBatch(
                LastSequence: 22,
                Processes:
                [
                    // Two distinct incarnations sharing OS PID 4100 distinguished by ProcessStartKey.
                    new TelemetryProcessRecord(
                        ProcessId: 4100,
                        ParentProcessId: 400,
                        ImageName: "launcher-old.exe",
                        ImagePath: @"C:\Apps\launcher-old.exe",
                        CommandLine: "\"C:\\Apps\\launcher-old.exe\" --stage1",
                        StartedAtUtc: t0,
                        ExitedAtUtc: t0.AddSeconds(20),
                        ExitCode: 0,
                        IsAlive: false,
                        IsTrackedRoot: true,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 9001ul,
                        ParentProcessStartKey: 0ul),
                    new TelemetryProcessRecord(
                        ProcessId: 4101,
                        ParentProcessId: 4100,
                        ImageName: "child-old.exe",
                        ImagePath: @"C:\Apps\child-old.exe",
                        CommandLine: null,
                        StartedAtUtc: t0.AddSeconds(5),
                        ExitedAtUtc: t0.AddSeconds(15),
                        ExitCode: 0,
                        IsAlive: false,
                        IsTrackedRoot: false,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 9101ul,
                        ParentProcessStartKey: 9001ul),
                    new TelemetryProcessRecord(
                        ProcessId: 4100,
                        ParentProcessId: 400,
                        ImageName: "launcher-new.exe",
                        ImagePath: @"C:\Apps\launcher-new.exe",
                        CommandLine: "\"C:\\Apps\\launcher-new.exe\" --stage2",
                        StartedAtUtc: t0.AddSeconds(30),
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: true,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 9002ul,
                        ParentProcessStartKey: 0ul),
                    new TelemetryProcessRecord(
                        ProcessId: 4102,
                        ParentProcessId: 4100,
                        ImageName: "child-new.exe",
                        ImagePath: @"C:\Apps\child-new.exe",
                        CommandLine: null,
                        StartedAtUtc: t0.AddSeconds(35),
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: false,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 9102ul,
                        ParentProcessStartKey: 9002ul),
                    new TelemetryProcessRecord(
                        ProcessId: 4200,
                        ParentProcessId: 1000,
                        ImageName: "notepad.exe",
                        ImagePath: @"C:\Windows\System32\notepad.exe",
                        CommandLine: null,
                        StartedAtUtc: t0.AddSeconds(40),
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: false,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 9200ul,
                        ParentProcessStartKey: 0ul,
                        CreatorProcessId: 4100,
                        CreationMethod: "RemoteThread"),
                    new TelemetryProcessRecord(
                        ProcessId: 4201,
                        ParentProcessId: 888,
                        ImageName: "powershell.exe",
                        ImagePath: @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                        CommandLine: "powershell.exe -NoP -c whoami",
                        StartedAtUtc: t0.AddSeconds(45),
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: false,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 9201ul,
                        ParentProcessStartKey: 0ul,
                        CreatorProcessId: 4100,
                        CreationMethod: "Wmi"),
                ],
                Files:
                [
                    new TelemetryFileEvent(
                        Sequence: 1,
                        TimestampUtc: t0.AddSeconds(31),
                        Action: "Created",
                        Path: @"C:\Users\admin\AppData\Local\Drop\payload.dll",
                        ProcessName: "launcher-new.exe",
                        ProcessId: 4100,
                        SizeBytes: 80 * 1024,
                        Sha256: null,
                        CanExtract: true),
                    new TelemetryFileEvent(
                        Sequence: 2,
                        TimestampUtc: t0.AddSeconds(32),
                        Action: "Created",
                        Path: @"C:\Users\admin\AppData\Local\Drop\scratch.tmp",
                        ProcessName: "launcher-new.exe",
                        ProcessId: 4100,
                        SizeBytes: 90 * 1024,
                        Sha256: null,
                        CanExtract: true),
                    new TelemetryFileEvent(
                        Sequence: 3,
                        TimestampUtc: t0.AddSeconds(33),
                        Action: "Created",
                        Path: @"C:\Users\admin\AppData\Local\Drop\tiny.dat",
                        ProcessName: "launcher-new.exe",
                        ProcessId: 4100,
                        SizeBytes: 10 * 1024,
                        Sha256: null,
                        CanExtract: true),
                    new TelemetryFileEvent(
                        Sequence: 4,
                        TimestampUtc: t0.AddSeconds(36),
                        Action: "Modified",
                        Path: @"C:\Users\admin\AppData\Local\Drop\existing.dll",
                        ProcessName: "child-new.exe",
                        ProcessId: 4102,
                        SizeBytes: 120 * 1024,
                        Sha256: null,
                        CanExtract: true),
                    new TelemetryFileEvent(
                        Sequence: 5,
                        TimestampUtc: t0.AddSeconds(37),
                        Action: "Created",
                        Path: @"C:\Users\admin\AppData\Local\Special\100%_test_file\a.bin",
                        ProcessName: "child-new.exe",
                        ProcessId: 4102,
                        SizeBytes: 20 * 1024,
                        Sha256: null,
                        CanExtract: true),
                    new TelemetryFileEvent(
                        Sequence: 6,
                        TimestampUtc: t0.AddSeconds(38),
                        Action: "Created",
                        Path: @"C:\Users\admin\AppData\Local\Special\100X_testZfile\b.bin",
                        ProcessName: "child-new.exe",
                        ProcessId: 4102,
                        SizeBytes: 20 * 1024,
                        Sha256: null,
                        CanExtract: true),
                ],
                Registry:
                [
                    new TelemetryRegistryEvent(
                        Sequence: 10,
                        TimestampUtc: t0.AddSeconds(39),
                        Action: "SetValue",
                        KeyPath: @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                        ValueName: "AutoStart",
                        ValueData: @"C:\Apps\launcher-new.exe",
                        ProcessName: "launcher-new.exe",
                        ProcessId: 4100,
                        IsPersistence: true),
                    new TelemetryRegistryEvent(
                        Sequence: 11,
                        TimestampUtc: t0.AddSeconds(40),
                        Action: "SetValue",
                        KeyPath: @"HKCU\Software\Contoso\Config",
                        ValueName: "Theme",
                        ValueData: "Dark",
                        ProcessName: "child-new.exe",
                        ProcessId: 4102,
                        IsPersistence: false),
                    new TelemetryRegistryEvent(
                        Sequence: 12,
                        TimestampUtc: t0.AddSeconds(41),
                        Action: "DeleteValue",
                        KeyPath: @"HKLM\SOFTWARE\Policies\Contoso",
                        ValueName: "Lock",
                        ValueData: null,
                        ProcessName: "powershell.exe",
                        ProcessId: 4201,
                        IsPersistence: false),
                ],
                Network:
                [
                    new TelemetryNetworkEvent(
                        Sequence: 20,
                        TimestampUtc: t0.AddSeconds(42),
                        Protocol: "TCP",
                        RemoteEndpoint: "10.0.0.5",
                        DomainName: "internal.corp",
                        RemotePort: 445,
                        ProcessName: "launcher-new.exe",
                        ProcessId: 4100,
                        IsBlocked: true,
                        BytesSent: 0),
                    new TelemetryNetworkEvent(
                        Sequence: 21,
                        TimestampUtc: t0.AddSeconds(43),
                        Protocol: "DNS",
                        RemoteEndpoint: "1.1.1.1",
                        DomainName: "updates.example.com",
                        RemotePort: 53,
                        ProcessName: "child-new.exe",
                        ProcessId: 4102,
                        IsBlocked: false,
                        BytesSent: 64),
                    new TelemetryNetworkEvent(
                        Sequence: 22,
                        TimestampUtc: t0.AddSeconds(44),
                        Protocol: "TCP",
                        RemoteEndpoint: "93.184.216.34",
                        DomainName: "cdn.example.com",
                        RemotePort: 443,
                        ProcessName: "notepad.exe",
                        ProcessId: 4200,
                        IsBlocked: false,
                        BytesSent: 2048),
                ]);

            using (var db = new SandboxTelemetryDatabase(SandboxId, SandboxName, dbPath))
            {
                db.MergeGuestBatch(SandboxName, batch);
                db.MergeOfflineArtifacts(
                    SandboxName,
                    new OfflineDiffResult(
                    [
                        new TelemetryFileEvent(
                            Sequence: 0,
                            TimestampUtc: t0.AddMinutes(1),
                            Action: "Created",
                            Path: @"C:\Users\admin\Desktop\offline_scan.exe",
                            ProcessName: "DiskDiff",
                            ProcessId: 0,
                            SizeBytes: 256 * 1024,
                            Sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                            CanExtract: true,
                            Source: TelemetrySource.DiskDiff),
                    ]),
                    t0.AddMinutes(1));
            }

            // Reopen from disk to prove SQLite WAL durability across connections.
            using var reopened = new SandboxTelemetryDatabase(SandboxId, SandboxName, dbPath);

            // 1. Both PID 4100 instances coexist without overwriting each other, with exact tree depths
            //    and CreatorProcessId / CreationMethod preserved for RemoteThread and Wmi breakaway rows.
            TelemetryPageResponse procTree = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.ProcessTree,
                Page: 1,
                PageSize: 50,
                LocateItemKey: "proc:k:9002"));

            Assert.Equal(6, procTree.TotalCount);
            Assert.NotNull(procTree.Processes);
            Assert.NotNull(procTree.ProcessDepths);
            Assert.Equal(2, procTree.LocatedRowIndexOnPage);
            Assert.Equal(
                [9001ul, 9101ul, 9002ul, 9102ul, 9200ul, 9201ul],
                procTree.Processes.Select(p => p.ProcessStartKey).ToArray());
            Assert.Equal([0, 1, 0, 1, 1, 1], procTree.ProcessDepths);

            TelemetryProcessRecord old4100 = Assert.Single(
                procTree.Processes,
                p => p.ProcessId == 4100 && p.ProcessStartKey == 9001ul);
            Assert.False(old4100.IsAlive);
            Assert.Equal("launcher-old.exe", old4100.ImageName);

            TelemetryProcessRecord new4100 = Assert.Single(
                procTree.Processes,
                p => p.ProcessId == 4100 && p.ProcessStartKey == 9002ul);
            Assert.True(new4100.IsAlive);
            Assert.Equal("launcher-new.exe", new4100.ImageName);

            TelemetryProcessRecord remoteThreadProc = Assert.Single(procTree.Processes, p => p.ProcessId == 4200);
            Assert.Equal(4100, remoteThreadProc.CreatorProcessId);
            Assert.Equal("RemoteThread", remoteThreadProc.CreationMethod);

            TelemetryProcessRecord wmiProc = Assert.Single(procTree.Processes, p => p.ProcessId == 4201);
            Assert.Equal(4100, wmiProc.CreatorProcessId);
            Assert.Equal("Wmi", wmiProc.CreationMethod);

            // 2. Parameterized TelemetryFilterGroup queries across ALL 5 tabs.

            // (a) ProcessTree: OR + AND + NotEquals.
            TelemetryPageResponse procOr = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.ProcessTree,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.Or,
                    [
                        new TelemetryFilterCondition("Method", TelemetryFilterOperator.Equals, "RemoteThread"),
                        new TelemetryFilterCondition("Method", TelemetryFilterOperator.Equals, "Wmi"),
                    ])));
            Assert.Equal(2, procOr.TotalCount);
            Assert.Equal([4200, 4201], procOr.Processes!.Select(p => p.ProcessId).Order().ToArray());

            TelemetryPageResponse procAliveNotWmi = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.ProcessTree,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("Status", TelemetryFilterOperator.Equals, "Alive"),
                        new TelemetryFilterCondition("Method", TelemetryFilterOperator.NotEquals, "Wmi"),
                    ])));
            Assert.Equal(3, procAliveNotWmi.TotalCount);
            Assert.DoesNotContain(procAliveNotWmi.Processes!, p => p.ProcessId == 4201);
            Assert.All(procAliveNotWmi.Processes!, p => Assert.True(p.IsAlive));

            // (b) Artifacts: StartsWith + NotEquals + ByteSize GreaterThan across DiskDiff and Live sources.
            TelemetryPageResponse diskArtifactFilter = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Artifacts,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("Source", TelemetryFilterOperator.Equals, "DiskDiff"),
                        new TelemetryFilterCondition("Name", TelemetryFilterOperator.StartsWith, "offline_"),
                        new TelemetryFilterCondition("Size", TelemetryFilterOperator.GreaterThan, "100 KB"),
                    ])));
            TelemetryArtifactRecord matchedOffline = Assert.Single(diskArtifactFilter.Artifacts!);
            Assert.Equal("offline_scan.exe", matchedOffline.FileName);

            TelemetryPageResponse liveArtifactFilter = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Artifacts,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("Source", TelemetryFilterOperator.Equals, "Live"),
                        new TelemetryFilterCondition("Name", TelemetryFilterOperator.NotEquals, "scratch.tmp"),
                        new TelemetryFilterCondition("Size", TelemetryFilterOperator.GreaterThan, "50 KB"),
                    ])));
            Assert.Equal(2, liveArtifactFilter.TotalCount);
            Assert.Equal(
                ["existing.dll", "payload.dll"],
                liveArtifactFilter.Artifacts!.Select(a => a.FileName).Order(StringComparer.Ordinal).ToArray());

            // (c) Files: AND multi-condition, LessThan, and LIKE special-character escaping (%, _, \).
            TelemetryPageResponse filesAnd = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Files,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("Action", TelemetryFilterOperator.Equals, "Created"),
                        new TelemetryFilterCondition("Path", TelemetryFilterOperator.Contains, "AppData"),
                        new TelemetryFilterCondition("Path", TelemetryFilterOperator.NotContains, ".tmp"),
                        new TelemetryFilterCondition("Size", TelemetryFilterOperator.GreaterThan, "50 KB"),
                    ])));
            TelemetryFileEvent matchedCreatedFile = Assert.Single(filesAnd.Files!);
            Assert.Equal(@"C:\Users\admin\AppData\Local\Drop\payload.dll", matchedCreatedFile.Path);

            TelemetryPageResponse filesLessThan = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Files,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("Size", TelemetryFilterOperator.LessThan, "15 KB"),
                    ])));
            TelemetryFileEvent matchedSmallFile = Assert.Single(filesLessThan.Files!);
            Assert.Equal(@"C:\Users\admin\AppData\Local\Drop\tiny.dat", matchedSmallFile.Path);

            TelemetryPageResponse filesLikeEscape = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Files,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("Path", TelemetryFilterOperator.Contains, @"100%_test_file\"),
                    ])));
            TelemetryFileEvent matchedSpecialFile = Assert.Single(filesLikeEscape.Files!);
            Assert.Equal(@"C:\Users\admin\AppData\Local\Special\100%_test_file\a.bin", matchedSpecialFile.Path);

            // (d) Registry: StartsWith (including backslashes) + Persistence flag + NotEquals.
            TelemetryPageResponse regAnd = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Registry,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("Key", TelemetryFilterOperator.StartsWith, @"HKCU\Software\Microsoft"),
                        new TelemetryFilterCondition("Persistence", TelemetryFilterOperator.Equals, "true"),
                        new TelemetryFilterCondition("Action", TelemetryFilterOperator.NotEquals, "DeleteValue"),
                    ])));
            TelemetryRegistryEvent matchedReg = Assert.Single(regAnd.Registry!);
            Assert.Equal("AutoStart", matchedReg.ValueName);

            // (e) Network: OR (Status == Blocked OR Protocol == DNS) and AND (Port < 100 AND Destination StartsWith).
            TelemetryPageResponse netOr = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Network,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.Or,
                    [
                        new TelemetryFilterCondition("Status", TelemetryFilterOperator.Equals, "Blocked"),
                        new TelemetryFilterCondition("Protocol", TelemetryFilterOperator.Equals, "DNS"),
                    ])));
            Assert.Equal(2, netOr.TotalCount);
            Assert.Equal([53, 445], netOr.Network!.Select(n => (int)n.RemotePort).Order().ToArray());

            TelemetryPageResponse netAnd = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Network,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("Port", TelemetryFilterOperator.LessThan, "100"),
                        new TelemetryFilterCondition("Destination", TelemetryFilterOperator.StartsWith, "updates."),
                    ])));
            TelemetryNetworkEvent matchedDns = Assert.Single(netAnd.Network!);
            Assert.Equal("updates.example.com", matchedDns.DomainName);

            // 3. Unknown / malicious SQL-injection field names fail closed returning 0 rows without crashing or mutating tables.
            TelemetryPageResponse injectionProbe1 = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Files,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("1=1; DROP TABLE files;--", TelemetryFilterOperator.Equals, "1"),
                    ])));
            Assert.Equal(0, injectionProbe1.TotalCount);
            Assert.Empty(injectionProbe1.Files!);

            TelemetryPageResponse injectionProbe2 = reopened.QueryPage(new TelemetryPageQueryRequest(
                SandboxId: SandboxId,
                Tab: TelemetryPageTab.Files,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [
                        new TelemetryFilterCondition("1=1; DROP TABLE file_events;--", TelemetryFilterOperator.Equals, "1"),
                    ])));
            Assert.Equal(0, injectionProbe2.TotalCount);
            Assert.Empty(injectionProbe2.Files!);

            TelemetrySummaryResponse postProbeSummary = reopened.GetSummary(
                SandboxName,
                isRunning: false,
                isMonitoringEnabled: true,
                canOfflineScan: true);
            Assert.Equal(6, postProbeSummary.ProcessCount);
            Assert.Equal(7, postProbeSummary.ArtifactCount);
            Assert.Equal(6, postProbeSummary.FileCount);
            Assert.Equal(3, postProbeSummary.RegistryCount);
            Assert.Equal(3, postProbeSummary.NetworkCount);
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                    // Best-effort temp cleanup.
                }
                catch (UnauthorizedAccessException)
                {
                    // Best-effort temp cleanup.
                }
            }
        }
    }

    [Fact]
    public async Task TelemetrySqliteV1ToV2MigrationPreservesHistoricalProcessesAndCoordinatorQuarantinesCorruptDb()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorTelemetryMigration_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        string legacyDbPath = Path.Combine(workspace, "legacy-v1.db");
        string dataRoot = Path.Combine(workspace, "data-root");
        const string CorruptSandboxId = "sbx-corrupt-telemetry";
        const string CorruptSandboxName = "Corrupt Telemetry Lab";
        string corruptDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, CorruptSandboxId);

        try
        {
            SqliteDatabaseSupport.EnsureSqliteInitialized();

            // 1. Seed a genuine legacy v1 SQLite database (processes table without instance_key column).
            DateTimeOffset rootStarted = new(2026, 1, 15, 10, 0, 0, TimeSpan.Zero);
            DateTimeOffset rootExited = rootStarted.AddMinutes(5);
            DateTimeOffset childStarted = rootStarted.AddSeconds(12);

            var legacyConnBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = legacyDbPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
            };

            using (var legacyConn = new SqliteConnection(legacyConnBuilder.ToString()))
            {
                legacyConn.Open();
                using SqliteCommand setupCmd = legacyConn.CreateCommand();
                setupCmd.CommandText = """
                    CREATE TABLE meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                    INSERT INTO meta (key, value) VALUES ('schema_version', '1'), ('sandbox_name', 'Legacy Lab');

                    CREATE TABLE processes (
                        process_id INTEGER PRIMARY KEY,
                        parent_process_id INTEGER NOT NULL,
                        image_name TEXT NOT NULL,
                        image_path TEXT,
                        command_line TEXT,
                        started_at_utc TEXT NOT NULL,
                        exited_at_utc TEXT,
                        exit_code INTEGER,
                        is_alive INTEGER NOT NULL,
                        is_tracked_root INTEGER NOT NULL,
                        source INTEGER NOT NULL
                    );
                    INSERT INTO processes (
                        process_id, parent_process_id, image_name, image_path, command_line,
                        started_at_utc, exited_at_utc, exit_code, is_alive, is_tracked_root, source)
                    VALUES
                        (1200, 400, 'setup.exe', 'C:\Samples\setup.exe', 'setup.exe /quiet', @rootStart, @rootExit, 0, 0, 1, 0),
                        (2400, 1200, 'worker.exe', 'C:\Samples\worker.exe', 'worker.exe --run', @childStart, NULL, NULL, 1, 0, 0);
                    """;
                setupCmd.Parameters.AddWithValue("@rootStart", rootStarted.ToString("O", CultureInfo.InvariantCulture));
                setupCmd.Parameters.AddWithValue("@rootExit", rootExited.ToString("O", CultureInfo.InvariantCulture));
                setupCmd.Parameters.AddWithValue("@childStart", childStarted.ToString("O", CultureInfo.InvariantCulture));
                setupCmd.ExecuteNonQuery();
            }

            // Opening through SandboxTelemetryDatabase must create .bak-v1 and migrate in-place without dropping rows.
            using (var migratedDb = new SandboxTelemetryDatabase("sbx-legacy-v1", "Legacy Lab", legacyDbPath))
            {
                string backupPath = legacyDbPath + ".bak-v1";
                Assert.True(File.Exists(backupPath), "Expected pre-migration legacy backup '.bak-v1' to be created.");
                Assert.True(new FileInfo(backupPath).Length > 0);

                TelemetryPageResponse migratedPage = migratedDb.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: "sbx-legacy-v1",
                    Tab: TelemetryPageTab.ProcessTree,
                    Page: 1,
                    PageSize: 20));

                Assert.Equal(2, migratedPage.TotalCount);
                Assert.NotNull(migratedPage.Processes);

                TelemetryProcessRecord migratedRoot = Assert.Single(migratedPage.Processes, p => p.ProcessId == 1200);
                Assert.Equal("setup.exe", migratedRoot.ImageName);
                Assert.Equal(@"C:\Samples\setup.exe", migratedRoot.ImagePath);
                Assert.Equal("setup.exe /quiet", migratedRoot.CommandLine);
                Assert.Equal(0, migratedRoot.ExitCode);
                Assert.False(migratedRoot.IsAlive);
                Assert.True(migratedRoot.IsTrackedRoot);

                TelemetryProcessRecord migratedChild = Assert.Single(migratedPage.Processes, p => p.ProcessId == 2400);
                Assert.Equal(1200, migratedChild.ParentProcessId);
                Assert.Equal("worker.exe", migratedChild.ImageName);
                Assert.True(migratedChild.IsAlive);
            }

            // Inspect migrated SQLite table directly to confirm schema_version='8' (v1->v8) and synthesized instance_key values.
            using (var verifyConn = new SqliteConnection(legacyConnBuilder.ToString()))
            {
                verifyConn.Open();
                using (SqliteCommand verCmd = verifyConn.CreateCommand())
                {
                    verCmd.CommandText = "SELECT value FROM meta WHERE key = 'schema_version';";
                    Assert.Equal("8", Convert.ToString(verCmd.ExecuteScalar(), CultureInfo.InvariantCulture));
                }

                Dictionary<int, string> keysByPid = [];
                using (SqliteCommand keysCmd = verifyConn.CreateCommand())
                {
                    keysCmd.CommandText = "SELECT process_id, instance_key FROM processes ORDER BY process_id;";
                    using SqliteDataReader reader = keysCmd.ExecuteReader();
                    while (reader.Read())
                    {
                        keysByPid[reader.GetInt32(0)] = reader.GetString(1);
                    }
                }

                Assert.Equal(2, keysByPid.Count);
                Assert.Equal($"p:1200:{rootStarted.UtcTicks}", keysByPid[1200]);
                Assert.Equal($"p:2400:{childStarted.UtcTicks}", keysByPid[2400]);
            }

            // 2. Corrupt a sandbox's .db file with garbage bytes and verify SandboxTelemetryCoordinator quarantines and recovers.
            using var configStore = new SandvisorConfigStore(dataRoot);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            var corruptProfile = new SandboxProfile(
                Id: CorruptSandboxId,
                Name: CorruptSandboxName,
                TemplateId: "tpl-corrupt",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: string.Empty,
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: now,
                LastUsedAtUtc: now);
            await configStore.UpsertSandboxAsync(corruptProfile, ct);

            string? telemetryDir = Path.GetDirectoryName(corruptDbPath);
            Assert.NotNull(telemetryDir);
            Directory.CreateDirectory(telemetryDir);
            byte[] garbageBytes = Encoding.UTF8.GetBytes("NOT_A_VALID_SQLITE_DATABASE_HEADER_CORRUPTED_BYTES!!!");
            await File.WriteAllBytesAsync(corruptDbPath, garbageBytes, ct);

            var activityLog = new ActivityLogStore();
            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var vhdx = new VhdxManager();
            await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
            var runtime = new SandboxRuntimeCoordinator(configStore, hcs, hcn, vhdx, standby, new GuestControlClient(), NullLogger.Instance);
            var caller = new CallerIdentityInfo(Environment.ProcessId, ProcessTokenHelper.GetCurrentUserSid());

            using var coordinator = new SandboxTelemetryCoordinator(
                configStore,
                new GuestControlClient(),
                runtime,
                activityLog: activityLog);

            IpcResponse recoveredSummaryResp = await coordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                CorruptSandboxId,
                caller,
                ct);
            Assert.True(recoveredSummaryResp.Success, recoveredSummaryResp.ErrorMessage);
            Assert.NotNull(recoveredSummaryResp.TelemetrySummary);
            Assert.Equal(0, recoveredSummaryResp.TelemetrySummary.ProcessCount);

            string[] quarantinedFiles = Directory.GetFiles(telemetryDir, $"{CorruptSandboxId}.db.corrupt-*");
            string quarantinedDbPath = Assert.Single(quarantinedFiles);
            Assert.Equal(garbageBytes, await File.ReadAllBytesAsync(quarantinedDbPath, ct));
            Assert.Contains(
                activityLog.GetSnapshot(),
                entry => entry.Severity == ActivitySeverity.Warning
                    && string.Equals(entry.TargetId, CorruptSandboxId, StringComparison.OrdinalIgnoreCase));

            // Prove the recreated DB works cleanly for subsequent writes and queries.
            var postRecoveryBatch = new GuestTelemetryBatch(
                LastSequence: 1,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 5050,
                        ParentProcessId: 400,
                        ImageName: "recovered.exe",
                        ImagePath: @"C:\Samples\recovered.exe",
                        CommandLine: "recovered.exe",
                        StartedAtUtc: now,
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: true,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 50501),
                ],
                Files: [],
                Registry: [],
                Network: []);
            coordinator.MergeGuestBatch(CorruptSandboxId, CorruptSandboxName, postRecoveryBatch);

            IpcResponse postWriteSummary = await coordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                CorruptSandboxId,
                caller,
                ct);
            Assert.True(postWriteSummary.Success, postWriteSummary.ErrorMessage);
            Assert.NotNull(postWriteSummary.TelemetrySummary);
            Assert.Equal(1, postWriteSummary.TelemetrySummary.ProcessCount);
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(legacyDbPath);
            SandboxTelemetryDatabase.DeleteDatabaseFiles(corruptDbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                    // Best-effort temp cleanup.
                }
                catch (UnauthorizedAccessException)
                {
                    // Best-effort temp cleanup.
                }
            }
        }
    }

    [Fact]
    public void TelemetrySqliteV2ToV3MigrationAndOfflineDiffExcludeUnmodifiedCopiedInFiles()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorTelemetryV3_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string dbPath = Path.Combine(tempRoot, "sbx-v2-upgrade.db");

        try
        {
            // 1. Seed a genuine v2 SQLite telemetry database and open it with SandboxTelemetryDatabase.
            var connBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = dbPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
            };

            DateTimeOffset seededTime = DateTimeOffset.UtcNow.AddMinutes(-10);
            using (var seedConn = new SqliteConnection(connBuilder.ToString()))
            {
                seedConn.Open();
                using SqliteCommand cmd = seedConn.CreateCommand();
                cmd.CommandText = """
                    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                    INSERT INTO meta (key, value) VALUES ('schema_version', '2'), ('sandbox_name', 'V2 Upgrade Box');
                    CREATE TABLE processes (
                        instance_key TEXT PRIMARY KEY,
                        process_id INTEGER NOT NULL,
                        parent_process_id INTEGER NOT NULL,
                        process_start_key INTEGER NOT NULL DEFAULT 0,
                        parent_process_start_key INTEGER NOT NULL DEFAULT 0,
                        creator_process_id INTEGER NOT NULL DEFAULT 0,
                        creation_method TEXT,
                        image_name TEXT NOT NULL,
                        image_path TEXT,
                        command_line TEXT,
                        started_at_ticks INTEGER NOT NULL,
                        exited_at_ticks INTEGER,
                        exit_code INTEGER,
                        is_alive INTEGER NOT NULL,
                        is_tracked_root INTEGER NOT NULL,
                        source INTEGER NOT NULL
                    );
                    CREATE TABLE file_events (
                        sequence INTEGER PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        action TEXT NOT NULL,
                        path TEXT NOT NULL,
                        process_name TEXT,
                        process_id INTEGER NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        sha256 TEXT,
                        can_extract INTEGER NOT NULL,
                        source INTEGER NOT NULL
                    );
                    INSERT INTO processes (
                        instance_key, process_id, parent_process_id, image_name, image_path,
                        command_line, started_at_ticks, is_alive, is_tracked_root, source)
                    VALUES ('p:4200:1', 4200, 4, 'sample.exe', 'C:\Users\admin\Desktop\sample.exe',
                        'sample.exe', $ticks, 0, 1, 0);
                    INSERT INTO file_events (
                        sequence, timestamp_utc, action, path, process_name, process_id, size_bytes, can_extract, source)
                    VALUES (1, $ts, 'Created', 'C:\Users\admin\Desktop\keep.txt', 'sample.exe', 4200, 12, 1, 0);
                    """;
                cmd.Parameters.AddWithValue("$ticks", seededTime.UtcTicks);
                cmd.Parameters.AddWithValue("$ts", seededTime.ToString("O", CultureInfo.InvariantCulture));
                cmd.ExecuteNonQuery();
            }

            Dictionary<string, CopiedInBaselineEntry> baseline;
            DateTime copiedTimestamp = new(2026, 6, 15, 12, 0, 0, DateTimeKind.Utc);
            byte[] unmodifiedBytes = "copied-in-unmodified-payload"u8.ToArray();
            byte[] modifiedInitialBytes = "copied-in-before-modification"u8.ToArray();
            byte[] modifiedAfterBytes = "copied-in-MODIFIED-by-sandbox-process!"u8.ToArray();

            using (var db = new SandboxTelemetryDatabase("sbx-v2-upgrade", "V2 Upgrade Box", dbPath, NullLogger.Instance))
            {
                // Pre-migration .bak-v2 backup must exist and schema_version must be upgraded to 3.
                Assert.True(File.Exists($"{dbPath}.bak-v2"));
                TelemetrySummaryResponse summary = db.GetSummary(
                    sandboxNameOverride: "V2 Upgrade Box",
                    isRunning: false,
                    isMonitoringEnabled: true,
                    canOfflineScan: true);
                Assert.Equal(1, summary.ProcessCount);
                Assert.Equal(1, summary.FileCount);

                db.RecordCopiedInFiles(
                [
                    new CopiedInBaselineFile(@"C:\Users\admin\Desktop\Project\readme.txt", unmodifiedBytes.Length, copiedTimestamp),
                    new CopiedInBaselineFile(@"C:\Users\admin\Desktop\Project\config.json", modifiedInitialBytes.Length, copiedTimestamp),
                ]);

                baseline = db.GetCopiedInBaselineFiles();
                Assert.Equal(2, baseline.Count);
            }

            using (var verifyConn = new SqliteConnection(connBuilder.ToString()))
            {
                verifyConn.Open();
                using SqliteCommand verCmd = verifyConn.CreateCommand();
                verCmd.CommandText = "SELECT value FROM meta WHERE key = 'schema_version';";
                Assert.Equal("8", Convert.ToString(verCmd.ExecuteScalar(), CultureInfo.InvariantCulture));
            }

            // 2. Run VhdxOfflineDiffer with the copied_in_files baseline:
            //    - unmodified copied-in file MUST be filtered out
            //    - modified copied-in file MUST still be reported
            //    - newly dropped file MUST still be reported
            string templateRoot = Path.Combine(tempRoot, "template");
            string activeRoot = Path.Combine(tempRoot, "active");
            Directory.CreateDirectory(templateRoot);
            Directory.CreateDirectory(Path.Combine(activeRoot, "Users", "admin", "Desktop", "Project"));

            string unmodifiedPath = Path.Combine(activeRoot, "Users", "admin", "Desktop", "Project", "readme.txt");
            string modifiedPath = Path.Combine(activeRoot, "Users", "admin", "Desktop", "Project", "config.json");
            string droppedPath = Path.Combine(activeRoot, "Users", "admin", "Desktop", "dropped-artifact.bin");

            File.WriteAllBytes(unmodifiedPath, unmodifiedBytes);
            File.SetLastWriteTimeUtc(unmodifiedPath, copiedTimestamp);

            File.WriteAllBytes(modifiedPath, modifiedAfterBytes);
            File.SetLastWriteTimeUtc(modifiedPath, copiedTimestamp.AddMinutes(2));

            File.WriteAllBytes(droppedPath, "real-sandbox-artifact"u8.ToArray());

            OfflineDiffResult diff = VhdxOfflineDiffer.DiffDirectories(
                templateRoot,
                activeRoot,
                createdAfterUtc: new DateTimeOffset(copiedTimestamp.AddHours(-1)),
                additionalExcludedPrefixes: null,
                copiedInBaselineFiles: baseline,
                cancellationToken: ct);

            Assert.DoesNotContain(
                diff.Files,
                f => string.Equals(f.Path, @"C:\Users\admin\Desktop\Project\readme.txt", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                diff.Files,
                f => string.Equals(f.Path, @"C:\Users\admin\Desktop\Project\config.json", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(
                diff.Files,
                f => string.Equals(f.Path, @"C:\Users\admin\Desktop\dropped-artifact.bin", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(0, diff.UnreadableFileCount);

            // Security software can block the host from reading a copied-in file. The scan then cannot prove that
            // the file is unchanged, so it stays in the list and is counted once.
            var hashedBaseline = new Dictionary<string, CopiedInBaselineEntry>(StringComparer.OrdinalIgnoreCase)
            {
                [@"C:\Users\admin\Desktop\Project\readme.txt"] = new(
                    unmodifiedBytes.Length,
                    copiedTimestamp,
                    Convert.ToHexStringLower(SHA256.HashData(unmodifiedBytes))),
            };
            using (new FileStream(unmodifiedPath, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                OfflineDiffResult blockedDiff = VhdxOfflineDiffer.DiffDirectories(
                    templateRoot,
                    activeRoot,
                    createdAfterUtc: new DateTimeOffset(copiedTimestamp.AddHours(-1)),
                    additionalExcludedPrefixes: null,
                    copiedInBaselineFiles: hashedBaseline,
                    guestAgentExecutablePath: @"C:\Users\admin\Desktop\Project\readme.txt",
                    expectedGuestAgentSha256: Convert.ToHexStringLower(SHA256.HashData(unmodifiedBytes)),
                    cancellationToken: ct);

                TelemetryFileEvent blocked = Assert.Single(
                    blockedDiff.Files,
                    f => string.Equals(f.Path, @"C:\Users\admin\Desktop\Project\readme.txt", StringComparison.OrdinalIgnoreCase));
                Assert.Null(blocked.Sha256);
                Assert.Equal(1, blockedDiff.UnreadableFileCount);
                Assert.Contains("readme.txt", blockedDiff.FirstReadError, StringComparison.Ordinal);

                // The alert about the guest agent says that the file could not be read, not that it was changed.
                Assert.True(blockedDiff.GuestAgentBinaryTampered);
                Assert.EndsWith(blockedDiff.FirstReadError!.Split("readme.txt: ")[1], blockedDiff.GuestAgentBinaryTamperDetail, StringComparison.Ordinal);
            }
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(tempRoot))
            {
                try
                {
                    Directory.Delete(tempRoot, recursive: true);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task PersistentRestartTelemetryIsolatesBootsMarksPriorExitedAndResetsCursorOnAgentRestart()
    {
        const string SandboxId = "sbx-round10-persistent-boots";
        const string SandboxName = "Persistent Boot Isolation Box";

        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorRound10Boots_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, SandboxId);

        try
        {
            // 1. Real GuestControlServer over TCP loopback reports a consistent non-empty AgentInstanceId
            //    across Ping, GetActiveProcesses, and GetTelemetry (including GuestTelemetryBatch.AgentInstanceId),
            //    and a second server instance generates a distinct AgentInstanceId.
            string agent1;
            string agent2;

            await using (var mountManager1 = new Plan9MountManager(startWinFspDispatcher: false))
            await using (GuestControlServer server1 = GuestControlServer.CreateForTcpLoopback(
                listenPort: 0,
                mountManager: mountManager1,
                ownsMountManager: false))
            {
                server1.Start();
                Assert.True(server1.IsRunning);
                Assert.NotNull(server1.LocalListenPort);

                using var client1 = new TcpClient { NoDelay = true };
                await client1.ConnectAsync(IPAddress.Loopback, server1.LocalListenPort.Value, ct);
                NetworkStream stream1 = client1.GetStream();

                GuestControlResponse ping1 = await SendGuestControlAsync(
                    stream1,
                    new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.Ping),
                    ct);
                Assert.True(ping1.Success, ping1.ErrorMessage);
                Assert.False(string.IsNullOrWhiteSpace(ping1.AgentInstanceId));
                Assert.Equal(server1.AgentInstanceId, ping1.AgentInstanceId);
                agent1 = ping1.AgentInstanceId;

                GuestControlResponse active1 = await SendGuestControlAsync(
                    stream1,
                    new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetActiveProcesses),
                    ct);
                Assert.True(active1.Success, active1.ErrorMessage);
                Assert.Equal(agent1, active1.AgentInstanceId);

                GuestControlResponse telemetry1 = await SendGuestControlAsync(
                    stream1,
                    new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.GetTelemetry, AfterSequence: 0),
                    ct);
                Assert.True(telemetry1.Success, telemetry1.ErrorMessage);
                Assert.NotNull(telemetry1.Telemetry);
                Assert.Equal(agent1, telemetry1.AgentInstanceId);
                Assert.Equal(agent1, telemetry1.Telemetry.AgentInstanceId);
            }

            await using (var mountManager2 = new Plan9MountManager(startWinFspDispatcher: false))
            await using (GuestControlServer server2 = GuestControlServer.CreateForTcpLoopback(
                listenPort: 0,
                mountManager: mountManager2,
                ownsMountManager: false))
            {
                server2.Start();
                Assert.True(server2.IsRunning);
                Assert.NotNull(server2.LocalListenPort);

                using var client2 = new TcpClient { NoDelay = true };
                await client2.ConnectAsync(IPAddress.Loopback, server2.LocalListenPort.Value, ct);
                NetworkStream stream2 = client2.GetStream();

                GuestControlResponse ping2 = await SendGuestControlAsync(
                    stream2,
                    new GuestControlRequest(Guid.NewGuid().ToString("N"), GuestControlCommands.Ping),
                    ct);
                Assert.True(ping2.Success, ping2.ErrorMessage);
                Assert.False(string.IsNullOrWhiteSpace(ping2.AgentInstanceId));
                Assert.Equal(server2.AgentInstanceId, ping2.AgentInstanceId);
                Assert.NotEqual(agent1, ping2.AgentInstanceId);
                agent2 = ping2.AgentInstanceId;
            }

            Guid vmId1 = Guid.NewGuid();
            Guid vmId2 = Guid.NewGuid();
            string agent3 = $"agent-restarted-{Guid.NewGuid():N}";
            DateTimeOffset t0 = new(2026, 12, 10, 9, 0, 0, TimeSpan.Zero);

            using (var db = new SandboxTelemetryDatabase(SandboxId, SandboxName, dbPath))
            {
                // 2. Boot #1 (vmId1, agent1): merge alive process (ProcessStartKey = 9999, Pid = 1234) + file events 1..5.
                Assert.Equal(0L, db.PreparePollCursor(SandboxName, vmId1, agent1));

                var boot1Batch = new GuestTelemetryBatch(
                    LastSequence: 5,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 1234,
                            ParentProcessId: 400,
                            ImageName: "boot1-worker.exe",
                            ImagePath: @"C:\Apps\boot1-worker.exe",
                            CommandLine: "\"C:\\Apps\\boot1-worker.exe\" --boot1",
                            StartedAtUtc: t0,
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: true,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 9999UL,
                            ParentProcessStartKey: 0UL),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(1, t0.AddSeconds(1), "Created", @"C:\Users\admin\Desktop\boot1-1.txt", "boot1-worker.exe", 1234, 16, null, true),
                        new TelemetryFileEvent(2, t0.AddSeconds(2), "Created", @"C:\Users\admin\Desktop\boot1-2.txt", "boot1-worker.exe", 1234, 16, null, true),
                        new TelemetryFileEvent(3, t0.AddSeconds(3), "Created", @"C:\Users\admin\Desktop\boot1-3.txt", "boot1-worker.exe", 1234, 16, null, true),
                        new TelemetryFileEvent(4, t0.AddSeconds(4), "Created", @"C:\Users\admin\Desktop\boot1-4.txt", "boot1-worker.exe", 1234, 16, null, true),
                        new TelemetryFileEvent(5, t0.AddSeconds(5), "Created", @"C:\Users\admin\Desktop\boot1-5.txt", "boot1-worker.exe", 1234, 16, null, true),
                    ],
                    Registry: [],
                    Network: [],
                    AgentInstanceId: agent1);

                db.MergeGuestBatch(SandboxName, boot1Batch, vmId1);
                Assert.Equal(5L, db.PreparePollCursor(SandboxName, vmId1, agent1));

                TelemetrySummaryResponse summaryBoot1 = db.GetSummary(
                    SandboxName,
                    isRunning: true,
                    isMonitoringEnabled: true,
                    canOfflineScan: false);
                Assert.Equal(1, summaryBoot1.ProcessCount);
                Assert.Equal(5, summaryBoot1.FileCount);
                Assert.True(summaryBoot1.LastSequence >= 5L);

                TelemetryPageResponse procPageBoot1 = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: SandboxId,
                    Tab: TelemetryPageTab.ProcessTree,
                    Page: 1,
                    PageSize: 20));
                TelemetryProcessRecord boot1AliveProcess = Assert.Single(procPageBoot1.Processes!);
                Assert.True(boot1AliveProcess.IsAlive);
                Assert.Equal(9999UL, boot1AliveProcess.ProcessStartKey);
                Assert.Equal(1234, boot1AliveProcess.ProcessId);

                // 3. Persistent sandbox stop: MarkRunningProcessesExited marks Boot #1 exited and bumps LastSequence.
                int markedExited = db.MarkRunningProcessesExited(t0.AddSeconds(30));
                Assert.Equal(1, markedExited);

                TelemetrySummaryResponse summaryAfterStop = db.GetSummary(
                    SandboxName,
                    isRunning: false,
                    isMonitoringEnabled: true,
                    canOfflineScan: true);
                Assert.True(summaryAfterStop.LastSequence > summaryBoot1.LastSequence);

                TelemetryPageResponse procPageAfterStop = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: SandboxId,
                    Tab: TelemetryPageTab.ProcessTree,
                    Page: 1,
                    PageSize: 20));
                TelemetryProcessRecord boot1ExitedProcess = Assert.Single(procPageAfterStop.Processes!);
                Assert.False(boot1ExitedProcess.IsAlive);
                Assert.NotNull(boot1ExitedProcess.ExitedAtUtc);

                // 4. Boot #2 (vmId2, agent2): PreparePollCursor resets to 0; merging the EXACT SAME
                //    ProcessStartKey = 9999 and Pid = 1234 with ZERO file/reg/net events preserves both boots
                //    and increments LastSequence for the process-only update.
                Assert.Equal(0L, db.PreparePollCursor(SandboxName, vmId2, agent2));

                var boot2ProcessOnlyBatch = new GuestTelemetryBatch(
                    LastSequence: 0,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 1234,
                            ParentProcessId: 400,
                            ImageName: "boot2-worker.exe",
                            ImagePath: @"C:\Apps\boot2-worker.exe",
                            CommandLine: "\"C:\\Apps\\boot2-worker.exe\" --boot2",
                            StartedAtUtc: t0.AddMinutes(5),
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: true,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 9999UL,
                            ParentProcessStartKey: 0UL),
                    ],
                    Files: [],
                    Registry: [],
                    Network: [],
                    AgentInstanceId: agent2);

                db.MergeGuestBatch(SandboxName, boot2ProcessOnlyBatch, vmId2);

                TelemetrySummaryResponse summaryBoot2 = db.GetSummary(
                    SandboxName,
                    isRunning: true,
                    isMonitoringEnabled: true,
                    canOfflineScan: false);
                Assert.Equal(2, summaryBoot2.ProcessCount);
                Assert.Equal(5, summaryBoot2.FileCount);
                Assert.True(summaryBoot2.LastSequence > summaryAfterStop.LastSequence);

                TelemetryPageResponse procPageBoot2 = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: SandboxId,
                    Tab: TelemetryPageTab.ProcessTree,
                    Page: 1,
                    PageSize: 20));
                Assert.Equal(2, procPageBoot2.TotalCount);

                TelemetryProcessRecord storedBoot1 = Assert.Single(
                    procPageBoot2.Processes!,
                    p => string.Equals(p.ImageName, "boot1-worker.exe", StringComparison.Ordinal));
                TelemetryProcessRecord storedBoot2 = Assert.Single(
                    procPageBoot2.Processes!,
                    p => string.Equals(p.ImageName, "boot2-worker.exe", StringComparison.Ordinal));
                Assert.False(storedBoot1.IsAlive);
                Assert.True(storedBoot2.IsAlive);
                Assert.Equal(1, storedBoot1.BootSeq);
                Assert.Equal(2, storedBoot2.BootSeq);
                Assert.Equal(9999UL, storedBoot1.ProcessStartKey);
                Assert.Equal(9999UL, storedBoot2.ProcessStartKey);

                // Verify BuildIndentedProcessRows disambiguates children across two boots sharing ProcessStartKey = 9999.
                var boot1Child = new TelemetryProcessRecord(
                    ProcessId: 2001,
                    ParentProcessId: 1234,
                    ImageName: "boot1-child.exe",
                    ImagePath: @"C:\Apps\boot1-child.exe",
                    CommandLine: null,
                    StartedAtUtc: t0.AddSeconds(8),
                    ExitedAtUtc: t0.AddSeconds(20),
                    ExitCode: 0,
                    IsAlive: false,
                    IsTrackedRoot: false,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: 10001UL,
                    ParentProcessStartKey: 9999UL,
                    BootSeq: 1);
                var boot2Child = new TelemetryProcessRecord(
                    ProcessId: 2002,
                    ParentProcessId: 1234,
                    ImageName: "boot2-child.exe",
                    ImagePath: @"C:\Apps\boot2-child.exe",
                    CommandLine: null,
                    StartedAtUtc: t0.AddMinutes(5).AddSeconds(8),
                    ExitedAtUtc: null,
                    ExitCode: null,
                    IsAlive: true,
                    IsTrackedRoot: false,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: 10002UL,
                    ParentProcessStartKey: 9999UL,
                    BootSeq: 2);

                List<(TelemetryProcessRecord Process, int Depth)> indented = SandboxTelemetryDatabase.BuildIndentedProcessRows(
                    [boot2Child, boot1Child, storedBoot2, storedBoot1]);
                Assert.Equal(4, indented.Count);
                Assert.Equal("boot1-worker.exe", indented[0].Process.ImageName);
                Assert.Equal(0, indented[0].Depth);
                Assert.Equal("boot1-child.exe", indented[1].Process.ImageName);
                Assert.Equal(1, indented[1].Depth);
                Assert.Equal("boot2-worker.exe", indented[2].Process.ImageName);
                Assert.Equal(0, indented[2].Depth);
                Assert.Equal("boot2-child.exe", indented[3].Process.ImageName);
                Assert.Equal(1, indented[3].Depth);

                // 5. Same-VM GuestAgent restart (vmId2, agent3): advance Boot #2 guest sequence to 5, then
                //    switch to agent3 on the SAME vmId2 -> cursor resets to 0 and Sequence = 1 (< 5) is ACCEPTED!
                var boot2AdvanceSeqBatch = new GuestTelemetryBatch(
                    LastSequence: 5,
                    Processes: [],
                    Files:
                    [
                        new TelemetryFileEvent(5, t0.AddMinutes(5).AddSeconds(12), "Created", @"C:\Users\admin\Desktop\boot2-before-restart.txt", "boot2-worker.exe", 1234, 32, null, true),
                    ],
                    Registry: [],
                    Network: [],
                    AgentInstanceId: agent2);
                db.MergeGuestBatch(SandboxName, boot2AdvanceSeqBatch, vmId2);
                Assert.Equal(5L, db.PreparePollCursor(SandboxName, vmId2, agent2));

                long cursorAfterAgentRestart = db.PreparePollCursor(SandboxName, vmId2, agent3);
                Assert.Equal(0L, cursorAfterAgentRestart);

                var agent3LowSeqBatch = new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes: [],
                    Files:
                    [
                        new TelemetryFileEvent(1, t0.AddMinutes(6), "Created", @"C:\Users\admin\Desktop\agent3-after-restart-seq1.txt", "boot2-worker.exe", 1234, 64, null, true),
                    ],
                    Registry: [],
                    Network: [],
                    AgentInstanceId: agent3);
                db.MergeGuestBatch(SandboxName, agent3LowSeqBatch, vmId2);

                Assert.Equal(1L, db.PreparePollCursor(SandboxName, vmId2, agent3));

                TelemetrySummaryResponse summaryAfterAgentRestart = db.GetSummary(
                    SandboxName,
                    isRunning: true,
                    isMonitoringEnabled: true,
                    canOfflineScan: false);
                Assert.Equal(2, summaryAfterAgentRestart.ProcessCount);
                Assert.Equal(7, summaryAfterAgentRestart.FileCount);

                TelemetryPageResponse filesAfterAgentRestart = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: SandboxId,
                    Tab: TelemetryPageTab.Files,
                    Page: 1,
                    PageSize: 20));
                Assert.Contains(
                    filesAfterAgentRestart.Files!,
                    f => string.Equals(f.Path, @"C:\Users\admin\Desktop\agent3-after-restart-seq1.txt", StringComparison.OrdinalIgnoreCase));
            }

            // Reopen WAL DB from disk to confirm cross-boot and post-restart durability.
            using var reopened = new SandboxTelemetryDatabase(SandboxId, SandboxName, dbPath);
            TelemetrySummaryResponse reopenedSummary = reopened.GetSummary(
                SandboxName,
                isRunning: false,
                isMonitoringEnabled: true,
                canOfflineScan: true);
            Assert.Equal(2, reopenedSummary.ProcessCount);
            Assert.Equal(7, reopenedSummary.FileCount);
            Assert.Equal(1L, reopened.PreparePollCursor(SandboxName, vmId2, agent3));
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                    // Best-effort temp cleanup.
                }
                catch (UnauthorizedAccessException)
                {
                    // Best-effort temp cleanup.
                }
            }
        }
    }

    [Fact]
    public async Task TelemetryCoordinatorEvictsStoppedAndIdleSqliteDatabasesAndReopensCleanly()
    {
        const string SandboxId = "sbx-perf-idle-evict";
        const string SandboxName = "Idle Eviction Lab";

        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorIdleEvict_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, SandboxId);

        try
        {
            using var configStore = new SandvisorConfigStore(workspace);
            configStore.EnsureDirectoryStructure();
            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var vhdx = new VhdxManager();
            await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
            var guestClient = new GuestControlClient();
            var runtime = new SandboxRuntimeCoordinator(configStore, hcs, hcn, vhdx, standby, guestClient, NullLogger.Instance);
            using var coordinator = new SandboxTelemetryCoordinator(configStore, guestClient, runtime)
            {
                IdleDatabaseTimeout = TimeSpan.FromMilliseconds(150),
            };

            var caller = new CallerIdentityInfo(
                Environment.ProcessId,
                ProcessTokenHelper.GetCurrentUserSid(),
                IsElevatedAdmin: true);

            // 1. Writing telemetry opens the SQLite database slot.
            var batch = new GuestTelemetryBatch(
                LastSequence: 1,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 4040,
                        ParentProcessId: 1000,
                        ImageName: "sample.exe",
                        ImagePath: @"C:\Samples\sample.exe",
                        CommandLine: "sample.exe",
                        StartedAtUtc: DateTimeOffset.UtcNow,
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: true,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: 40401),
                ],
                Files: [],
                Registry: [],
                Network: []);
            coordinator.MergeGuestBatch(SandboxId, SandboxName, batch, ownerSid: caller.Sid);
            Assert.Equal(1, coordinator.OpenDatabaseCount);

            // 2. MarkSandboxStopped marks running processes exited AND closes/evicts the SQLite connection immediately.
            coordinator.MarkSandboxStopped(SandboxId);
            Assert.Equal(0, coordinator.OpenDatabaseCount);

            // 3. Querying a stopped sandbox lazily re-opens the DB with durable data intact, then auto-evicts after IdleDatabaseTimeout.
            IpcResponse summaryResp = await coordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                SandboxId,
                caller,
                ct);
            Assert.True(summaryResp.Success, summaryResp.ErrorMessage);
            Assert.NotNull(summaryResp.TelemetrySummary);
            Assert.Equal(1, summaryResp.TelemetrySummary.ProcessCount);
            Assert.All(summaryResp.TelemetrySummary.GraphProcesses, static p => Assert.False(p.IsAlive));
            Assert.Equal(1, coordinator.OpenDatabaseCount);

            // Wait for the one-shot idle eviction timer to close and retire the stopped database.
            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(5);
            while (coordinator.OpenDatabaseCount > 0 && DateTimeOffset.UtcNow < deadline)
            {
                await Task.Delay(50, ct);
            }

            Assert.Equal(0, coordinator.OpenDatabaseCount);
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task IdleTelemetryPollingLazilyDefersSqliteCreationAndSkipsEmptyWalTransactionsWhilePreservingProcessLifecycle()
    {
        const string SandboxId = "eph-idle-sqlite-perf";
        const string SandboxName = "Idle Telemetry Perf Lab";

        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorIdleTelemetry_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, SandboxId);
        string walPath = dbPath + "-wal";

        Process? liveChild = null;
        try
        {
            using var configStore = new SandvisorConfigStore(workspace);
            configStore.EnsureDirectoryStructure();

            using var collector = new KernelTelemetryCollector(
                sessionName: $"SandvisorIdlePerfTest_{Guid.NewGuid():N}",
                enableEtwSession: false);
            await using var mountManager = new Plan9MountManager(startWinFspDispatcher: false);
            await using GuestControlServer guestServer = GuestControlServer.CreateForTcpLoopback(
                listenPort: 0,
                mountManager: mountManager,
                ownsMountManager: false,
                telemetryCollector: collector,
                ownsTelemetryCollector: false);
            guestServer.Start();
            int tcpPort = guestServer.LocalListenPort!.Value;

            var guestClient = new GuestControlClient(
                logger: NullLogger.Instance,
                customStreamConnector: async (_, token) =>
                {
                    var tcp = new TcpClient();
                    await tcp.ConnectAsync(IPAddress.Loopback, tcpPort, token).ConfigureAwait(false);
                    tcp.NoDelay = true;
                    return tcp.GetStream();
                });

            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var vhdx = new VhdxManager();
            await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
            var runtime = new SandboxRuntimeCoordinator(configStore, hcs, hcn, vhdx, standby, guestClient, NullLogger.Instance);
            using var coordinator = new SandboxTelemetryCoordinator(configStore, guestClient, runtime);

            Guid runtimeVmId = Guid.NewGuid();
            string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
            await using var rdpTunnel = new LoopbackHvSocketTunnel(
                static _ => Task.FromResult<Stream>(new MemoryStream()),
                authorizedUserSid: ownerSid);
            _ = rdpTunnel.Start();

            using var sessionHandle = new SafeHcsSystemHandle();
            var session = new ActiveSandboxSession(
                sandboxId: SandboxId,
                computeSystemId: runtimeVmId.ToString("D"),
                runtimeVmId: runtimeVmId,
                name: SandboxName,
                templateId: "tpl-idle-perf",
                lifecycleMode: LifecycleMode.Ephemeral,
                vhdxPath: Path.Combine(workspace, "eph.vhdx"),
                vmgsPath: Path.Combine(workspace, "eph.vmgs"),
                systemHandle: sessionHandle,
                rdpTunnel: rdpTunnel,
                networkEndpoint: null,
                effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                borderAccentHex: "#0071E3",
                guestUsername: SandvisorConstants.DefaultGuestUsername,
                protectedPasswordBase64: string.Empty,
                ownerSid: ownerSid,
                isTemplateMaintenance: false,
                maintenanceTemplateId: null,
                hasPlan9Device: false,
                canSaveVmState: false,
                initialProfileMounts: null,
                initialExtraShares: null,
                initialState: SandboxInstanceState.Running,
                startedAtUtc: DateTimeOffset.UtcNow,
                initialTelemetryEnabled: true);
            session.LastKnownAgentInstanceId = guestServer.AgentInstanceId;
            runtime.RegisterRunningSessionInternal(session);

            static long GetLiveFileLength(string path)
            {
                if (!File.Exists(path))
                {
                    return 0L;
                }

                using var fs = new FileStream(
                    path,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                return fs.Length;
            }

            var caller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: true);

            // 1. Repeated idle polls before any tracked process or event must NOT create SQLite files on disk.
            for (int i = 0; i < 3; i++)
            {
                await coordinator.PollRunningSessionAsync(session, ct);
            }

            Assert.False(File.Exists(dbPath));
            Assert.False(File.Exists(walPath));
            Assert.Equal(0, coordinator.OpenDatabaseCount);

            // 2. Start a real OS child process and track it as a root process -> DB lazily created on next poll.
            string cmdPath = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            liveChild = Process.Start(new ProcessStartInfo
            {
                FileName = cmdPath,
                Arguments = "/q /k",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            Assert.NotNull(liveChild);

            collector.RegisterTrackedRootProcess(liveChild.Id, cmdPath, "\"cmd.exe\" /q /k");

            // Not while the sandbox is about to hibernate: the guest keeps the event for the time after the resume.
            session.State = SandboxInstanceState.Draining;
            await coordinator.PollRunningSessionAsync(session, ct);
            Assert.False(File.Exists(dbPath));

            session.State = SandboxInstanceState.Running;
            await coordinator.PollRunningSessionAsync(session, ct);

            Assert.True(File.Exists(dbPath));
            Assert.Equal(1, coordinator.OpenDatabaseCount);

            IpcResponse summaryAlive = await coordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                SandboxId,
                caller,
                ct);
            Assert.True(summaryAlive.Success, summaryAlive.ErrorMessage);
            Assert.NotNull(summaryAlive.TelemetrySummary);
            Assert.Equal(1, summaryAlive.TelemetrySummary.ProcessCount);
            TelemetryProcessRecord trackedProc = Assert.Single(summaryAlive.TelemetrySummary.GraphProcesses);
            Assert.Equal(liveChild.Id, trackedProc.ProcessId);
            Assert.True(trackedProc.IsAlive);

            // Verify GuestControlServer omits unchanged processes when AfterProcessRevision matches current revision.
            GuestTelemetryBatch? initialWithRev = await guestClient.GetTelemetryAsync(
                runtimeVmId,
                afterSequence: 0,
                afterProcessRevision: null,
                cancellationToken: ct);
            Assert.NotNull(initialWithRev);
            Assert.NotNull(initialWithRev.ProcessRevision);
            Assert.Single(initialWithRev.Processes);

            GuestTelemetryBatch? unchangedBatch = await guestClient.GetTelemetryAsync(
                runtimeVmId,
                afterSequence: initialWithRev.LastSequence,
                afterProcessRevision: initialWithRev.ProcessRevision,
                cancellationToken: ct);
            Assert.NotNull(unchangedBatch);
            Assert.Equal(initialWithRev.ProcessRevision, unchangedBatch.ProcessRevision);
            Assert.Empty(unchangedBatch.Processes);
            Assert.Null(unchangedBatch.ProcessIconsBase64);

            // 3. Repeated idle polls must produce ZERO live WAL file growth / write transactions
            //    even while LastSequence == 0 and a tracked process has a cached icon.
            long walSizeBeforeIdle = GetLiveFileLength(walPath);
            long seqBeforeIdle = summaryAlive.TelemetrySummary.LastSequence;
            for (int i = 0; i < 5; i++)
            {
                await coordinator.PollRunningSessionAsync(session, ct);
            }

            long walSizeAfterIdle = GetLiveFileLength(walPath);
            Assert.Equal(walSizeBeforeIdle, walSizeAfterIdle);

            // 4. Exit the real child process with ZERO file/reg/net events -> ProcessRevision advances and IsAlive becomes false.
            liveChild.StandardInput.Close();
            Assert.True(liveChild.WaitForExit(10_000), "Child cmd.exe did not exit cleanly.");
            liveChild.Dispose();
            liveChild = null;

            await coordinator.PollRunningSessionAsync(session, ct);

            IpcResponse summaryExited = await coordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                SandboxId,
                caller,
                ct);
            Assert.True(summaryExited.Success, summaryExited.ErrorMessage);
            Assert.NotNull(summaryExited.TelemetrySummary);
            TelemetryProcessRecord exitedProc = Assert.Single(summaryExited.TelemetrySummary.GraphProcesses);
            Assert.False(exitedProc.IsAlive);
            Assert.NotNull(exitedProc.ExitedAtUtc);
            Assert.True(summaryExited.TelemetrySummary.LastSequence > seqBeforeIdle);

            // 5. Tier-A backward compatibility: legacy GuestAgent batch (ProcessRevision = null, unchanged full process list)
            //    must merge cleanly without bumping global sequence or writing redundant meta updates.
            long seqAfterExit = summaryExited.TelemetrySummary.LastSequence;
            long walSizeBeforeLegacyNoop = GetLiveFileLength(walPath);
            var legacyUnchangedBatch = new GuestTelemetryBatch(
                LastSequence: initialWithRev.LastSequence,
                Processes: [exitedProc],
                Files: [],
                Registry: [],
                Network: [],
                ProcessIconsBase64: initialWithRev.ProcessIconsBase64,
                AgentInstanceId: initialWithRev.AgentInstanceId,
                ProcessRevision: null);
            coordinator.MergeGuestBatch(SandboxId, SandboxName, legacyUnchangedBatch, runtimeVmId, ownerSid);

            long walSizeAfterLegacyNoop = GetLiveFileLength(walPath);
            Assert.Equal(walSizeBeforeLegacyNoop, walSizeAfterLegacyNoop);

            IpcResponse summaryAfterLegacy = await coordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                SandboxId,
                caller,
                ct);
            Assert.True(summaryAfterLegacy.Success, summaryAfterLegacy.ErrorMessage);
            Assert.Equal(seqAfterExit, summaryAfterLegacy.TelemetrySummary!.LastSequence);

            // 6. Regression: if GuestAgent restarts in-guest BEFORE the watcher updates session.LastKnownAgentInstanceId
            //    (so session.LastKnownAgentInstanceId still holds the old agent ID) AND its new ProcessRevision collides
            //    with the stale revision sent on poll #1, repeated polls must NOT revert SQLite back to the old agent ID
            //    or mark live processes from the restarted agent exited, and must still capture the restarted agent's process.
            using var restartedCollector = new KernelTelemetryCollector(
                sessionName: $"SandvisorIdlePerfRestarted_{Guid.NewGuid():N}",
                enableEtwSession: false);
            await using var restartedMountManager = new Plan9MountManager(startWinFspDispatcher: false);
            await using GuestControlServer restartedServer = GuestControlServer.CreateForTcpLoopback(
                listenPort: 0,
                mountManager: restartedMountManager,
                ownsMountManager: false,
                telemetryCollector: restartedCollector,
                ownsTelemetryCollector: false);
            restartedServer.Start();
            tcpPort = restartedServer.LocalListenPort!.Value;

            // Bump restartedCollector's ProcessRevision to 2 (exact collision with old agent) while keeping a live process.
            using Process? probeExitChild = Process.Start(new ProcessStartInfo
            {
                FileName = cmdPath,
                Arguments = "/c exit 0",
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            Assert.NotNull(probeExitChild);
            restartedCollector.RegisterTrackedRootProcess(probeExitChild.Id, cmdPath, "\"cmd.exe\" /c exit 0");
            _ = restartedCollector.DrainOrGetSince(0, restartedServer.AgentInstanceId); // rev = 1
            Assert.True(probeExitChild.WaitForExit(10_000));

            liveChild = Process.Start(new ProcessStartInfo
            {
                FileName = cmdPath,
                Arguments = "/q /k",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            Assert.NotNull(liveChild);
            int restartedLivePid = liveChild.Id;
            restartedCollector.RegisterTrackedRootProcess(restartedLivePid, cmdPath, "\"cmd.exe\" /q /k --restarted-live");
            _ = restartedCollector.DrainOrGetSince(0, restartedServer.AgentInstanceId); // rev = 2 (exact collision!)

            // Poll #1 detects restart + colliding revision while session.LastKnownAgentInstanceId is STILL the old agent!
            await coordinator.PollRunningSessionAsync(session, ct);
            // Poll #2 fetches the restarted agent's live process without reverting DB back to old agent!
            await coordinator.PollRunningSessionAsync(session, ct);
            // Poll #3 (still with stale session.LastKnownAgentInstanceId) must NOT revert DB or mark restartedLivePid exited!
            await coordinator.PollRunningSessionAsync(session, ct);

            IpcResponse summaryAfterRestart = await coordinator.HandleGetSandboxTelemetrySummaryAsync(
                Guid.NewGuid().ToString("N"),
                SandboxId,
                caller,
                ct);
            Assert.True(summaryAfterRestart.Success, summaryAfterRestart.ErrorMessage);
            TelemetryProcessRecord liveAfterRestart = Assert.Single(
                summaryAfterRestart.TelemetrySummary!.GraphProcesses,
                p => p.ProcessId == restartedLivePid
                    && string.Equals(p.CommandLine, "\"cmd.exe\" /q /k --restarted-live", StringComparison.Ordinal));
            Assert.True(liveAfterRestart.IsAlive);
        }
        finally
        {
            if (liveChild is not null)
            {
                try
                {
                    if (!liveChild.HasExited)
                    {
                        liveChild.Kill(entireProcessTree: true);
                    }
                }
                catch (InvalidOperationException)
                {
                }
                catch (System.ComponentModel.Win32Exception)
                {
                }

                liveChild.Dispose();
            }

            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task SecurityAuditTelemetryQuotaCpDifferAndWatcherResilienceIntegration()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorSecAuditTrack4_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dbPath = Path.Combine(workspace, "telemetry-hardening.db");

        try
        {
            // 1. F-03: Ingest text truncation, iterative deep tree (no stack overflow, depth <= 64),
            //    CandidateTimelineIndex O(N log N) equivalence on >16 recycled PIDs, decoy-event quota defense, and BuildSnapshot budget.
            DateTimeOffset baseTime = new(2026, 7, 1, 10, 0, 0, TimeSpan.Zero);
            string hugePath = @"C:\Users\admin\" + new string('a', 5000) + ".exe";
            string hugeCmdLine = new string('x', 8000);
            string hugeValueData = new string('v', 8000);

            using (var db = new SandboxTelemetryDatabase("sbx-track4", "Track 4 Box", dbPath, NullLogger.Instance))
            {
                var hugeBatch = new GuestTelemetryBatch(
                    LastSequence: 2,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 1001,
                            ParentProcessId: 4,
                            ImageName: new string('n', 500),
                            ImagePath: hugePath,
                            CommandLine: hugeCmdLine,
                            StartedAtUtc: baseTime,
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: true,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 1001UL,
                            CreationMethod: new string('m', 120)),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(1, baseTime, new string('C', 100), hugePath, new string('p', 400), 1001, 64, null, true),
                    ],
                    Registry:
                    [
                        new TelemetryRegistryEvent(2, baseTime, "SetValue", @"HKCU\" + new string('k', 4000), new string('w', 400), hugeValueData, new string('p', 400), 1001, false),
                    ],
                    Network: [],
                    AgentInstanceId: "agent-valid_01:ok");

                db.MergeGuestBatch("Track 4 Box", hugeBatch, Guid.NewGuid());
                SandboxTelemetrySnapshot snap = db.BuildSnapshot("Track 4 Box", isRunning: true, isMonitoringEnabled: true, canOfflineScan: false, afterSequence: null);
                TelemetryProcessRecord proc = Assert.Single(snap.Processes);
                Assert.True(proc.ImageName.Length <= 260);
                Assert.True(proc.ImagePath!.Length <= 2048);
                Assert.True(proc.CommandLine!.Length <= 4096);
                Assert.True(proc.CreationMethod!.Length <= 64);
                Assert.True(Assert.Single(snap.Files).Path.Length <= 2048);
                TelemetryRegistryEvent reg = Assert.Single(snap.Registry);
                Assert.True(reg.KeyPath.Length <= 2048);
                Assert.True(reg.ValueData!.Length <= 4096);

                // Spoofed-live processes + tiny decoy event cannot defeat rolling quota (prunes processes down to safety floor).
                List<TelemetryProcessRecord> floodProcs = new(250);
                for (int i = 0; i < 250; i++)
                {
                    floodProcs.Add(new TelemetryProcessRecord(
                        ProcessId: 2000 + i,
                        ParentProcessId: 1001,
                        ImageName: $"proc{i}.exe",
                        ImagePath: $@"C:\Apps\proc{i}.exe",
                        CommandLine: new string('z', 3000),
                        StartedAtUtc: baseTime.AddSeconds(i + 1),
                        ExitedAtUtc: null,
                        ExitCode: null,
                        IsAlive: true,
                        IsTrackedRoot: false,
                        Source: TelemetrySource.LiveKernel,
                        ProcessStartKey: (ulong)(20000 + i)));
                }

                db.MergeGuestBatch(
                    "Track 4 Box",
                    new GuestTelemetryBatch(3, floodProcs, [], [], [], AgentInstanceId: "agent-valid_01:ok"),
                    Guid.Empty,
                    maxStorageBytes: 64 * 1024);
                db.EnforceRollingQuotaNow(maxStorageBytes: 64 * 1024);
                TelemetrySummaryResponse postQuota = db.GetSummary("Track 4 Box", isRunning: true, isMonitoringEnabled: true, canOfflineScan: false);
                Assert.True(postQuota.ProcessCount < 251, $"Expected spoofed-live process pruning below 251, got {postQuota.ProcessCount}");
                Assert.True(postQuota.ProcessCount >= 100, $"Expected safety floor of 100 retained processes, got {postQuota.ProcessCount}");
            }

            // Iterative process tree handles 4,000-deep chain without StackOverflowException and clamps depth at 64.
            var deepChain = new List<TelemetryProcessRecord>(4000);
            for (int i = 0; i < 4000; i++)
            {
                deepChain.Add(new TelemetryProcessRecord(
                    ProcessId: 100 + i,
                    ParentProcessId: i == 0 ? 0 : 99 + i,
                    ImageName: $"n{i}.exe",
                    ImagePath: null,
                    CommandLine: null,
                    StartedAtUtc: baseTime.AddMilliseconds(i),
                    ExitedAtUtc: null,
                    ExitCode: null,
                    IsAlive: true,
                    IsTrackedRoot: i == 0,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: (ulong)(1000 + i),
                    ParentProcessStartKey: i == 0 ? 0UL : (ulong)(999 + i)));
            }

            List<(TelemetryProcessRecord Process, int Depth)> deepRows = SandboxTelemetryDatabase.BuildIndentedProcessRows(deepChain);
            Assert.Equal(4000, deepRows.Count);
            Assert.Equal(0, deepRows[0].Depth);
            Assert.Equal(64, deepRows[^1].Depth);

            // CandidateTimelineIndex (>16 recycled PIDs) preserves exact alive-at-spawn parent attribution.
            var recycled = new List<TelemetryProcessRecord>();
            for (int i = 0; i < 24; i++)
            {
                bool staysAliveLong = i == 10;
                recycled.Add(new TelemetryProcessRecord(
                    ProcessId: 777,
                    ParentProcessId: 0,
                    ImageName: $"recycled_{i}.exe",
                    ImagePath: null,
                    CommandLine: null,
                    StartedAtUtc: baseTime.AddSeconds(i * 10),
                    ExitedAtUtc: staysAliveLong ? baseTime.AddSeconds(500) : baseTime.AddSeconds(i * 10 + 1),
                    ExitCode: 0,
                    IsAlive: false,
                    IsTrackedRoot: false,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: (ulong)(77700 + i)));
            }

            // Spawn child at t=235s: PID 777 instance #23 exited at t=231s, whereas instance #10 was STILL alive until t=500s!
            recycled.Add(new TelemetryProcessRecord(
                ProcessId: 888,
                ParentProcessId: 777,
                ImageName: "child_of_10.exe",
                ImagePath: null,
                CommandLine: null,
                StartedAtUtc: baseTime.AddSeconds(235),
                ExitedAtUtc: null,
                ExitCode: null,
                IsAlive: true,
                IsTrackedRoot: false,
                Source: TelemetrySource.LiveKernel,
                ProcessStartKey: 88800UL));

            List<(TelemetryProcessRecord Process, int Depth)> recycledRows = SandboxTelemetryDatabase.BuildIndentedProcessRows(recycled);
            int idxParent10 = recycledRows.FindIndex(static r => r.Process.ImageName == "recycled_10.exe");
            int idxChild = recycledRows.FindIndex(static r => r.Process.ImageName == "child_of_10.exe");
            Assert.Equal(idxParent10 + 1, idxChild);
            Assert.Equal(1, recycledRows[idxChild].Depth);

            // 2. F-04: AgentInstanceId/Version validation, restart rate limiter, and ActivityLogStore memory caps.
            Assert.True(GuestControlClient.TryNormalizeAgentInstanceId("abc-123_45.67:89", out string? goodAgentId));
            Assert.Equal("abc-123_45.67:89", goodAgentId);
            Assert.False(GuestControlClient.TryNormalizeAgentInstanceId(new string('a', 129), out _));
            Assert.False(GuestControlClient.TryNormalizeAgentInstanceId("bad\r\nid", out _));
            Assert.True(GuestControlClient.TryNormalizeGuestAgentVersion("1.5.1-rc.1", out string? goodVer));
            Assert.Equal("1.5.1-rc.1", goodVer);
            Assert.False(GuestControlClient.TryNormalizeGuestAgentVersion("1.5.1 bad space", out _));
            Assert.False(GuestControlClient.TryNormalizeGuestAgentVersion(new string('1', 65), out _));

            using var dummyHcs = new SafeHcsSystemHandle();
            await using var dummyTunnel = new LoopbackHvSocketTunnel(
                static _ => Task.FromResult<Stream>(Stream.Null),
                allowedProcessIds: [Environment.ProcessId]);
            var limiterSession = new ActiveSandboxSession(
                sandboxId: "sbx-rl",
                computeSystemId: "vm-rl",
                runtimeVmId: Guid.NewGuid(),
                name: "RateLimit Box",
                templateId: "tpl-1",
                lifecycleMode: LifecycleMode.Ephemeral,
                vhdxPath: Path.Combine(workspace, "rl.vhdx"),
                vmgsPath: Path.Combine(workspace, "rl.vmgs"),
                systemHandle: dummyHcs,
                rdpTunnel: dummyTunnel,
                networkEndpoint: null,
                effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                borderAccentHex: "#0066CC",
                guestUsername: "admin",
                protectedPasswordBase64: string.Empty,
                ownerSid: "S-1-5-21-1-2-3-1001",
                isTemplateMaintenance: false,
                maintenanceTemplateId: null,
                hasPlan9Device: false,
                canSaveVmState: false,
                initialProfileMounts: null,
                initialExtraShares: null,
                initialState: SandboxInstanceState.Running,
                startedAtUtc: baseTime);

            Assert.True(limiterSession.TryConsumeAgentRestartBudget("inst-1", baseTime));
            Assert.True(limiterSession.TryConsumeAgentRestartBudget("inst-1", baseTime.AddSeconds(1))); // idempotent same ID
            Assert.False(limiterSession.TryConsumeAgentRestartBudget("inst-2", baseTime.AddSeconds(5))); // <15s cooldown
            Assert.True(limiterSession.TryConsumeAgentRestartBudget("inst-2", baseTime.AddSeconds(16)));
            Assert.True(limiterSession.TryConsumeAgentRestartBudget("inst-3", baseTime.AddSeconds(32)));
            Assert.True(limiterSession.TryConsumeAgentRestartBudget("inst-4", baseTime.AddSeconds(48)));
            Assert.True(limiterSession.TryConsumeAgentRestartBudget("inst-5", baseTime.AddSeconds(64)));
            Assert.False(limiterSession.TryConsumeAgentRestartBudget("inst-6", baseTime.AddSeconds(80))); // 5-in-5m cap reached
            Assert.True(limiterSession.TryConsumeAgentRestartBudget("inst-6", baseTime.AddMinutes(5).AddSeconds(2))); // window expired

            var activityStore = new ActivityLogStore(capacity: 500);
            long opId = activityStore.StartOperation(ActivityCategory.System, new string('T', 600), new string('D', 2000), diagnosticTrace: new string('X', 8000));
            activityStore.UpdateOperationProgress(opId, updatedDetail: new string('U', 2000), diagnosticTrace: new string('Y', 8000));
            ActivityLogEntry cappedEntry = Assert.Single(activityStore.GetSnapshot());
            Assert.Equal(256, cappedEntry.Title.Length);
            Assert.Equal(1024, cappedEntry.Detail!.Length);
            Assert.Equal(4096, cappedEntry.DiagnosticTrace!.Length);

            // 3. F-10 & F-12: Canonical guest path resolution, strict relative entry validation, and ReceiveGuestResponseAsync wrapping.
            Assert.True(SandboxExecCoordinator.TryResolveCanonicalGuestPath(
                @"Desktop\report.txt",
                @"C:\Users\admin",
                excludedPrefixes: [@"C:\ProgramData\SandvisorAgent"],
                out string resolvedRel,
                out _,
                out _));
            Assert.Equal(@"C:\Users\admin\Desktop\report.txt", resolvedRel);
            Assert.False(SandboxExecCoordinator.TryResolveCanonicalGuestPath(@"\\server\share\x", @"C:\Users\admin", null, out _, out _, out _));
            Assert.False(SandboxExecCoordinator.TryResolveCanonicalGuestPath(@"C:\Users\admin\file.txt:ads", @"C:\Users\admin", null, out _, out _, out _));
            Assert.False(SandboxExecCoordinator.TryResolveCanonicalGuestPath(@"C:relative.txt", @"C:\Users\admin", null, out _, out _, out _));
            Assert.False(SandboxExecCoordinator.TryResolveCanonicalGuestPath(@"C:\ProgramData\SandvisorAgent\agent.exe", @"C:\Users\admin", [@"C:\ProgramData\SandvisorAgent"], out _, out _, out _));

            Assert.Equal(" leading space.txt", SandboxExecCoordinator.ValidateRelativeEntryPath(" leading space.txt"));
            Assert.Throws<UnauthorizedAccessException>(() => SandboxExecCoordinator.ValidateRelativeEntryPath("trailing "));
            Assert.Throws<UnauthorizedAccessException>(() => SandboxExecCoordinator.ValidateRelativeEntryPath("trailing."));
            Assert.Throws<UnauthorizedAccessException>(() => SandboxExecCoordinator.ValidateRelativeEntryPath("sub\\CON.txt"));
            Assert.Throws<UnauthorizedAccessException>(() => SandboxExecCoordinator.ValidateRelativeEntryPath("sub\\NUL"));
            Assert.Throws<UnauthorizedAccessException>(() => SandboxExecCoordinator.ValidateRelativeEntryPath(string.Join('\\', Enumerable.Repeat("d", 65))));

            // Malformed JSON and oversized frame length prefix both convert to IOException inside ReceiveGuestResponseAsync.
            byte[] badJsonPayload = "{not valid json"u8.ToArray();
            using (var badJsonStream = new MemoryStream())
            {
                byte[] lenPrefix = new byte[4];
                System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(lenPrefix, badJsonPayload.Length);
                badJsonStream.Write(lenPrefix);
                badJsonStream.Write(badJsonPayload);
                badJsonStream.Position = 0;
                await Assert.ThrowsAsync<IOException>(() => GuestControlClient.ReceiveGuestResponseAsync(badJsonStream, ct));
            }

            using (var hugeFrameStream = new MemoryStream())
            {
                byte[] lenPrefix = new byte[4];
                System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(lenPrefix, IpcFraming.MaxFrameSizeBytes + 1024);
                hugeFrameStream.Write(lenPrefix);
                hugeFrameStream.Position = 0;
                await Assert.ThrowsAsync<IOException>(() => GuestControlClient.ReceiveGuestResponseAsync(hugeFrameStream, ct));
            }

            // 4. F-15 Part 2 & F-11: Copied-in SHA-256 tamper detection (same size + same mtime) & round-robin BFS fairness.
            string diffTemplateRoot = Path.Combine(workspace, "diff-tpl");
            string diffActiveRoot = Path.Combine(workspace, "diff-active");
            Directory.CreateDirectory(Path.Combine(diffTemplateRoot, "Users", "admin", "Desktop"));
            Directory.CreateDirectory(Path.Combine(diffActiveRoot, "Users", "admin", "Desktop"));
            Directory.CreateDirectory(Path.Combine(diffActiveRoot, "ProgramData", "AppOut"));

            byte[] originalBytes = "AAAABBBBCCCCDDDD"u8.ToArray();
            byte[] tamperedSameSizeBytes = "ZZZZYYYYXXXXWWWW"u8.ToArray();
            string originalSha256 = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(originalBytes));
            string tamperedSha256 = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(tamperedSameSizeBytes));
            DateTime fixedMtime = new(2026, 7, 1, 12, 0, 0, DateTimeKind.Utc);

            string untouchedFile = Path.Combine(diffActiveRoot, "Users", "admin", "Desktop", "clean.bin");
            string tamperedFile = Path.Combine(diffActiveRoot, "Users", "admin", "Desktop", "tampered.bin");
            string programDataArtifact = Path.Combine(diffActiveRoot, "ProgramData", "AppOut", "drop.txt");
            await File.WriteAllBytesAsync(untouchedFile, originalBytes, ct);
            await File.WriteAllBytesAsync(tamperedFile, tamperedSameSizeBytes, ct);
            await File.WriteAllTextAsync(programDataArtifact, "artifact-in-programdata", ct);
            File.SetLastWriteTimeUtc(untouchedFile, fixedMtime);
            File.SetLastWriteTimeUtc(tamperedFile, fixedMtime);

            var copiedBaseline = new Dictionary<string, CopiedInBaselineEntry>(StringComparer.OrdinalIgnoreCase)
            {
                [@"C:\Users\admin\Desktop\clean.bin"] = new CopiedInBaselineEntry(originalBytes.Length, fixedMtime, originalSha256),
                [@"C:\Users\admin\Desktop\tampered.bin"] = new CopiedInBaselineEntry(originalBytes.Length, fixedMtime, originalSha256),
            };

            OfflineDiffResult diff = VhdxOfflineDiffer.DiffDirectories(
                diffTemplateRoot,
                diffActiveRoot,
                createdAfterUtc: new DateTimeOffset(fixedMtime.AddHours(-1)),
                additionalExcludedPrefixes: null,
                copiedInBaselineFiles: copiedBaseline,
                cancellationToken: ct);

            Assert.DoesNotContain(diff.Files, f => string.Equals(f.Path, @"C:\Users\admin\Desktop\clean.bin", StringComparison.OrdinalIgnoreCase));
            TelemetryFileEvent tamperedEvent = Assert.Single(diff.Files, f => string.Equals(f.Path, @"C:\Users\admin\Desktop\tampered.bin", StringComparison.OrdinalIgnoreCase));
            Assert.Equal("Modified", tamperedEvent.Action);
            Assert.Equal(tamperedSha256, tamperedEvent.Sha256);
            Assert.Contains(diff.Files, f => string.Equals(f.Path, @"C:\ProgramData\AppOut\drop.txt", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    private static async Task<GuestControlResponse> SendGuestControlAsync(
        Stream stream,
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        await IpcFraming.SendAsync(
            stream,
            request,
            SandvisorIpcJsonContext.Default.GuestControlRequest,
            cancellationToken).ConfigureAwait(false);

        GuestControlResponse? response = await IpcFraming.ReceiveAsync(
            stream,
            SandvisorIpcJsonContext.Default.GuestControlResponse,
            cancellationToken).ConfigureAwait(false);

        Assert.NotNull(response);
        return response;
    }

    [Fact]
    public async Task Round2SecurityTelemetryBatchCapsLegacyReadBoundsAndExtractLimitsWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorRound2Tel_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, "sbx-r2-tel");

        try
        {
            using (var db = new SandboxTelemetryDatabase("sbx-r2-tel", "Round2 Tel", dbPath, NullLogger.Instance))
            {
                // 1. F-05: Per-batch caps bound icon and file-event ingestion per MergeGuestBatch call.
                var bogusIcons = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < SandboxTelemetryDatabase.MaxBatchProcessIcons + 100; i++)
                {
                    bogusIcons[$@"C:\App\bogus-{i}.exe"] = "not-a-png";
                }

                var manyFiles = new List<TelemetryFileEvent>(SandboxTelemetryDatabase.MaxBatchFileEvents + 200);
                DateTimeOffset now = DateTimeOffset.UtcNow;
                for (int i = 0; i < SandboxTelemetryDatabase.MaxBatchFileEvents + 200; i++)
                {
                    manyFiles.Add(new TelemetryFileEvent(
                        Sequence: i + 1,
                        TimestampUtc: now,
                        Action: "Created",
                        Path: $@"C:\Users\admin\Desktop\f-{i}.bin",
                        ProcessName: "dropper.exe",
                        ProcessId: 1234,
                        SizeBytes: 0,
                        Sha256: null,
                        CanExtract: true,
                        Source: TelemetrySource.LiveKernel));
                }

                db.MergeGuestBatch(
                    "Round2 Tel",
                    new GuestTelemetryBatch(
                        Processes: [],
                        Files: manyFiles,
                        Registry: [],
                        Network: [],
                        LastSequence: manyFiles.Count,
                        ProcessIconsBase64: bogusIcons));

                // 2. F-07 & F-08: GetExtractableArtifactPaths applies a hard SQL LIMIT instead of enumerating unbounded rows.
                List<string> extractable = db.GetExtractableArtifactPaths();
                Assert.Equal(SandboxTelemetryDatabase.DefaultMaxExtractableArtifactPaths, extractable.Count);

                TelemetrySummaryResponse summary = db.GetSummary(
                    sandboxNameOverride: "Round2 Tel",
                    isRunning: true,
                    isMonitoringEnabled: true,
                    canOfflineScan: false);
                Assert.Equal(SandboxTelemetryDatabase.MaxBatchFileEvents, summary.FileCount);
            }

            // 3. F-09: Legacy DB rows with oversized strings are clamped non-destructively on read.
            var connBuilder = new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false };
            using (var rawConn = new SqliteConnection(connBuilder.ToString()))
            {
                rawConn.Open();
                using SqliteCommand insertCmd = rawConn.CreateCommand();
                insertCmd.CommandText = """
                    INSERT INTO processes (
                        instance_key, process_id, parent_process_id,
                        process_start_key, parent_process_start_key, creator_process_id, creation_method,
                        image_name, image_path, command_line,
                        started_at_ticks, exited_at_ticks, exit_code, is_alive, is_tracked_root, source)
                    VALUES (
                        'legacy-huge', 4242, 4,
                        0, 0, 0, 'legacy',
                        'huge.exe', @hugePath, @hugeCmd,
                        @ticks, NULL, NULL, 1, 0, 0);
                    """;
                insertCmd.Parameters.AddWithValue("@hugePath", @"C:\legacy\" + new string('p', 12_000));
                insertCmd.Parameters.AddWithValue("@hugeCmd", new string('c', 32_000));
                insertCmd.Parameters.AddWithValue("@ticks", DateTimeOffset.UtcNow.UtcTicks);
                insertCmd.ExecuteNonQuery();
            }

            using (var reopened = new SandboxTelemetryDatabase("sbx-r2-tel", "Round2 Tel", dbPath, NullLogger.Instance))
            {
                TelemetryPageResponse page = reopened.QueryPage(
                    new TelemetryPageQueryRequest(
                        SandboxId: "sbx-r2-tel",
                        Tab: TelemetryPageTab.ProcessTree,
                        Page: 1,
                        PageSize: 50));

                TelemetryProcessRecord hugeProc = Assert.Single(page.Processes!, static p => p.ProcessId == 4242);
                Assert.True(hugeProc.ImagePath!.Length <= 2048);
                Assert.True(hugeProc.CommandLine!.Length <= 4096);
            }

            // 4. Round 2 Review #1: KernelTelemetryCollector.DrainOrGetSince paginates bursts > 4,000 events
            //    via a shared sequence watermark so zero events are dropped and GetTelemetry never livelocks.
            using (var collector = new KernelTelemetryCollector(
                sessionName: $"SandvisorRound2Paged_{Guid.NewGuid():N}",
                enableEtwSession: false))
            {
                collector.SetTelemetryEnabled(true);
                collector.RegisterTrackedRootProcess(7777, @"C:\Apps\installer.exe", "installer.exe /S");

                const int BurstFiles = KernelTelemetryCollector.MaxDrainEventsPerCategory + 1_200;
                int expectedRegistry = 0;
                for (int i = 0; i < BurstFiles; i++)
                {
                    collector.RecordFileEvent("Created", $@"C:\Users\admin\Desktop\burst-{i}.txt", processId: 7777, sizeBytes: 16);
                    if (i % 20 == 0)
                    {
                        collector.RecordRegistryEvent("SetValue", $@"HKCU\Software\BurstTest\K{i}", "V", "data", processId: 7777);
                        expectedRegistry++;
                    }
                }

                string pagedDbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, "sbx-r2-paged");
                try
                {
                    using var pagedDb = new SandboxTelemetryDatabase("sbx-r2-paged", "Round2 Paged", pagedDbPath, NullLogger.Instance);
                    long afterSeq = 0;
                    long? afterProcRev = null;
                    int pages = 0;
                    int totalDrainedFiles = 0;
                    int totalDrainedReg = 0;

                    while (pages < 10)
                    {
                        GuestTelemetryBatch batch = collector.DrainOrGetSince(afterSeq, "agent-paged", afterProcRev);
                        Assert.True(batch.Files.Count <= KernelTelemetryCollector.MaxDrainEventsPerCategory);
                        Assert.True(batch.Registry.Count <= KernelTelemetryCollector.MaxDrainEventsPerCategory);

                        if (batch.Files.Count == 0 && batch.Registry.Count == 0 && batch.LastSequence <= afterSeq)
                        {
                            break;
                        }

                        byte[] wireJson = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(
                            new GuestControlResponse("p", true, Telemetry: batch),
                            SandvisorIpcJsonContext.Default.GuestControlResponse);
                        GuestControlClient.ValidateGuestControlResponseJson(wireJson, GuestControlCommands.GetTelemetry);

                        pagedDb.MergeGuestBatch("Round2 Paged", batch);
                        totalDrainedFiles += batch.Files.Count;
                        totalDrainedReg += batch.Registry.Count;
                        Assert.True(batch.LastSequence > afterSeq);
                        afterSeq = batch.LastSequence;
                        afterProcRev = batch.ProcessRevision;
                        pages++;
                    }

                    Assert.True(pages >= 2, $"Expected multi-page drain for {BurstFiles} files, got {pages} page(s).");
                    Assert.Equal(BurstFiles, totalDrainedFiles);
                    Assert.Equal(expectedRegistry, totalDrainedReg);

                    TelemetrySummaryResponse pagedSummary = pagedDb.GetSummary("Round2 Paged", isRunning: true, isMonitoringEnabled: true, canOfflineScan: false);
                    Assert.Equal(BurstFiles, pagedSummary.FileCount);
                    Assert.Equal(expectedRegistry, pagedSummary.RegistryCount);
                }
                finally
                {
                    SandboxTelemetryDatabase.DeleteDatabaseFiles(pagedDbPath);
                }
            }
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
            }
        }

        await Task.CompletedTask;
        Assert.False(ct.IsCancellationRequested);
    }

    [Fact]
    public async Task Round3And4TelemetryControlCharPathsCopiedInCapAndCorruptSafeOrphanSweepWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorR34Tel_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            // 1. R4-04: Control characters (NUL, LF, CR, TAB) in guest file paths are rejected by
            //    SandboxTelemetryCoordinator.TryMapGuestPathIntoVolume AND by SandboxTelemetryDatabase ingestion.
            string volumeRoot = Path.Combine(workspace, "mounted-vol");
            Directory.CreateDirectory(volumeRoot);
            Assert.Null(SandboxTelemetryCoordinator.TryMapGuestPathIntoVolume(volumeRoot, "C:\\Users\\admin\\evil\0.txt"));
            Assert.Null(SandboxTelemetryCoordinator.TryMapGuestPathIntoVolume(volumeRoot, "C:\\Users\\admin\\evil\n.txt"));
            Assert.Null(SandboxTelemetryCoordinator.TryMapGuestPathIntoVolume(volumeRoot, "C:\\Users\\admin\\evil\t.txt"));
            Assert.Equal(
                Path.Combine(volumeRoot, "Users", "admin", "clean.txt"),
                SandboxTelemetryCoordinator.TryMapGuestPathIntoVolume(volumeRoot, @"C:\Users\admin\clean.txt"));

            string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, "sbx-r404");
            using (var db = new SandboxTelemetryDatabase("sbx-r404", "R404 Box", dbPath, NullLogger.Instance))
            {
                DateTimeOffset now = DateTimeOffset.UtcNow;
                db.MergeGuestBatch(
                    "R404 Box",
                    new GuestTelemetryBatch(
                        Processes: [],
                        Files:
                        [
                            new TelemetryFileEvent(1, now, "Created", "C:\\Users\\admin\\bad\0file.exe", "bad.exe", 100, 10, null, true, TelemetrySource.LiveKernel),
                            new TelemetryFileEvent(2, now, "Created", "C:\\Users\\admin\\bad\r\nfile.exe", "bad.exe", 100, 10, null, true, TelemetrySource.LiveKernel),
                            new TelemetryFileEvent(3, now, "Created", @"C:\Users\admin\good.exe", "good.exe", 100, 10, null, true, TelemetrySource.LiveKernel),
                        ],
                        Registry: [],
                        Network: [],
                        LastSequence: 3));

                List<string> extractable = db.GetExtractableArtifactPaths();
                string onlyPath = Assert.Single(extractable);
                Assert.Equal(@"C:\Users\admin\good.exe", onlyPath);

                // 2. R3-10: copied_in_files enforces MaxCopiedInBaselineRows (50,000) pruning oldest by recorded_at_utc ASC, rowid ASC.
                var baselineFiles = new List<CopiedInBaselineFile>(SandboxTelemetryDatabase.MaxCopiedInBaselineRows + 50);
                for (int i = 0; i < SandboxTelemetryDatabase.MaxCopiedInBaselineRows + 50; i++)
                {
                    baselineFiles.Add(new CopiedInBaselineFile(
                        $@"C:\Users\admin\Desktop\copied-{i:D6}.bin",
                        16,
                        now.AddSeconds(i).UtcDateTime,
                        new string('a', 64)));
                }

                db.RecordCopiedInFiles(baselineFiles);
                Dictionary<string, CopiedInBaselineEntry> persistedBaseline = db.GetCopiedInBaselineFiles();
                Assert.Equal(SandboxTelemetryDatabase.MaxCopiedInBaselineRows, persistedBaseline.Count);
                Assert.False(persistedBaseline.ContainsKey(@"C:\Users\admin\Desktop\copied-000000.bin"));
                Assert.True(persistedBaseline.ContainsKey($@"C:\Users\admin\Desktop\copied-{SandboxTelemetryDatabase.MaxCopiedInBaselineRows + 49:D6}.bin"));
            }

            // 3. R3-10: DeleteDatabaseFiles deletes .corrupt-* and .bak-* for exact DB prefix without touching sibling IDs.
            string telemetryDir = Path.Combine(workspace, "telemetry");
            Directory.CreateDirectory(telemetryDir);
            string targetDb = Path.Combine(telemetryDir, "sbx-1.db");
            string targetCorrupt = Path.Combine(telemetryDir, "sbx-1.db.corrupt-20260101");
            string targetBak = Path.Combine(telemetryDir, "sbx-1.db.bak-v1");
            string siblingDb = Path.Combine(telemetryDir, "sbx-10.db");
            string siblingBak = Path.Combine(telemetryDir, "sbx-10.db.bak-v1");
            await File.WriteAllTextAsync(targetDb, "a", ct);
            await File.WriteAllTextAsync(targetCorrupt, "b", ct);
            await File.WriteAllTextAsync(targetBak, "c", ct);
            await File.WriteAllTextAsync(siblingDb, "d", ct);
            await File.WriteAllTextAsync(siblingBak, "e", ct);

            SandboxTelemetryDatabase.DeleteDatabaseFiles(targetDb);
            Assert.False(File.Exists(targetDb));
            Assert.False(File.Exists(targetCorrupt));
            Assert.False(File.Exists(targetBak));
            Assert.True(File.Exists(siblingDb));
            Assert.True(File.Exists(siblingBak));

            // 4. R3-10 + Stopped history retention: SweepOrphanedTelemetryDatabasesBestEffortAsync preserves eph-*.db
            //    and archived persistent DBs (meta.is_archived = 1), sweeps maint-*.db unconditionally, sweeps
            //    un-archived persistent orphans when state is healthy, and preserves persistent DBs on corrupt recovery.
            string healthyRoot = Path.Combine(workspace, "healthy-sweep");
            Directory.CreateDirectory(healthyRoot);
            using var healthyStore = new SandvisorConfigStore(healthyRoot);
            await healthyStore.UpsertSandboxAsync(new SandboxProfile(
                Id: "sbx-known",
                Name: "Known",
                TemplateId: "tpl-1",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: Path.Combine(healthyRoot, "active.vhdx"),
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: DateTimeOffset.UtcNow,
                LastUsedAtUtc: DateTimeOffset.UtcNow), ct);
            Assert.False(healthyStore.RecoveredFromCorruptState);

            string healthyTelDir = Path.Combine(healthyRoot, "telemetry");
            Directory.CreateDirectory(healthyTelDir);
            string knownDb = Path.Combine(healthyTelDir, "sbx-known.db");
            string knownBak = Path.Combine(healthyTelDir, "sbx-known.db.bak-v1");
            string orphanPersistDb = Path.Combine(healthyTelDir, "sbx-deleted.db");
            string orphanPersistCorrupt = Path.Combine(healthyTelDir, "sbx-deleted.db.corrupt-1");
            string retainedEphDb = Path.Combine(healthyTelDir, "eph-retained.db");
            string orphanMaintDb = Path.Combine(healthyTelDir, "maint-tpl1.db");
            foreach (string f in new[] { knownDb, knownBak, orphanPersistDb, orphanPersistCorrupt, retainedEphDb, orphanMaintDb })
            {
                await File.WriteAllTextAsync(f, "x", ct);
            }

            // Create a real archived persistent DB (meta.is_archived = 1) that must survive orphan sweep.
            string archivedPersistId = "sbx-archived-1";
            string archivedPersistDb = SandboxTelemetryDatabase.GetDatabasePath(healthyRoot, archivedPersistId);
            using (var archivedDb = new SandboxTelemetryDatabase(archivedPersistId, "Kept Persistent", archivedPersistDb))
            {
                archivedDb.MarkArchived(new TelemetryArchiveMetadata(
                    SandboxId: archivedPersistId,
                    SandboxName: "Kept Persistent",
                    LifecycleMode: LifecycleMode.Persistent,
                    OwnerSid: null,
                    TemplateName: "Default",
                    LaunchTargetPath: null,
                    LaunchTargetIsDirectory: false,
                    StartedAtUtc: DateTimeOffset.UtcNow.AddMinutes(-10),
                    ArchivedAtUtc: DateTimeOffset.UtcNow,
                    IsMonitoringEnabled: true,
                    IsForensicHold: false));
            }

            string memCapturesRoot = Path.Combine(healthyTelDir, "memcaptures");
            string retainedMemDir = Path.Combine(memCapturesRoot, "eph-retained");
            string orphanMemDir = Path.Combine(memCapturesRoot, "sbx-deleted");
            Directory.CreateDirectory(retainedMemDir);
            Directory.CreateDirectory(orphanMemDir);
            await File.WriteAllTextAsync(Path.Combine(retainedMemDir, "payload.bin"), "keep", ct);
            await File.WriteAllTextAsync(Path.Combine(orphanMemDir, "stale.bin"), "sweep", ct);

            await HostEnvironmentService.SweepOrphanedTelemetryDatabasesBestEffortAsync(healthyStore, NullLogger.Instance, ct);
            Assert.True(File.Exists(knownDb));
            Assert.True(File.Exists(knownBak));
            Assert.True(File.Exists(archivedPersistDb));
            Assert.True(File.Exists(retainedEphDb));
            Assert.True(Directory.Exists(retainedMemDir));
            Assert.False(File.Exists(orphanPersistDb));
            Assert.False(File.Exists(orphanPersistCorrupt));
            Assert.False(File.Exists(orphanMaintDb));
            Assert.False(Directory.Exists(orphanMemDir));

            // Corrupt state.json recovery: MUST still sweep maint-* while preserving persistent & ephemeral DBs!
            string corruptRoot = Path.Combine(workspace, "corrupt-sweep");
            Directory.CreateDirectory(corruptRoot);
            await File.WriteAllTextAsync(Path.Combine(corruptRoot, SandvisorConfigStore.StateFileName), "{corrupt-json", ct);
            using var corruptStore = new SandvisorConfigStore(corruptRoot);
            string corruptTelDir = Path.Combine(corruptRoot, "telemetry");
            Directory.CreateDirectory(corruptTelDir);
            string preservedPersistDb = Path.Combine(corruptTelDir, "sbx-userbox.db");
            string preservedEphDb = Path.Combine(corruptTelDir, "eph-crash.db");
            string sweptMaintDb = Path.Combine(corruptTelDir, "maint-crash.db");
            foreach (string f in new[] { preservedPersistDb, preservedEphDb, sweptMaintDb })
            {
                await File.WriteAllTextAsync(f, "x", ct);
            }

            await HostEnvironmentService.SweepOrphanedTelemetryDatabasesBestEffortAsync(corruptStore, NullLogger.Instance, ct);
            Assert.True(corruptStore.RecoveredFromCorruptState);
            Assert.True(File.Exists(preservedPersistDb), "Persistent telemetry DB must be preserved after corrupt state.json recovery.");
            Assert.True(File.Exists(preservedEphDb), "Ephemeral telemetry DB must be preserved for crash-recovery reconciliation.");
            Assert.False(File.Exists(sweptMaintDb));
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task HostShellIconExtractorExtractsRealExplorerIconsForFilesFoldersAndDesktop()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorShellIconE2E_{Guid.NewGuid():N}");
        string folderPath = Path.Combine(workspace, "DroppedFolder");
        string pdfPath = Path.Combine(workspace, "Contract.pdf");
        string notepadExe = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        Directory.CreateDirectory(folderPath);
        await File.WriteAllTextAsync(pdfPath, "%PDF-1.4\n%test", ct);

        try
        {
            Assert.True(HostShellIconExtractor.IsSafeLocalDrivePath(notepadExe));
            Assert.True(HostShellIconExtractor.IsSafeLocalDrivePath(@"\\?\C:\VeryLongPath\file.pdf"));
            Assert.False(HostShellIconExtractor.IsSafeLocalDrivePath(@"\\nonexistent.invalid\share\file.pdf"));
            Assert.False(HostShellIconExtractor.IsSafeLocalDrivePath(@"\\?\UNC\nonexistent.invalid\share\file.pdf"));
            Assert.False(HostShellIconExtractor.IsSafeLocalDrivePath("//nonexistent.invalid/share/file.pdf"));
            Assert.False(HostShellIconExtractor.IsSafeLocalDrivePath(@"\\.\pipe\sandvisor"));
            Assert.False(HostShellIconExtractor.IsSafeLocalDrivePath("relative_file.pdf"));

            byte[]? exeIcon = HostShellIconExtractor.TryExtractIconPng(notepadExe, isDirectory: false);
            byte[]? pdfIcon = HostShellIconExtractor.TryExtractIconPng(pdfPath, isDirectory: false);
            byte[]? folderIcon = HostShellIconExtractor.TryExtractIconPng(folderPath, isDirectory: true);
            byte[]? deletedZipIcon = HostShellIconExtractor.TryExtractIconPng(
                Path.Combine(workspace, "removed_archive.zip"),
                isDirectory: false);
            byte[]? extendedUncPdfIcon = HostShellIconExtractor.TryExtractIconPng(
                @"\\?\UNC\nonexistent.invalid\share\Contract.pdf",
                isDirectory: false);
            byte[]? forwardSlashUncZipIcon = HostShellIconExtractor.TryExtractIconPng(
                "//nonexistent.invalid/share/archive.zip",
                isDirectory: false);
            byte[]? desktopIcon = HostShellIconExtractor.TryExtractDesktopIconPng();

            Assert.NotNull(exeIcon);
            Assert.NotNull(pdfIcon);
            Assert.NotNull(folderIcon);
            Assert.NotNull(deletedZipIcon);
            Assert.NotNull(extendedUncPdfIcon);
            Assert.NotNull(forwardSlashUncZipIcon);
            Assert.NotNull(desktopIcon);

            foreach (byte[] iconBytes in new[] { exeIcon, pdfIcon, folderIcon, deletedZipIcon, extendedUncPdfIcon, forwardSlashUncZipIcon, desktopIcon })
            {
                Assert.True(PngHeaderValidator.TryReadValidatedDimensions(iconBytes, out int w, out int h));
                Assert.InRange(w, 16, 256);
                Assert.InRange(h, 16, 256);
            }
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task GetTelemetryOverviewAggregatesCountsEnforcesCallerSidIsolationAndPreservesLaunchTarget()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorTelemetryOverview_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            var configStore = new SandvisorConfigStore(workspace);

            string userASid = "S-1-5-21-1000-2000-3000-1001";
            string userBSid = "S-1-5-21-1000-2000-3000-1002";
            DateTimeOffset now = DateTimeOffset.UtcNow;

            var sbA = new SandboxProfile(
                Id: "sbx-user-a",
                Name: "Q4_Report.pdf",
                TemplateId: "tpl-default",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: Path.Combine(workspace, "sbx-user-a.vhdx"),
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: now.AddMinutes(-10),
                LastUsedAtUtc: now.AddMinutes(-5),
                EnableBehaviorMonitoring: true,
                OwnerSid: userASid,
                LaunchTargetPath: @"C:\Users\Alice\Downloads\Q4_Report.pdf",
                LaunchTargetIsDirectory: false);

            var sbB = sbA with
            {
                Id = "sbx-user-b",
                Name = "BobSecret.exe",
                OwnerSid = userBSid,
                LaunchTargetPath = @"C:\Users\Bob\Desktop\BobSecret.exe",
            };

            await configStore.UpsertSandboxAsync(sbA, ct);
            await configStore.UpsertSandboxAsync(sbB, ct);
            await File.WriteAllBytesAsync(sbA.ActiveVhdxPath, [0x01, 0x02], ct);

            // Seed real SQLite telemetry for User A's sandbox with process, extractable artifact, persistence, and blocked net.
            string dbPathA = SandboxTelemetryDatabase.GetDatabasePath(workspace, sbA.Id);
            using (var dbA = new SandboxTelemetryDatabase(sbA.Id, sbA.Name, dbPathA))
            {
                dbA.MergeGuestBatch(
                    sbA.Name,
                    new GuestTelemetryBatch(
                        LastSequence: 10,
                        Processes:
                        [
                            new TelemetryProcessRecord(4000, 1000, "msedge.exe", @"C:\Edge\msedge.exe", "msedge.exe", now.AddMinutes(-3), IsAlive: false, IsTrackedRoot: true),
                        ],
                        Files:
                        [
                            new TelemetryFileEvent(5, now.AddMinutes(-2), "Created", @"C:\Users\admin\Desktop\drop.dll", "msedge.exe", 4000, 4096, "deadbeef", CanExtract: true),
                        ],
                        Registry:
                        [
                            new TelemetryRegistryEvent(6, now.AddMinutes(-2), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "Persist", "drop.dll", "msedge.exe", 4000, IsPersistence: true),
                        ],
                        Network:
                        [
                            new TelemetryNetworkEvent(7, now.AddMinutes(-1), "TCP", "198.51.100.9", null, 443, "msedge.exe", 4000, IsBlocked: true),
                        ]),
                    ownerSid: userASid);
            }

            var hcs = new HcsComputeManager();
            using var hcn = new HcnNetworkManager();
            var vhdx = new VhdxManager();
            var baseBuilder = new BaseImageBuilder(vhdx);
            await using var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdx);
            await using var orchestrator = new SandboxOrchestrator(configStore, hcs, hcn, vhdx, baseBuilder, standby);

            var callerA = new CallerIdentityInfo(Environment.ProcessId, userASid, IsElevatedAdmin: false);
            var callerAdmin = new CallerIdentityInfo(Environment.ProcessId, userBSid, IsElevatedAdmin: true);

            IpcResponse respA = await orchestrator.HandleRequestAsync(
                new IpcRequest("req-ov-a", IpcCommandNames.GetTelemetryOverview),
                callerA,
                ct);
            Assert.True(respA.Success);
            Assert.NotNull(respA.TelemetryOverview);
            TelemetrySandboxOverviewItem itemA = Assert.Single(respA.TelemetryOverview.Items);
            Assert.Equal(sbA.Id, itemA.SandboxId);
            Assert.True(itemA.IsMonitoringEnabled);
            Assert.Equal(1, itemA.ProcessCount);
            Assert.Equal(1, itemA.ArtifactCount);
            Assert.Equal(1, itemA.ExtractableArtifactCount);
            Assert.Equal(1, itemA.PersistenceCount);
            Assert.Equal(1, itemA.BlockedNetworkCount);
            Assert.NotNull(itemA.LastEventUtc);

            // Admin sees both sandboxes; User A never sees User B's sandbox.
            IpcResponse respAdmin = await orchestrator.HandleRequestAsync(
                new IpcRequest("req-ov-admin", IpcCommandNames.GetTelemetryOverview),
                callerAdmin,
                ct);
            Assert.True(respAdmin.Success);
            Assert.Equal(2, respAdmin.TelemetryOverview!.Items.Count);
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    private static int QueryParentProcessId(Process process)
    {
        ProcessBasicInformation info = default;
        int status = NtQueryInformationProcess(
            process.Handle,
            processInformationClass: 0,
            ref info,
            Marshal.SizeOf<ProcessBasicInformation>(),
            out _);
        Assert.Equal(0, status);
        return unchecked((int)info.InheritedFromUniqueProcessId);
    }

    private static void CreateTestRegistryHive(
        string hiveFilePath,
        params (string SubKey, string ValueName, string ValueData)[] entries)
    {
        string? directory = Path.GetDirectoryName(hiveFilePath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        if (File.Exists(hiveFilePath))
        {
            File.Delete(hiveFilePath);
        }

        int loadResult = RegLoadAppKeyW(hiveFilePath, out nint rootHandle, KeyAllAccess, RegProcessAppKey, 0);
        Assert.Equal(0, loadResult);

        try
        {
            foreach ((string subKey, string valueName, string valueData) in entries)
            {
                int createResult = RegCreateKeyExW(
                    rootHandle,
                    subKey,
                    0,
                    null,
                    0,
                    KeyAllAccess,
                    0,
                    out nint subKeyHandle,
                    out _);
                Assert.Equal(0, createResult);

                try
                {
                    byte[] data = Encoding.Unicode.GetBytes(valueData + "\0");
                    int setResult = RegSetValueExW(subKeyHandle, valueName, 0, RegSz, data, (uint)data.Length);
                    Assert.Equal(0, setResult);
                }
                finally
                {
                    _ = RegCloseKey(subKeyHandle);
                }
            }
        }
        finally
        {
            _ = RegCloseKey(rootHandle);
        }
    }

    [Fact]
    public void TelemetrySqliteV4ToV5MigrationPreservesRowsSetsUserVersionAndRefusesFutureV6()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorTelemetryV4ToV5_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string v4DbPath = Path.Combine(workspace, "sbx-v4-legacy.db");
        string v6DbPath = Path.Combine(workspace, "sbx-v6-future.db");
        string v6UserVerOnlyDbPath = Path.Combine(workspace, "sbx-v6-userver-only.db");

        try
        {
            SqliteDatabaseSupport.EnsureSqliteInitialized();
            DateTimeOffset seededTime = new(2026, 9, 1, 14, 30, 0, TimeSpan.Zero);
            string seededIso = seededTime.ToString("O", CultureInfo.InvariantCulture);

            // 1. Seed a genuine v4 SQLite telemetry database (processes, artifacts, file/registry/network events, copied_in_files).
            var v4Builder = new SqliteConnectionStringBuilder
            {
                DataSource = v4DbPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
            };

            using (var seedConn = new SqliteConnection(v4Builder.ToString()))
            {
                seedConn.Open();
                using SqliteCommand cmd = seedConn.CreateCommand();
                cmd.CommandText = """
                    PRAGMA user_version = 4;
                    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                    INSERT INTO meta (key, value) VALUES
                        ('schema_version', '4'),
                        ('sandbox_name', 'V4 Legacy Lab'),
                        ('global_sequence', '10'),
                        ('last_guest_sequence', '10');

                    CREATE TABLE processes (
                        instance_key TEXT PRIMARY KEY,
                        process_id INTEGER NOT NULL,
                        parent_process_id INTEGER NOT NULL,
                        process_start_key INTEGER NOT NULL DEFAULT 0,
                        parent_process_start_key INTEGER NOT NULL DEFAULT 0,
                        creator_process_id INTEGER NOT NULL DEFAULT 0,
                        creation_method TEXT,
                        image_name TEXT NOT NULL,
                        image_path TEXT,
                        command_line TEXT,
                        started_at_ticks INTEGER NOT NULL,
                        exited_at_ticks INTEGER,
                        exit_code INTEGER,
                        is_alive INTEGER NOT NULL,
                        is_tracked_root INTEGER NOT NULL,
                        source INTEGER NOT NULL
                    );
                    INSERT INTO processes (
                        instance_key, process_id, parent_process_id, process_start_key,
                        image_name, image_path, command_line, started_at_ticks, is_alive, is_tracked_root, source)
                    VALUES (
                        'k:44001', 4400, 400, 44001,
                        'legacy-v4.exe', 'C:\Apps\legacy-v4.exe', 'legacy-v4.exe --keep', @ticks, 0, 1, 0);

                    CREATE TABLE artifacts (
                        normalized_path TEXT PRIMARY KEY COLLATE NOCASE,
                        file_name TEXT NOT NULL,
                        initial_action TEXT NOT NULL,
                        first_sequence INTEGER NOT NULL,
                        latest_sequence INTEGER NOT NULL,
                        last_write_utc TEXT NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        sha256 TEXT,
                        process_name TEXT,
                        process_id INTEGER NOT NULL,
                        can_extract INTEGER NOT NULL,
                        source INTEGER NOT NULL,
                        is_from_disk_scan INTEGER NOT NULL
                    );
                    INSERT INTO artifacts (
                        normalized_path, file_name, initial_action, first_sequence, latest_sequence,
                        last_write_utc, size_bytes, sha256, process_name, process_id, can_extract, source, is_from_disk_scan)
                    VALUES (
                        'C:\Users\admin\Desktop\v4-artifact.bin', 'v4-artifact.bin', 'Created', 1, 1,
                        @ts, 2048, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                        'legacy-v4.exe', 4400, 1, 0, 0);

                    CREATE TABLE file_events (
                        sequence INTEGER PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        action TEXT NOT NULL,
                        path TEXT NOT NULL,
                        process_name TEXT,
                        process_id INTEGER NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        sha256 TEXT,
                        can_extract INTEGER NOT NULL,
                        source INTEGER NOT NULL
                    );
                    INSERT INTO file_events (
                        sequence, timestamp_utc, action, path, process_name, process_id, size_bytes, sha256, can_extract, source)
                    VALUES (
                        1, @ts, 'Created', 'C:\Users\admin\Desktop\v4-artifact.bin', 'legacy-v4.exe', 4400,
                        2048, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 1, 0);

                    CREATE TABLE registry_events (
                        sequence INTEGER PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        action TEXT NOT NULL,
                        key_path TEXT NOT NULL,
                        value_name TEXT,
                        value_data TEXT,
                        process_name TEXT,
                        process_id INTEGER NOT NULL,
                        is_persistence INTEGER NOT NULL,
                        source INTEGER NOT NULL
                    );
                    INSERT INTO registry_events (
                        sequence, timestamp_utc, action, key_path, value_name, value_data,
                        process_name, process_id, is_persistence, source)
                    VALUES (
                        2, @ts, 'SetValue', 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run',
                        'V4Persist', 'C:\Apps\legacy-v4.exe', 'legacy-v4.exe', 4400, 1, 0);

                    CREATE TABLE network_events (
                        sequence INTEGER PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        protocol TEXT NOT NULL,
                        remote_endpoint TEXT NOT NULL,
                        domain_name TEXT,
                        remote_port INTEGER NOT NULL,
                        process_name TEXT,
                        process_id INTEGER NOT NULL,
                        is_blocked INTEGER NOT NULL,
                        bytes_sent INTEGER NOT NULL,
                        source INTEGER NOT NULL
                    );
                    INSERT INTO network_events (
                        sequence, timestamp_utc, protocol, remote_endpoint, domain_name, remote_port,
                        process_name, process_id, is_blocked, bytes_sent, source)
                    VALUES (
                        3, @ts, 'TCP', '93.184.216.34', 'v4.example.test', 443, 'legacy-v4.exe', 4400, 0, 512, 0);

                    CREATE TABLE copied_in_files (
                        normalized_path TEXT PRIMARY KEY COLLATE NOCASE,
                        size_bytes INTEGER NOT NULL,
                        last_write_utc_ticks INTEGER NOT NULL,
                        recorded_at_utc TEXT NOT NULL,
                        sha256 TEXT
                    );
                    INSERT INTO copied_in_files (normalized_path, size_bytes, last_write_utc_ticks, recorded_at_utc, sha256)
                    VALUES (
                        'C:\Users\admin\Desktop\copied-v4.txt', 128, @ticks, @ts,
                        'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb');
                    """;
                cmd.Parameters.AddWithValue("@ticks", seededTime.UtcTicks);
                cmd.Parameters.AddWithValue("@ts", seededIso);
                cmd.ExecuteNonQuery();
            }

            // 2. Open with SandboxTelemetryDatabase -> creates .bak-v4, migrates in-place to v5, preserves all v4 rows.
            using (var migrated = new SandboxTelemetryDatabase("sbx-v4-legacy", "V4 Legacy Lab", v4DbPath, NullLogger.Instance))
            {
                string backupPath = v4DbPath + ".bak-v4";
                Assert.True(File.Exists(backupPath), "Expected pre-migration '.bak-v4' backup file to be created.");
                Assert.True(new FileInfo(backupPath).Length > 0);

                TelemetrySummaryResponse summary = migrated.GetSummary(
                    sandboxNameOverride: "V4 Legacy Lab",
                    isRunning: false,
                    isMonitoringEnabled: true,
                    canOfflineScan: true);
                Assert.Equal(1, summary.ProcessCount);
                Assert.Equal(1, summary.ArtifactCount);
                Assert.Equal(1, summary.FileCount);
                Assert.Equal(1, summary.RegistryCount);
                Assert.Equal(1, summary.NetworkCount);
                Assert.Equal(0, summary.ApiCount);
                Assert.Equal(0, summary.SecuritySignalCount);

                TelemetryPageResponse procPage = migrated.QueryPage(new TelemetryPageQueryRequest("sbx-v4-legacy", TelemetryPageTab.ProcessTree));
                TelemetryProcessRecord keptProc = Assert.Single(procPage.Processes!);
                Assert.Equal("legacy-v4.exe", keptProc.ImageName);
                Assert.Equal(44001ul, keptProc.ProcessStartKey);

                TelemetryPageResponse artPage = migrated.QueryPage(new TelemetryPageQueryRequest("sbx-v4-legacy", TelemetryPageTab.Artifacts));
                TelemetryArtifactRecord keptArt = Assert.Single(artPage.Artifacts!);
                Assert.Equal("v4-artifact.bin", keptArt.FileName);

                Dictionary<string, CopiedInBaselineEntry> copiedBaseline = migrated.GetCopiedInBaselineFiles();
                Assert.True(copiedBaseline.ContainsKey(@"C:\Users\admin\Desktop\copied-v4.txt"));

                // Verify new v5 tables accept writes immediately after migration.
                migrated.MergeGuestBatch(
                    "V4 Legacy Lab",
                    new GuestTelemetryBatch(
                        LastSequence: 11,
                        Processes: [],
                        Files: [],
                        Registry: [],
                        Network: [],
                        ApiEvents:
                        [
                            new TelemetryApiEvent(
                                Sequence: 11,
                                TimestampUtc: seededTime.AddSeconds(1),
                                ApiId: 0x0514u,
                                Category: "CryptoTls",
                                ApiName: "SSL_write",
                                ModuleName: "libssl",
                                ArgumentsSummary: "POST /v5-check",
                                ReturnStatus: "0x00000010",
                                ProcessName: "legacy-v4.exe",
                                ProcessId: 4400,
                                ThreadId: 4404,
                                ProcessStartKey: 44001ul,
                                CallerTrustTier: 1u,
                                CallerModule: "RVA+0x1200",
                                Flags: 0u,
                                Detail: "Post-migration v5 event",
                                Source: TelemetrySource.UserApiHook),
                        ]));
            }

            // Verify meta.schema_version == "8", PRAGMA user_version == 8, and PRAGMA mmap_size == 0.
            using (var verifyConn = new SqliteConnection(v4Builder.ToString()))
            {
                verifyConn.Open();
                using (SqliteCommand schemaCmd = verifyConn.CreateCommand())
                {
                    schemaCmd.CommandText = "SELECT value FROM meta WHERE key = 'schema_version';";
                    Assert.Equal("8", Convert.ToString(schemaCmd.ExecuteScalar(), CultureInfo.InvariantCulture));
                }

                using (SqliteCommand userVerCmd = verifyConn.CreateCommand())
                {
                    userVerCmd.CommandText = "PRAGMA user_version;";
                    Assert.Equal(8L, Convert.ToInt64(userVerCmd.ExecuteScalar(), CultureInfo.InvariantCulture));
                }

                using (SqliteCommand mmapCmd = verifyConn.CreateCommand())
                {
                    mmapCmd.CommandText = "PRAGMA mmap_size;";
                    Assert.Equal(0L, Convert.ToInt64(mmapCmd.ExecuteScalar(), CultureInfo.InvariantCulture));
                }

                using (SqliteCommand apiCountCmd = verifyConn.CreateCommand())
                {
                    apiCountCmd.CommandText = "SELECT COUNT(*) FROM api_events;";
                    Assert.Equal(1L, Convert.ToInt64(apiCountCmd.ExecuteScalar(), CultureInfo.InvariantCulture));
                }
            }

            // 2b. Authentic legacy v5 -> v6 upgrade migration preserves all rows, creates .bak-v5,
            //     backfills sandbox_counters, and upgrades schema_version / user_version to 6.
            string v5DbPath = Path.Combine(workspace, "sbx-v5-legacy.db");
            var v5Builder = new SqliteConnectionStringBuilder
            {
                DataSource = v5DbPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
            };

            try
            {
                using (var v5Conn = new SqliteConnection(v5Builder.ToString()))
                {
                    v5Conn.Open();
                    using SqliteCommand cmd = v5Conn.CreateCommand();
                    cmd.CommandText = """
                        PRAGMA user_version = 5;
                        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                        INSERT INTO meta (key, value) VALUES
                            ('schema_version', '5'),
                            ('sandbox_name', 'V5 Legacy Lab'),
                            ('global_sequence', '5');
                        CREATE TABLE processes (
                            instance_key TEXT PRIMARY KEY,
                            process_id INTEGER NOT NULL,
                            parent_process_id INTEGER NOT NULL,
                            process_start_key INTEGER NOT NULL DEFAULT 0,
                            parent_process_start_key INTEGER NOT NULL DEFAULT 0,
                            creator_process_id INTEGER NOT NULL DEFAULT 0,
                            creation_method TEXT,
                            image_name TEXT NOT NULL,
                            image_path TEXT,
                            command_line TEXT,
                            started_at_ticks INTEGER NOT NULL,
                            exited_at_ticks INTEGER,
                            exit_code INTEGER,
                            is_alive INTEGER NOT NULL,
                            is_tracked_root INTEGER NOT NULL,
                            source INTEGER NOT NULL
                        );
                        INSERT INTO processes (
                            instance_key, process_id, parent_process_id, process_start_key, image_name,
                            image_path, command_line, started_at_ticks, is_alive, is_tracked_root, source)
                        VALUES ('k:55001', 5500, 400, 55001, 'legacy-v5.exe', 'C:\Apps\legacy-v5.exe',
                            'legacy-v5.exe', @ticks, 0, 1, 0);
                        CREATE TABLE artifacts (
                            normalized_path TEXT PRIMARY KEY COLLATE NOCASE,
                            file_name TEXT NOT NULL,
                            initial_action TEXT NOT NULL,
                            first_sequence INTEGER NOT NULL,
                            latest_sequence INTEGER NOT NULL,
                            last_write_utc TEXT NOT NULL,
                            size_bytes INTEGER NOT NULL,
                            sha256 TEXT,
                            process_name TEXT,
                            process_id INTEGER NOT NULL,
                            can_extract INTEGER NOT NULL,
                            source INTEGER NOT NULL,
                            is_from_disk_scan INTEGER NOT NULL,
                            is_host_verified INTEGER NOT NULL DEFAULT 0
                        );
                        INSERT INTO artifacts (
                            normalized_path, file_name, initial_action, first_sequence, latest_sequence,
                            last_write_utc, size_bytes, sha256, process_name, process_id, can_extract,
                            source, is_from_disk_scan, is_host_verified)
                        VALUES ('C:\Users\admin\Desktop\v5-drop.bin', 'v5-drop.bin', 'Created', 1, 1,
                            @ts, 1024, 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                            'legacy-v5.exe', 5500, 1, 0, 0, 0);
                        CREATE TABLE file_events (
                            sequence INTEGER PRIMARY KEY,
                            timestamp_utc TEXT NOT NULL,
                            action TEXT NOT NULL,
                            path TEXT NOT NULL,
                            process_name TEXT,
                            process_id INTEGER NOT NULL,
                            size_bytes INTEGER NOT NULL,
                            sha256 TEXT,
                            can_extract INTEGER NOT NULL,
                            source INTEGER NOT NULL
                        );
                        INSERT INTO file_events VALUES (1, @ts, 'Created', 'C:\Users\admin\Desktop\v5-drop.bin', 'legacy-v5.exe', 5500, 1024, NULL, 1, 0);
                        CREATE TABLE registry_events (
                            sequence INTEGER PRIMARY KEY,
                            timestamp_utc TEXT NOT NULL,
                            action TEXT NOT NULL,
                            key_path TEXT NOT NULL,
                            value_name TEXT,
                            value_data TEXT,
                            process_name TEXT,
                            process_id INTEGER NOT NULL,
                            is_persistence INTEGER NOT NULL,
                            source INTEGER NOT NULL
                        );
                        INSERT INTO registry_events VALUES (2, @ts, 'SetValue', 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run', 'V5Run', 'C:\Apps\legacy-v5.exe', 'legacy-v5.exe', 5500, 1, 0);
                        CREATE TABLE network_events (
                            sequence INTEGER PRIMARY KEY,
                            timestamp_utc TEXT NOT NULL,
                            protocol TEXT NOT NULL,
                            remote_endpoint TEXT NOT NULL,
                            domain_name TEXT,
                            remote_port INTEGER NOT NULL,
                            process_name TEXT,
                            process_id INTEGER NOT NULL,
                            is_blocked INTEGER NOT NULL,
                            bytes_sent INTEGER NOT NULL,
                            source INTEGER NOT NULL
                        );
                        INSERT INTO network_events VALUES (3, @ts, 'TCP', '198.51.100.55', 'v5.example.test', 443, 'legacy-v5.exe', 5500, 1, 256, 0);
                        CREATE TABLE api_events (
                            sequence INTEGER PRIMARY KEY,
                            timestamp_utc TEXT NOT NULL,
                            api_id INTEGER NOT NULL,
                            category TEXT NOT NULL,
                            api_name TEXT NOT NULL,
                            module_name TEXT,
                            arguments_summary TEXT,
                            return_status TEXT,
                            process_name TEXT,
                            process_id INTEGER NOT NULL,
                            thread_id INTEGER NOT NULL,
                            process_start_key INTEGER NOT NULL DEFAULT 0,
                            caller_trust_tier INTEGER NOT NULL DEFAULT 0,
                            caller_module TEXT,
                            flags INTEGER NOT NULL DEFAULT 0,
                            detail TEXT,
                            source INTEGER NOT NULL DEFAULT 3
                        );
                        INSERT INTO api_events VALUES (4, @ts, 1300, 'CryptoTls', 'SSL_write', 'libssl', 'GET /v5', '0x10', 'legacy-v5.exe', 5500, 5504, 55001, 1, 'RVA+0x10', 0, NULL, 3);
                        CREATE TABLE security_signals (
                            sequence INTEGER PRIMARY KEY,
                            timestamp_utc TEXT NOT NULL,
                            signal_code TEXT NOT NULL,
                            category TEXT NOT NULL,
                            severity INTEGER NOT NULL,
                            trust_level INTEGER NOT NULL,
                            score INTEGER NOT NULL,
                            summary TEXT NOT NULL,
                            detail TEXT,
                            process_name TEXT,
                            process_id INTEGER NOT NULL,
                            process_start_key INTEGER NOT NULL DEFAULT 0,
                            source INTEGER NOT NULL
                        );
                        INSERT INTO security_signals VALUES (5, @ts, 'DirectSyscallDetected', 'SyscallMonitor', 4, 1, 95, 'Legacy v5 signal', NULL, 'legacy-v5.exe', 5500, 55001, 3);
                        """;
                    cmd.Parameters.AddWithValue("@ticks", seededTime.UtcTicks);
                    cmd.Parameters.AddWithValue("@ts", seededIso);
                    cmd.ExecuteNonQuery();
                }

                using (var migratedV5 = new SandboxTelemetryDatabase("sbx-v5-legacy", "V5 Legacy Lab", v5DbPath, NullLogger.Instance))
                {
                    Assert.True(File.Exists(v5DbPath + ".bak-v5"), "Expected pre-migration '.bak-v5' backup file.");
                    TelemetrySummaryResponse v5Summary = migratedV5.GetSummary("V5 Legacy Lab", isRunning: false, isMonitoringEnabled: true, canOfflineScan: true);
                    Assert.Equal(1, v5Summary.ProcessCount);
                    Assert.Equal(1, v5Summary.ArtifactCount);
                    Assert.Equal(1, v5Summary.FileCount);
                    Assert.Equal(1, v5Summary.RegistryCount);
                    Assert.Equal(1, v5Summary.NetworkCount);
                    Assert.Equal(1, v5Summary.ApiCount);
                    Assert.Equal(1, v5Summary.SecuritySignalCount);
                }

                using (var verifyV5 = new SqliteConnection(v5Builder.ToString()))
                {
                    verifyV5.Open();
                    using SqliteCommand schemaCmd = verifyV5.CreateCommand();
                    schemaCmd.CommandText = "SELECT value FROM meta WHERE key = 'schema_version';";
                    Assert.Equal("8", Convert.ToString(schemaCmd.ExecuteScalar(), CultureInfo.InvariantCulture));

                    using SqliteCommand uvCmd = verifyV5.CreateCommand();
                    uvCmd.CommandText = "PRAGMA user_version;";
                    Assert.Equal(8L, Convert.ToInt64(uvCmd.ExecuteScalar(), CultureInfo.InvariantCulture));
                }
            }
            finally
            {
                SandboxTelemetryDatabase.DeleteDatabaseFiles(v5DbPath);
            }

            // 3. Downgrade protection: future v8 DB (both meta.schema_version='8' and PRAGMA user_version=8)
            //    must refuse safely via SqliteException WITHOUT truncating, wiping, or mutating existing rows!
            var v7Builder = new SqliteConnectionStringBuilder
            {
                DataSource = v6DbPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
            };

            using (var v7Conn = new SqliteConnection(v7Builder.ToString()))
            {
                v7Conn.Open();
                using SqliteCommand cmd = v7Conn.CreateCommand();
                cmd.CommandText = """
                    PRAGMA user_version = 9;
                    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                    INSERT INTO meta (key, value) VALUES ('schema_version', '9'), ('sandbox_name', 'Future V9 Box');
                    CREATE TABLE future_sentinel (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
                    INSERT INTO future_sentinel (id, payload) VALUES (1, 'DO_NOT_WIPE_V7_DATA');
                    """;
                cmd.ExecuteNonQuery();
            }

            long v7LengthBefore = new FileInfo(v6DbPath).Length;
            SqliteException v7Ex = Assert.Throws<SqliteException>(
                () => _ = new SandboxTelemetryDatabase("sbx-v9-future", "Future V9 Box", v6DbPath, NullLogger.Instance));
            Assert.Contains("9", v7Ex.Message, StringComparison.Ordinal);

            // Confirm file was NOT truncated/wiped and sentinel row survived intact.
            Assert.True(new FileInfo(v6DbPath).Length >= v7LengthBefore);
            using (var verifyV7 = new SqliteConnection(v7Builder.ToString()))
            {
                verifyV7.Open();
                using SqliteCommand checkVer = verifyV7.CreateCommand();
                checkVer.CommandText = "PRAGMA user_version;";
                Assert.Equal(9L, Convert.ToInt64(checkVer.ExecuteScalar(), CultureInfo.InvariantCulture));

                using SqliteCommand checkMeta = verifyV7.CreateCommand();
                checkMeta.CommandText = "SELECT value FROM meta WHERE key = 'schema_version';";
                Assert.Equal("9", Convert.ToString(checkMeta.ExecuteScalar(), CultureInfo.InvariantCulture));

                using SqliteCommand checkSentinel = verifyV7.CreateCommand();
                checkSentinel.CommandText = "SELECT payload FROM future_sentinel WHERE id = 1;";
                Assert.Equal("DO_NOT_WIPE_V7_DATA", Convert.ToString(checkSentinel.ExecuteScalar(), CultureInfo.InvariantCulture));
            }

            // Also refuse when ONLY PRAGMA user_version = 9 is set (even without meta table).
            var v7UserVerBuilder = new SqliteConnectionStringBuilder
            {
                DataSource = v6UserVerOnlyDbPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
            };

            using (var v7UvConn = new SqliteConnection(v7UserVerBuilder.ToString()))
            {
                v7UvConn.Open();
                using SqliteCommand cmd = v7UvConn.CreateCommand();
                cmd.CommandText = "PRAGMA user_version = 9; CREATE TABLE keep_me (id INTEGER PRIMARY KEY); INSERT INTO keep_me VALUES (42);";
                cmd.ExecuteNonQuery();
            }

            _ = Assert.Throws<SqliteException>(
                () => _ = new SandboxTelemetryDatabase("sbx-v9-uv", "Future V9 UV", v6UserVerOnlyDbPath, NullLogger.Instance));
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(v4DbPath);
            SandboxTelemetryDatabase.DeleteDatabaseFiles(v6DbPath);
            SandboxTelemetryDatabase.DeleteDatabaseFiles(v6UserVerOnlyDbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task TelemetrySqliteWalConcurrencyArtifactCoalescingApiQueriesAndProtectedSignalCapsWorkEndToEnd()
    {
        const string SandboxId = "sbx-v5-wal-api";
        const string SandboxName = "V5 WAL API Box";
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorTelemetryV5Wal_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(workspace, SandboxId);

        try
        {
            DateTimeOffset baseUtc = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);
            using var db = new SandboxTelemetryDatabase(SandboxId, SandboxName, dbPath, NullLogger.Instance);

            // 1. Artifact batch coalescing: 2,400 file_events hammering the exact same path collapse to 1 artifact row.
            const string HotArtifactPath = @"C:\Users\admin\Desktop\coalesced-hot.dat";
            var repeatedFiles = new List<TelemetryFileEvent>(2_400);
            for (int i = 1; i <= 2_400; i++)
            {
                repeatedFiles.Add(new TelemetryFileEvent(
                    Sequence: i,
                    TimestampUtc: baseUtc.AddMilliseconds(i),
                    Action: i == 1 ? "Created" : "Modified",
                    Path: HotArtifactPath,
                    ProcessName: "writer.exe",
                    ProcessId: 3100,
                    SizeBytes: i * 16L,
                    Sha256: null,
                    CanExtract: true,
                    Source: TelemetrySource.LiveKernel));
            }

            var initialApiEvents = new List<TelemetryApiEvent>
            {
                new(2_401, baseUtc.AddSeconds(10), 0x0514u, "CryptoTls", "SSL_write", "libssl",
                    "POST /beacon HTTP/1.1 Host: tls.example.test", "0x00000080", "beacon.exe", 3200, 3204, 88200ul,
                    1u, "RVA+0x1200", 0u, "SNI=tls.example.test", TelemetrySource.UserApiHook),
                new(2_402, baseUtc.AddSeconds(11), 0x0405u, "Memory", "NtProtectVirtualMemory", "ntdll.dll",
                    "base=0x21000000 PAGE_READWRITE -> PAGE_EXECUTE_READ", "0x00000000", "dropper.exe", 3100, 3104, 88100ul,
                    2u, "<unbacked>", 0x0100u, "Unpacked MZ payload", TelemetrySource.UserApiHook),
                new(2_403, baseUtc.AddSeconds(12), 0x080Eu, "AntiEvasion", "GetSystemMetrics", "user32.dll",
                    "index=SM_REMOTESESSION", "0x00000001", "dropper.exe", 3100, 3104, 88100ul,
                    1u, "RVA+0x4400", 0x0001u, "Anti-RDP check", TelemetrySource.UserApiHook),
                new(2_404, baseUtc.AddSeconds(13), 0x0504u, "CryptoTls", "BCryptEncrypt", "bcrypt.dll",
                    "AES-256-CBC len=64", "0x00000000", "alpha.exe", 3300, 3304, 88300ul,
                    0u, "RVA+0x0800", 0u, "CNG encrypt", TelemetrySource.UserApiHook),
                new(2_405, baseUtc.AddSeconds(14), 0x0903u, "Integrity", "NtOpenSection", "ntdll.dll",
                    @"\KnownDlls\ntdll.dll", "0xC0000022", "zebra.exe", 3400, 3404, 88400ul,
                    2u, "<unbacked>", 0x0004u, "KnownDlls unhook probe", TelemetrySource.UserApiHook),
            };

            var protectedSignals = new List<TelemetrySecuritySignal>(25);
            for (int i = 1; i <= 25; i++)
            {
                protectedSignals.Add(new TelemetrySecuritySignal(
                    Sequence: i,
                    TimestampUtc: baseUtc.AddSeconds(i),
                    SignalCode: i % 2 == 0 ? "RwToRxUnpack" : "KnownDllsNtdllOpen",
                    Category: i % 2 == 0 ? "Memory" : "Integrity",
                    Severity: i % 5 == 0 ? TelemetrySignalSeverity.Critical : TelemetrySignalSeverity.High,
                    TrustLevel: TelemetryTrustLevel.GuestReported,
                    Score: 90,
                    Summary: $"Protected security signal #{i}",
                    Detail: $"Signal detail payload #{i}",
                    ProcessName: "dropper.exe",
                    ProcessId: 3100,
                    ProcessStartKey: 88100ul,
                    Source: TelemetrySource.UserApiHook));
            }

            var protectedHealth = new List<TelemetryHealthMetric>(12);
            for (int i = 1; i <= 12; i++)
            {
                protectedHealth.Add(new TelemetryHealthMetric(
                    TimestampUtc: baseUtc.AddSeconds(i * 2),
                    SessionName: "SysDiagTrace_Bulk",
                    EventsLost: 0,
                    RealTimeBuffersLost: 0,
                    RingDropped: i,
                    HookRingDropped: 0,
                    BulkSheddingActive: false,
                    Detail: $"Health sample #{i}"));
            }

            db.MergeGuestBatch(
                SandboxName,
                new GuestTelemetryBatch(
                    LastSequence: 2_405,
                    Processes:
                    [
                        new TelemetryProcessRecord(3100, 400, "dropper.exe", @"C:\Apps\dropper.exe", "dropper.exe", baseUtc, IsAlive: true, IsTrackedRoot: true, ProcessStartKey: 88100ul),
                        new TelemetryProcessRecord(3200, 3100, "beacon.exe", @"C:\Apps\beacon.exe", "beacon.exe", baseUtc.AddSeconds(1), IsAlive: true, ProcessStartKey: 88200ul),
                    ],
                    Files: repeatedFiles,
                    Registry: [],
                    Network: [],
                    ApiEvents: initialApiEvents,
                    SecuritySignals: protectedSignals,
                    HealthMetrics: protectedHealth));

            TelemetryPageResponse artifactsAfterCoalesce = db.QueryPage(new TelemetryPageQueryRequest(
                SandboxId,
                TelemetryPageTab.Artifacts,
                Page: 1,
                PageSize: 50));
            TelemetryArtifactRecord coalesced = Assert.Single(artifactsAfterCoalesce.Artifacts!);
            Assert.Equal(HotArtifactPath, coalesced.NormalizedPath, StringComparer.OrdinalIgnoreCase);
            Assert.Equal(2_400 * 16L, coalesced.SizeBytes);

            // 2. Verify ALL 6 TelemetryPageTab.Api sort columns and structured filters + search text.
            string[] sortColumns = ["Timestamp", "Process", "Category", "ApiName", "Arguments", "Result"];
            for (int s = 0; s < sortColumns.Length; s++)
            {
                TelemetryPageResponse asc = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId, TelemetryPageTab.Api, Page: 1, PageSize: 50, SortColumn: sortColumns[s], SortDescending: false));
                TelemetryPageResponse desc = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId, TelemetryPageTab.Api, Page: 1, PageSize: 50, SortColumn: sortColumns[s], SortDescending: true));
                Assert.Equal(5, asc.TotalCount);
                Assert.Equal(5, desc.TotalCount);
                Assert.NotEqual(asc.ApiEvents![0].Sequence, desc.ApiEvents![0].Sequence);
            }

            TelemetryPageResponse byNameAsc = db.QueryPage(new TelemetryPageQueryRequest(
                SandboxId, TelemetryPageTab.Api, SortColumn: "ApiName", SortDescending: false));
            Assert.Equal("BCryptEncrypt", byNameAsc.ApiEvents![0].ApiName);
            Assert.Equal("SSL_write", byNameAsc.ApiEvents[^1].ApiName);

            TelemetryPageResponse byProcAsc = db.QueryPage(new TelemetryPageQueryRequest(
                SandboxId, TelemetryPageTab.Api, SortColumn: "Process", SortDescending: false));
            Assert.Equal("alpha.exe", byProcAsc.ApiEvents![0].ProcessName);
            Assert.Equal("zebra.exe", byProcAsc.ApiEvents[^1].ProcessName);

            TelemetryPageResponse byCategoryCrypto = db.QueryPage(new TelemetryPageQueryRequest(
                SandboxId,
                TelemetryPageTab.Api,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Category", TelemetryFilterOperator.Equals, "CryptoTls")])));
            Assert.Equal(2, byCategoryCrypto.TotalCount);
            Assert.All(byCategoryCrypto.ApiEvents!, a => Assert.Equal("CryptoTls", a.Category));

            TelemetryPageResponse byUnbackedTier = db.QueryPage(new TelemetryPageQueryRequest(
                SandboxId,
                TelemetryPageTab.Api,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("CallerTier", TelemetryFilterOperator.Equals, "2")])));
            Assert.Equal(2, byUnbackedTier.TotalCount);
            Assert.All(byUnbackedTier.ApiEvents!, a => Assert.Equal(2u, a.CallerTrustTier));

            TelemetryPageResponse bySearch = db.QueryPage(new TelemetryPageQueryRequest(
                SandboxId,
                TelemetryPageTab.Api,
                SearchText: "tls.example.test"));
            TelemetryApiEvent searchedApi = Assert.Single(bySearch.ApiEvents!);
            Assert.Equal("SSL_write", searchedApi.ApiName);

            // 3. WAL concurrent read/write stress: writer continuously merges batches while readers run QueryPage(Api) & GetSummary().
            long nextSeq = 2_500;
            const int WriterBatches = 24;
            const int ApiPerBatch = 100;
            using var writerDone = new ManualResetEventSlim(false);
            int readerQueriesCompleted = 0;

            Task writerTask = Task.Run(() =>
            {
                try
                {
                    for (int b = 0; b < WriterBatches; b++)
                    {
                        ct.ThrowIfCancellationRequested();
                        var batchFiles = new List<TelemetryFileEvent>(40);
                        var batchApis = new List<TelemetryApiEvent>(ApiPerBatch);
                        for (int i = 0; i < 40; i++)
                        {
                            long seq = ++nextSeq;
                            batchFiles.Add(new TelemetryFileEvent(
                                seq,
                                baseUtc.AddSeconds(30 + b).AddMilliseconds(i),
                                "Modified",
                                $@"C:\Users\admin\AppData\Local\Temp\wal-flood-{b:D2}-{i:D2}.tmp",
                                "dropper.exe",
                                3100,
                                512,
                                null,
                                false,
                                TelemetrySource.LiveKernel));
                        }

                        for (int i = 0; i < ApiPerBatch; i++)
                        {
                            long seq = ++nextSeq;
                            batchApis.Add(new TelemetryApiEvent(
                                seq,
                                baseUtc.AddSeconds(30 + b).AddMilliseconds(i),
                                0x0201u,
                                "File",
                                "NtCreateFile",
                                "ntdll.dll",
                                $@"\??\C:\Users\admin\Temp\wal_probe_{b}_{i}_{new string('x', 80)}.dat",
                                "0x00000000",
                                "dropper.exe",
                                3100,
                                3104,
                                88100ul,
                                1u,
                                "RVA+0x2000",
                                0u,
                                null,
                                TelemetrySource.UserApiHook));
                        }

                        db.MergeGuestBatch(
                            SandboxName,
                            new GuestTelemetryBatch(
                                LastSequence: nextSeq,
                                Processes: [],
                                Files: batchFiles,
                                Registry: [],
                                Network: [],
                                ApiEvents: batchApis));
                    }
                }
                finally
                {
                    writerDone.Set();
                }
            }, ct);

            Task RunConcurrentReaderAsync() => Task.Run(() =>
            {
                int prevApiCount = 0;
                while (!writerDone.IsSet || Volatile.Read(ref readerQueriesCompleted) < 20)
                {
                    ct.ThrowIfCancellationRequested();
                    TelemetrySummaryResponse summary = db.GetSummary(SandboxName, isRunning: true, isMonitoringEnabled: true, canOfflineScan: false);
                    TelemetryPageResponse page = db.QueryPage(new TelemetryPageQueryRequest(
                        SandboxId, TelemetryPageTab.Api, Page: 1, PageSize: 25, SortColumn: "Timestamp", SortDescending: true));
                    Assert.True(summary.ApiCount >= prevApiCount);
                    Assert.True(page.TotalCount >= prevApiCount);
                    Assert.Equal(25, summary.SecuritySignalCount);
                    prevApiCount = summary.ApiCount;
                    Interlocked.Increment(ref readerQueriesCompleted);
                }
            }, ct);

            await Task.WhenAll(writerTask, RunConcurrentReaderAsync(), RunConcurrentReaderAsync());

            TelemetrySummaryResponse postStressSummary = db.GetSummary(SandboxName, isRunning: true, isMonitoringEnabled: true, canOfflineScan: false);
            int expectedApiBeforePrune = 5 + (WriterBatches * ApiPerBatch);
            Assert.Equal(expectedApiBeforePrune, postStressSummary.ApiCount);
            Assert.Equal(25, postStressSummary.SecuritySignalCount);
            Assert.Equal(12, postStressSummary.LatestHealthMetrics!.Count);

            // 4. Rolling quota pruning evicts bulky file_events/api_events while NEVER wiping protected security_signals or telemetry_health_metrics!
            db.EnforceRollingQuotaNow(maxStorageBytes: 64 * 1024);

            TelemetrySummaryResponse postPruneSummary = db.GetSummary(SandboxName, isRunning: true, isMonitoringEnabled: true, canOfflineScan: false);
            Assert.True(
                postPruneSummary.ApiCount < expectedApiBeforePrune,
                $"Expected rolling quota to prune api_events below {expectedApiBeforePrune}, got {postPruneSummary.ApiCount}.");
            Assert.Equal(25, postPruneSummary.SecuritySignalCount);
            Assert.Equal(12, postPruneSummary.LatestHealthMetrics!.Count);
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task TelemetryStreamProtocolRoundTripsFullBatchAndRejectsAdversarialFrames()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        DateTimeOffset t0 = new(2026, 11, 5, 8, 15, 0, TimeSpan.Zero);

        // Build a rich batch containing ALL 8 payload sections (and repetitive strings to trigger DeflateFastest).
        var apiList = new List<TelemetryApiEvent>(20);
        for (int i = 1; i <= 20; i++)
        {
            apiList.Add(new TelemetryApiEvent(
                Sequence: 100 + i,
                TimestampUtc: t0.AddMilliseconds(i * 10),
                ApiId: 0x0514u,
                Category: "CryptoTls",
                ApiName: "SSL_write",
                ModuleName: "libssl",
                ArgumentsSummary: $"POST /telemetry/roundtrip/{i} HTTP/1.1 Host: api.sandvisor.test",
                ReturnStatus: "0x00000040",
                ProcessName: "sample-payload.exe",
                ProcessId: 5100,
                ThreadId: 5104,
                ProcessStartKey: 77001ul,
                CallerTrustTier: (uint)(i % 3),
                CallerModule: i % 3 == 2 ? "<unbacked>" : "RVA+0x2210",
                Flags: 0x0080u,
                Detail: "TLS record captured cleanly",
                Source: TelemetrySource.UserApiHook));
        }

        var richBatch = new GuestTelemetryBatch(
            LastSequence: 120,
            Processes:
            [
                new TelemetryProcessRecord(
                    ProcessId: 5100,
                    ParentProcessId: 400,
                    ImageName: "sample-payload.exe",
                    ImagePath: @"C:\Samples\sample-payload.exe",
                    CommandLine: "\"C:\\Samples\\sample-payload.exe\" --probe",
                    StartedAtUtc: t0,
                    ExitedAtUtc: t0.AddSeconds(5),
                    ExitCode: 0,
                    IsAlive: false,
                    IsTrackedRoot: true,
                    Source: TelemetrySource.LiveKernel,
                    ProcessStartKey: 77001ul,
                    ParentProcessStartKey: 4001ul,
                    CreatorProcessId: 400,
                    CreationMethod: "Direct"),
            ],
            Files:
            [
                new TelemetryFileEvent(
                    Sequence: 10,
                    TimestampUtc: t0.AddSeconds(1),
                    Action: "Created",
                    Path: @"C:\Users\admin\Desktop\dropped.bin",
                    ProcessName: "sample-payload.exe",
                    ProcessId: 5100,
                    SizeBytes: 4096,
                    Sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    CanExtract: true,
                    Source: TelemetrySource.LiveKernel),
            ],
            Registry:
            [
                new TelemetryRegistryEvent(
                    Sequence: 11,
                    TimestampUtc: t0.AddSeconds(2),
                    Action: "SetValue",
                    KeyPath: @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    ValueName: "SampleRun",
                    ValueData: @"C:\Users\admin\Desktop\dropped.bin",
                    ProcessName: "sample-payload.exe",
                    ProcessId: 5100,
                    IsPersistence: true,
                    Source: TelemetrySource.LiveKernel),
            ],
            Network:
            [
                new TelemetryNetworkEvent(
                    Sequence: 12,
                    TimestampUtc: t0.AddSeconds(3),
                    Protocol: "TCP",
                    RemoteEndpoint: "93.184.216.34",
                    DomainName: "api.sandvisor.test",
                    RemotePort: 443,
                    ProcessName: "sample-payload.exe",
                    ProcessId: 5100,
                    IsBlocked: true,
                    BytesSent: 1024,
                    Source: TelemetrySource.HostNetwork),
            ],
            ProcessIconsBase64: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [@"C:\Samples\sample-payload.exe"] = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
            },
            AgentInstanceId: "agent-stream-test-01",
            ProcessRevision: 7,
            ApiEvents: apiList,
            SecuritySignals:
            [
                new TelemetrySecuritySignal(
                    Sequence: 1,
                    TimestampUtc: t0.AddSeconds(4),
                    SignalCode: "RwToRxUnpack",
                    Category: "Memory",
                    Severity: TelemetrySignalSeverity.Critical,
                    TrustLevel: TelemetryTrustLevel.GuestReported,
                    Score: 95,
                    Summary: "Private RW->RX unpack detected",
                    Detail: "addr=0x21000000",
                    ProcessName: "sample-payload.exe",
                    ProcessId: 5100,
                    ProcessStartKey: 77001ul,
                    Source: TelemetrySource.UserApiHook),
            ],
            HealthMetrics:
            [
                new TelemetryHealthMetric(
                    TimestampUtc: t0.AddSeconds(4),
                    SessionName: "SysDiagTrace_Critical",
                    EventsLost: 1,
                    RealTimeBuffersLost: 2,
                    RingDropped: 3,
                    HookRingDropped: 4,
                    BulkSheddingActive: true,
                    Detail: "High load"),
            ]);

        // 1. Direct EncodePayload / DecodePayload round-trip verifying DeflateFastest compression + exact equality.
        var batchFrame = new TelemetryStreamFrame(
            TelemetryStreamFrameKind.Batch,
            TelemetryStreamBatchFlags.ContainsCriticalEvents,
            Batch: richBatch);
        byte[] encoded = TelemetryStreamProtocol.EncodePayload(batchFrame);
        Assert.True(encoded.Length > 16);
        Assert.Equal((byte)1, encoded[0]); // CompressionDeflate (DeflateFastest)

        TelemetryStreamFrame decoded = TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, encoded);
        Assert.Equal(TelemetryStreamFrameKind.Batch, decoded.Kind);
        Assert.Equal(TelemetryStreamBatchFlags.ContainsCriticalEvents, decoded.Flags);
        Assert.NotNull(decoded.Batch);
        GuestTelemetryBatch actual = decoded.Batch;

        Assert.Equal(richBatch.LastSequence, actual.LastSequence);
        Assert.Equal(richBatch.AgentInstanceId, actual.AgentInstanceId);
        Assert.Equal(richBatch.ProcessRevision, actual.ProcessRevision);
        Assert.Equal(richBatch.Processes, actual.Processes);
        Assert.Equal(richBatch.Files, actual.Files);
        Assert.Equal(richBatch.Registry, actual.Registry);
        Assert.Equal(richBatch.Network, actual.Network);
        Assert.Equal(richBatch.ApiEvents, actual.ApiEvents);
        Assert.Equal(richBatch.SecuritySignals, actual.SecuritySignals);
        Assert.Equal(richBatch.HealthMetrics, actual.HealthMetrics);
        Assert.Equal(richBatch.ProcessIconsBase64!.Count, actual.ProcessIconsBase64!.Count);
        Assert.Equal(
            richBatch.ProcessIconsBase64[@"C:\Samples\sample-payload.exe"],
            actual.ProcessIconsBase64[@"C:\Samples\sample-payload.exe"]);

        // 2. Framed stream round-trip for CreditAck, Control, Heartbeat, and DyingGasp.
        using (var wireStream = new MemoryStream())
        {
            await TelemetryStreamProtocol.WriteFrameAsync(
                wireStream,
                new TelemetryStreamFrame(TelemetryStreamFrameKind.CreditAck, CreditAck: new TelemetryStreamCreditAck(120, 8, KillSwitchActive: true, ApiHookingEnabled: true)),
                ct);
            await TelemetryStreamProtocol.WriteFrameAsync(
                wireStream,
                new TelemetryStreamFrame(TelemetryStreamFrameKind.Control, Control: new TelemetryStreamControlUpdate(TelemetryEnabled: true, ApiHookingEnabled: true, KillSwitchActive: false)),
                ct);
            await TelemetryStreamProtocol.WriteFrameAsync(
                wireStream,
                new TelemetryStreamFrame(TelemetryStreamFrameKind.Heartbeat),
                ct);
            await TelemetryStreamProtocol.WriteFrameAsync(
                wireStream,
                new TelemetryStreamFrame(TelemetryStreamFrameKind.DyingGasp, TelemetryStreamBatchFlags.DyingGasp, Batch: richBatch),
                ct);

            wireStream.Position = 0;
            TelemetryStreamFrame? ack = await TelemetryStreamProtocol.ReadFrameAsync(wireStream, ct);
            Assert.Equal(new TelemetryStreamCreditAck(120, 8, KillSwitchActive: true, ApiHookingEnabled: true), ack!.CreditAck);

            TelemetryStreamFrame? ctrl = await TelemetryStreamProtocol.ReadFrameAsync(wireStream, ct);
            Assert.Equal(new TelemetryStreamControlUpdate(true, true, false), ctrl!.Control);

            TelemetryStreamFrame? hb = await TelemetryStreamProtocol.ReadFrameAsync(wireStream, ct);
            Assert.Equal(TelemetryStreamFrameKind.Heartbeat, hb!.Kind);

            TelemetryStreamFrame? dg = await TelemetryStreamProtocol.ReadFrameAsync(wireStream, ct);
            Assert.Equal(TelemetryStreamFrameKind.DyingGasp, dg!.Kind);
            Assert.Equal(richBatch.LastSequence, dg.Batch!.LastSequence);

            Assert.Null(await TelemetryStreamProtocol.ReadFrameAsync(wireStream, ct));
        }

        // 3. Adversarial malformed frames MUST throw InvalidDataException cleanly without OOM.
        // (a) Oversized string table count
        byte[] oversizedStrings = new byte[5];
        oversizedStrings[0] = 0; // CompressionNone
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(oversizedStrings.AsSpan(1, 4), TelemetryStreamProtocol.MaxStringsPerBatch + 1);
        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, oversizedStrings));

        // (b) Oversized string UTF-8 length
        byte[] oversizedStringLen = new byte[9];
        oversizedStringLen[0] = 0;
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(oversizedStringLen.AsSpan(1, 4), 1);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(oversizedStringLen.AsSpan(5, 4), TelemetryStreamProtocol.MaxStringUtf8Bytes + 1);
        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, oversizedStringLen));

        // (c) Invalid string table index (agentInstanceId index = 99 when stringCount = 0)
        byte[] badStringIdx = new byte[1 + 4 + 1 + 8 + 4];
        badStringIdx[0] = 0;
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(badStringIdx.AsSpan(1, 4), 0); // stringCount = 0
        badStringIdx[5] = 0; // flags
        System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(badStringIdx.AsSpan(6, 8), 1L); // lastSequence
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(badStringIdx.AsSpan(14, 4), 99); // invalid string index
        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, badStringIdx));

        // (d) Oversized processes count (MaxProcessesPerBatch + 1)
        byte[] oversizedProcs = new byte[1 + 4 + 1 + 8 + 4 + 1 + 8 + 4];
        oversizedProcs[0] = 0;
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(oversizedProcs.AsSpan(1, 4), 0); // stringCount = 0
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(oversizedProcs.AsSpan(14, 4), -1); // null agentInstanceId
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(oversizedProcs.AsSpan(27, 4), TelemetryStreamProtocol.MaxProcessesPerBatch + 1);
        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, oversizedProcs));

        // (e) Truncated payloads and unknown compression mode
        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, []));
        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, [0, 0, 0]));
        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, [2, 0, 0, 0, 0]));
        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.CreditAck, [1, 2, 3]));
        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Control, [1]));

        // (f) Decompression bomb (> MaxDecompressedFrameBytes) must abort with InvalidDataException without OOM.
        byte[] bombPayload;
        using (var bombMs = new MemoryStream())
        {
            bombMs.WriteByte(1); // CompressionDeflate
            using (var deflate = new DeflateStream(bombMs, CompressionLevel.Optimal, leaveOpen: true))
            {
                byte[] zeros = new byte[64 * 1024];
                int targetBytes = TelemetryStreamProtocol.MaxDecompressedFrameBytes + (256 * 1024);
                for (int written = 0; written < targetBytes; written += zeros.Length)
                {
                    deflate.Write(zeros, 0, zeros.Length);
                }
            }

            bombPayload = bombMs.ToArray();
        }

        _ = Assert.Throws<InvalidDataException>(() => TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, bombPayload));

        // (g) ReadFrameAsync rejects bad protocol version and oversized frame lengths.
        using (var badFrameStream = new MemoryStream())
        {
            byte[] header = new byte[6];
            header[0] = 99; // invalid version
            header[1] = (byte)TelemetryStreamFrameKind.Heartbeat;
            badFrameStream.Write(header);
            badFrameStream.Position = 0;
            _ = await Assert.ThrowsAsync<InvalidDataException>(() => TelemetryStreamProtocol.ReadFrameAsync(badFrameStream, ct));
        }

        using (var hugeLenStream = new MemoryStream())
        {
            byte[] header = new byte[6];
            header[0] = TelemetryStreamProtocol.ProtocolVersion;
            header[1] = (byte)TelemetryStreamFrameKind.Batch;
            System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(2, 4), TelemetryStreamProtocol.MaxCompressedFrameBytes + 1);
            hugeLenStream.Write(header);
            hugeLenStream.Position = 0;
            _ = await Assert.ThrowsAsync<InvalidDataException>(() => TelemetryStreamProtocol.ReadFrameAsync(hugeLenStream, ct));
        }
    }

    [Fact]
    public unsafe void EtwUnmanagedRingBufferWrapAroundAndAtomicPidBitmapStressWorkCleanly()
    {
        // 1. EtwUnmanagedRingBuffer deterministic wrap-around + full-drop recovery.
        Guid providerId = new("11223344-5566-7788-99AA-BBCCDDEEFF00");
        using (var ring = new EtwUnmanagedRingBuffer(capacityBytes: 4096, maxPayloadBytes: 512))
        {
            int[] variedLengths = [0, 1, 7, 13, 64, 199, 512];
            byte[] scratch = new byte[512];

            // Repeatedly fill and drain across dozens of 4096-byte ring wraps.
            for (int iter = 0; iter < 400; iter++)
            {
                int payloadLen = variedLengths[iter % variedLengths.Length];
                for (int b = 0; b < payloadLen; b++)
                {
                    scratch[b] = unchecked((byte)((iter * 31) + b));
                }

                fixed (byte* ptr = scratch)
                {
                    Assert.True(ring.TryEnqueue(
                        in providerId,
                        eventId: (ushort)(iter & 0xFFFF),
                        version: 2,
                        opcode: 1,
                        pointerSize: 8,
                        flags: 0,
                        processId: (uint)(1000 + iter),
                        timeStamp: 1_000_000L + iter,
                        processStartKey: (ulong)(50_000 + iter),
                        userData: payloadLen > 0 ? ptr : null,
                        userDataLength: (ushort)payloadLen));
                }

                Assert.True(ring.TryPeek(out EtwRingRecordHeader hdr, out ReadOnlySpan<byte> payload, out int advance));
                Assert.Equal(providerId, hdr.ProviderId);
                Assert.Equal((ushort)(iter & 0xFFFF), hdr.EventId);
                Assert.Equal((uint)(1000 + iter), hdr.ProcessId);
                Assert.Equal((ulong)(50_000 + iter), hdr.ProcessStartKey);
                Assert.Equal(payloadLen, payload.Length);
                for (int b = 0; b < payloadLen; b++)
                {
                    Assert.Equal(unchecked((byte)((iter * 31) + b)), payload[b]);
                }

                ring.Advance(advance);
                Assert.False(ring.HasData);
            }

            // Fill until full and verify DroppedCount increments without corrupting buffered records.
            int buffered = 0;
            fixed (byte* ptr = scratch)
            {
                while (ring.TryEnqueue(in providerId, (ushort)buffered, 1, 1, 8, 0, 42u, buffered, 99ul, ptr, 128))
                {
                    buffered++;
                }

                Assert.False(ring.TryEnqueue(in providerId, 9999, 1, 1, 8, 0, 42u, 9999, 99ul, ptr, 128));
            }

            Assert.True(buffered > 0);
            Assert.True(ring.DroppedCount >= 2);

            int drained = 0;
            while (ring.TryPeek(out EtwRingRecordHeader h, out ReadOnlySpan<byte> p, out int adv))
            {
                Assert.Equal((ushort)drained, h.EventId);
                Assert.Equal(128, p.Length);
                ring.Advance(adv);
                drained++;
            }

            Assert.Equal(buffered, drained);
            Assert.False(ring.HasData);

            // 2. Concurrent SPSC wrap-around stress (1 producer + 1 consumer over 15,000 events).
            ring.Reset();
            const int TotalEvents = 15_000;
            int producerDone = 0;
            long consumedCount = 0;
            long previousSeq = -1;
            Exception? consumerError = null;

            var consumerThread = new Thread(() =>
            {
                try
                {
                    while (Volatile.Read(ref producerDone) == 0 || ring.HasData)
                    {
                        if (!ring.TryPeek(out EtwRingRecordHeader h, out ReadOnlySpan<byte> p, out int adv))
                        {
                            Thread.Yield();
                            continue;
                        }

                        long seq = h.TimeStamp;
                        if (seq <= previousSeq)
                        {
                            throw new InvalidOperationException($"Out-of-order ETW ring sequence {seq} after {previousSeq}.");
                        }

                        if (p.Length != 32 || System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(p) != seq)
                        {
                            throw new InvalidOperationException($"Corrupted ETW ring payload for sequence {seq}.");
                        }

                        previousSeq = seq;
                        consumedCount++;
                        ring.Advance(adv);
                    }
                }
                catch (Exception ex)
                {
                    consumerError = ex;
                }
            });
            consumerThread.Start();

            byte[] prodBuf = new byte[32];
            fixed (byte* pProd = prodBuf)
            {
                for (int i = 0; i < TotalEvents; i++)
                {
                    System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(prodBuf, i);
                    _ = ring.TryEnqueue(in providerId, (ushort)(i & 0xFFFF), 1, 1, 8, 0, (uint)i, i, (ulong)i, pProd, 32);
                }
            }

            Volatile.Write(ref producerDone, 1);
            Assert.True(consumerThread.Join(TimeSpan.FromSeconds(15)), "SPSC ring consumer thread timed out.");
            Assert.Null(consumerError);
            Assert.Equal(TotalEvents, consumedCount + ring.DroppedCount);
            Assert.True(consumedCount > 0);
        }

        // 3. AtomicPidBitmap boundary PIDs + multi-threaded concurrent Set/Clear/Contains stress.
        var bitmap = new AtomicPidBitmap();
        Assert.False(bitmap.Contains(-1));
        Assert.False(bitmap.Contains(int.MinValue));
        bitmap.Set(-1);
        bitmap.Clear(-1);
        Assert.False(bitmap.Contains(-1));

        int[] boundaryPids = [0, 1, 31, 32, 63, 64, 4096, AtomicPidBitmap.MaxBitmapPid - 1, AtomicPidBitmap.MaxBitmapPid];
        for (int i = 0; i < boundaryPids.Length; i++)
        {
            int pid = boundaryPids[i];
            Assert.False(bitmap.Contains(pid));
            bitmap.Set(pid);
            Assert.True(bitmap.Contains(pid));
            bitmap.Clear(pid);
            Assert.False(bitmap.Contains(pid));
        }

        // Overflow PIDs (> MaxBitmapPid) use ref-counted tracking.
        int overflowA = AtomicPidBitmap.MaxBitmapPid + 1;
        int overflowB = AtomicPidBitmap.MaxBitmapPid + 4096;
        Assert.False(bitmap.Contains(overflowA));
        bitmap.Set(overflowA);
        bitmap.Set(overflowB);
        Assert.True(bitmap.Contains(overflowA));
        Assert.True(bitmap.Contains(overflowB));
        bitmap.Clear(overflowA);
        Assert.True(bitmap.Contains(overflowB));
        bitmap.Clear(overflowB);
        Assert.False(bitmap.Contains(overflowA));

        // 8 threads hammering adjacent bit positions in shared 32-bit words concurrently.
        const int ThreadCount = 8;
        const int PidsPerThread = 256;
        Parallel.For(0, ThreadCount, threadIndex =>
        {
            for (int round = 0; round < 50; round++)
            {
                for (int i = 0; i < PidsPerThread; i++)
                {
                    int pid = (i * ThreadCount) + threadIndex;
                    bitmap.Set(pid);
                    Assert.True(bitmap.Contains(pid));
                }

                for (int i = 0; i < PidsPerThread; i++)
                {
                    int pid = (i * ThreadCount) + threadIndex;
                    Assert.True(bitmap.Contains(pid));
                    bitmap.Clear(pid);
                    Assert.False(bitmap.Contains(pid));
                }
            }
        });

        for (int pid = 0; pid < ThreadCount * PidsPerThread; pid++)
        {
            Assert.False(bitmap.Contains(pid));
        }

        bitmap.Set(1234);
        bitmap.Set(overflowA);
        bitmap.ClearAll();
        Assert.False(bitmap.Contains(1234));
        Assert.False(bitmap.Contains(overflowA));
    }

    [Fact]
    public void PersistentSandboxBootSeqMigrationHibernationAndCrossBootTreeIsolation()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorBootSeq_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dbPath = Path.Combine(workspace, "persistent-bootseq.db");
        const string SandboxId = "sb-persistent-bootseq";
        const string SandboxName = "Persistent BootSeq Lab";

        Guid vm1 = Guid.NewGuid();
        Guid vm2Resumed = Guid.NewGuid();
        Guid vm3ColdBoot = Guid.NewGuid();
        const string AgentBoot1 = "agent-boot1-vmrs";
        const string AgentBoot2 = "agent-boot2-cold";
        DateTimeOffset t0 = new(2026, 12, 20, 10, 0, 0, TimeSpan.Zero);

        try
        {
            // 1. Seed a pre-upgrade v5 SQLite DB WITHOUT boot_seq column (simulating an already-hibernated .vmrs sandbox).
            SqliteDatabaseSupport.EnsureSqliteInitialized();
            string connStr = new SqliteConnectionStringBuilder
            {
                DataSource = dbPath,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Pooling = false,
            }.ToString();

            using (var legacyConn = new SqliteConnection(connStr))
            {
                legacyConn.Open();
                using SqliteCommand cmd = legacyConn.CreateCommand();
                cmd.CommandText = $"""
                    PRAGMA user_version = 5;
                    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                    CREATE TABLE processes (
                        instance_key TEXT PRIMARY KEY,
                        process_id INTEGER NOT NULL,
                        parent_process_id INTEGER NOT NULL,
                        process_start_key INTEGER NOT NULL DEFAULT 0,
                        parent_process_start_key INTEGER NOT NULL DEFAULT 0,
                        creator_process_id INTEGER NOT NULL DEFAULT 0,
                        creation_method TEXT,
                        image_name TEXT NOT NULL,
                        image_path TEXT,
                        command_line TEXT,
                        started_at_ticks INTEGER NOT NULL,
                        exited_at_ticks INTEGER,
                        exit_code INTEGER,
                        is_alive INTEGER NOT NULL,
                        is_tracked_root INTEGER NOT NULL,
                        source INTEGER NOT NULL
                    );
                    INSERT INTO meta (key, value) VALUES
                        ('schema_version', '5'),
                        ('sandbox_name', '{SandboxName}'),
                        ('last_runtime_vm_id', '{vm1:D}'),
                        ('last_agent_instance_id', '{AgentBoot1}'),
                        ('last_guest_sequence', '42'),
                        ('last_guest_signal_sequence', '7'),
                        ('global_sequence', '50');
                    INSERT INTO processes (
                        instance_key, process_id, parent_process_id,
                        process_start_key, parent_process_start_key, creator_process_id, creation_method,
                        image_name, image_path, command_line,
                        started_at_ticks, exited_at_ticks, exit_code, is_alive, is_tracked_root, source)
                    VALUES (
                        'b:{vm1:N}:k:5001', 1200, 400,
                        5001, 0, 0, NULL,
                        'editor.exe', 'C:\Apps\editor.exe', '"C:\Apps\editor.exe"',
                        {t0.UtcTicks}, NULL, NULL, 1, 1, 0);
                    """;
                cmd.ExecuteNonQuery();
            }

            // 2. Open with upgraded SandboxTelemetryDatabase: non-destructive boot_seq column added, data preserved.
            using (var db = new SandboxTelemetryDatabase(SandboxId, SandboxName, dbPath, NullLogger.Instance))
            {
                // 3. Simulate .vmrs hibernation restore: new RuntimeVmId (vm2Resumed), same in-guest GuestAgent (AgentBoot1).
                long resumedCursor = db.PreparePollCursor(
                    SandboxName,
                    vm2Resumed,
                    AgentBoot1,
                    ownerSid: null,
                    isResumingSavedState: true);
                Assert.Equal(42L, resumedCursor);

                // Merge resumed process snapshot containing the same ProcessStartKey = 5001 plus a new child post-resume.
                var resumedBatch = new GuestTelemetryBatch(
                    LastSequence: 45,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 1200,
                            ParentProcessId: 400,
                            ImageName: "editor.exe",
                            ImagePath: @"C:\Apps\editor.exe",
                            CommandLine: "\"C:\\Apps\\editor.exe\"",
                            StartedAtUtc: t0,
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: true,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 5001UL),
                        new TelemetryProcessRecord(
                            ProcessId: 1250,
                            ParentProcessId: 1200,
                            ImageName: "post-resume-child.exe",
                            ImagePath: @"C:\Apps\post-resume-child.exe",
                            CommandLine: null,
                            StartedAtUtc: t0.AddMinutes(10),
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: false,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 5002UL,
                            ParentProcessStartKey: 5001UL),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(45, t0.AddMinutes(10), "Created", @"C:\Users\admin\Desktop\after-vmrs.txt", "editor.exe", 1200, 32, null, true),
                    ],
                    Registry: [],
                    Network: [],
                    AgentInstanceId: AgentBoot1);

                db.MergeGuestBatch(SandboxName, resumedBatch, vm2Resumed, isResumingSavedState: true);

                TelemetryPageResponse afterResume = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: SandboxId,
                    Tab: TelemetryPageTab.ProcessTree,
                    Page: 1,
                    PageSize: 20));
                Assert.Equal(2, afterResume.TotalCount);
                Assert.All(afterResume.Processes!, p =>
                {
                    Assert.True(p.IsAlive);
                    Assert.Equal(1, p.BootSeq);
                });

                // 4. Cold boot #2 (isResumingSavedState: false, vm3ColdBoot): marks Boot #1 exited, increments boot_seq -> 2,
                //    and inserts a Boot #2 process reusing PID 1200 + an orphan Boot #2 child whose ParentProcessId == 1200
                //    (with a distinct Boot #2 parent not present in Boot #2, testing cross-boot PID reuse isolation!).
                long coldCursor = db.PreparePollCursor(
                    SandboxName,
                    vm3ColdBoot,
                    AgentBoot2,
                    ownerSid: null,
                    isResumingSavedState: false);
                Assert.Equal(0L, coldCursor);

                var boot2Batch = new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 1200,
                            ParentProcessId: 400,
                            ImageName: "boot2-app.exe",
                            ImagePath: @"C:\Apps\boot2-app.exe",
                            CommandLine: null,
                            StartedAtUtc: t0.AddHours(1),
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: true,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 5001UL),
                        new TelemetryProcessRecord(
                            ProcessId: 1300,
                            ParentProcessId: 1250, // Reuses Boot #1's child PID 1250, which does NOT exist in Boot #2!
                            ImageName: "boot2-orphan.exe",
                            ImagePath: @"C:\Apps\boot2-orphan.exe",
                            CommandLine: null,
                            StartedAtUtc: t0.AddHours(1).AddSeconds(5),
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsAlive: true,
                            IsTrackedRoot: true,
                            Source: TelemetrySource.LiveKernel,
                            ProcessStartKey: 6001UL,
                            ParentProcessStartKey: 5002UL),
                    ],
                    Files: [],
                    Registry: [],
                    Network: [],
                    AgentInstanceId: AgentBoot2);

                db.MergeGuestBatch(SandboxName, boot2Batch, vm3ColdBoot, isResumingSavedState: false);

                TelemetryPageResponse allProcsPage = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: SandboxId,
                    Tab: TelemetryPageTab.ProcessTree,
                    Page: 1,
                    PageSize: 20));
                Assert.Equal(4, allProcsPage.TotalCount);
                List<TelemetryProcessRecord> allProcs = [.. allProcsPage.Processes!];

                TelemetryProcessRecord boot1Editor = Assert.Single(allProcs, p => p.ImageName == "editor.exe");
                TelemetryProcessRecord boot1Child = Assert.Single(allProcs, p => p.ImageName == "post-resume-child.exe");
                TelemetryProcessRecord boot2App = Assert.Single(allProcs, p => p.ImageName == "boot2-app.exe");
                TelemetryProcessRecord boot2Orphan = Assert.Single(allProcs, p => p.ImageName == "boot2-orphan.exe");

                Assert.False(boot1Editor.IsAlive);
                Assert.False(boot1Child.IsAlive);
                Assert.Equal(1, boot1Editor.BootSeq);
                Assert.Equal(1, boot1Child.BootSeq);
                Assert.True(boot2App.IsAlive);
                Assert.True(boot2Orphan.IsAlive);
                Assert.Equal(2, boot2App.BootSeq);
                Assert.Equal(2, boot2Orphan.BootSeq);

                // Verify SQLite BuildIndentedProcessRows NEVER parents boot2-orphan under boot1's PID 1250 / StartKey 5002.
                List<(TelemetryProcessRecord Process, int Depth)> indented = SandboxTelemetryDatabase.BuildIndentedProcessRows(allProcs);
                Assert.Equal(4, indented.Count);
                Assert.Equal(0, Assert.Single(indented, r => r.Process.ImageName == "editor.exe").Depth);
                Assert.Equal(1, Assert.Single(indented, r => r.Process.ImageName == "post-resume-child.exe").Depth);
                Assert.Equal(0, Assert.Single(indented, r => r.Process.ImageName == "boot2-app.exe").Depth);
                Assert.Equal(0, Assert.Single(indented, r => r.Process.ImageName == "boot2-orphan.exe").Depth);

                // Verify InspectorViewModel process tree lookup also strictly isolates Boot #2 from Boot #1.
                InspectorViewModel.BuildProcessLookup(
                    allProcs,
                    out _,
                    out Dictionary<string, string?> parentKeyByNodeKey,
                    out _);

                string boot1EditorKey = InspectorViewModel.GetProcessItemKey(boot1Editor);
                string boot1ChildKey = InspectorViewModel.GetProcessItemKey(boot1Child);
                string boot2AppKey = InspectorViewModel.GetProcessItemKey(boot2App);
                string boot2OrphanKey = InspectorViewModel.GetProcessItemKey(boot2Orphan);

                Assert.NotEqual(boot1EditorKey, boot2AppKey);
                Assert.Equal(boot1EditorKey, parentKeyByNodeKey[boot1ChildKey]);
                Assert.Null(parentKeyByNodeKey[boot2AppKey]);
                Assert.Null(parentKeyByNodeKey[boot2OrphanKey]);

                // Verify locate query disambiguates BOTH Boot #1 and Boot #2 processes sharing ProcessStartKey = 5001.
                string boot1LocateKey = InspectorViewModel.GetProcessLocateKey(boot1Editor);
                string boot2LocateKey = InspectorViewModel.GetProcessLocateKey(boot2App);
                Assert.StartsWith("proc:b1:", boot1LocateKey, StringComparison.Ordinal);
                Assert.StartsWith("proc:b2:", boot2LocateKey, StringComparison.Ordinal);

                TelemetryPageResponse locateBoot1 = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: SandboxId,
                    Tab: TelemetryPageTab.ProcessTree,
                    Page: 1,
                    PageSize: 1,
                    LocateItemKey: boot1LocateKey));
                Assert.NotNull(locateBoot1.LocatedRowIndexOnPage);
                Assert.Single(locateBoot1.Processes!);
                Assert.Equal("editor.exe", locateBoot1.Processes![0].ImageName);

                TelemetryPageResponse locateBoot2 = db.QueryPage(new TelemetryPageQueryRequest(
                    SandboxId: SandboxId,
                    Tab: TelemetryPageTab.ProcessTree,
                    Page: 1,
                    PageSize: 1,
                    LocateItemKey: boot2LocateKey));
                Assert.NotNull(locateBoot2.LocatedRowIndexOnPage);
                Assert.Single(locateBoot2.Processes!);
                Assert.Equal("boot2-app.exe", locateBoot2.Processes![0].ImageName);

                // Verify Inspector provenance formatting handles PersistenceService / PersistenceScheduledTask.
                Assert.False(string.IsNullOrEmpty(InspectorViewModel.FormatCreationMethod("PersistenceService")));
                Assert.False(string.IsNullOrEmpty(InspectorViewModel.FormatCreationMethod("PersistenceScheduledTask")));
            }
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task PersistentWatchlistSeedingAndEarlyBootRetroactiveAdoptionEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorWatchSeed_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dbPath = Path.Combine(workspace, "watch-seed.db");

        try
        {
            // 1. Populate Boot #1 SQLite telemetry with dropped artifacts + persistence registry entries.
            DateTimeOffset t0 = DateTimeOffset.UtcNow;
            PersistentTelemetryWatchSeed seed;
            using (var db = new SandboxTelemetryDatabase("sb-watch-seed", "Watch Seed Lab", dbPath, NullLogger.Instance))
            {
                var boot1Batch = new GuestTelemetryBatch(
                    LastSequence: 20,
                    Processes: [],
                    Files:
                    [
                        new(1, t0, "Created", @"C:\Users\admin\AppData\Local\persist_app.exe", "installer.exe", 500, 1024, null, true),
                        new(2, t0.AddSeconds(1), "Created", @"C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\boot_helper.vbs", "installer.exe", 500, 256, null, true),
                        new(3, t0.AddSeconds(2), "Created", @"C:\Windows\System32\Tasks\MyApp\AutoSync", "schtasks.exe", 501, 512, null, true),
                        new(4, t0.AddSeconds(3), "Created", @"C:\Windows\System32\Tasks\Microsoft\Windows\UpdateOrchestrator\StockOsTask", "svchost.exe", 502, 512, null, true),
                        new(5, t0.AddSeconds(4), "Created", @"C:\Users\admin\Documents\readme.txt", "installer.exe", 500, 64, null, true),
                        new(6, t0.AddSeconds(5), "Created", @"C:\Windows\WinSxS\amd64_pkg\noise.exe", "TiWorker.exe", 503, 1024, null, true),
                        new(7, t0.AddSeconds(5), "Created", @"C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\desktop.ini", "explorer.exe", 504, 128, null, true),
                    ],
                    Registry:
                    [
                        new(10, t0.AddSeconds(6), "SetValue", @"HKLM\SYSTEM\CurrentControlSet\Services\MyPersistSvc", "ImagePath", @"""C:\ProgramData\MySvc\svc_daemon.exe"" --run", "installer.exe", 500, IsPersistence: true),
                        new(11, t0.AddSeconds(7), "SetValue", @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\RegPersistTask", "Id", "{1234}", "installer.exe", 500, IsPersistence: true),
                        new(12, t0.AddSeconds(8), "SetValue", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "MyRunner", @"%SystemRoot%\System32\cmd /c C:\ProgramData\MyTool\launcher.bat", "installer.exe", 500, IsPersistence: true),
                        new(13, t0.AddSeconds(9), "SetValue", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "DllPersist", @"rundll32.exe C:\Users\admin\AppData\Local\implant.dll,Entry", "installer.exe", 500, IsPersistence: true),
                        new(14, t0.AddSeconds(10), "SetValue", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "PsSingleQuote", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -Command ""& 'C:\Users\admin\My App\run.ps1'""", "installer.exe", 500, IsPersistence: true),
                        new(15, t0.AddSeconds(11), "SetValue", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "DeletedRun", @"C:\ProgramData\Deleted\removed.exe", "installer.exe", 500, IsPersistence: true),
                        new(16, t0.AddSeconds(12), "DeleteValue", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "DeletedRun", null, "installer.exe", 500, IsPersistence: true),
                        new(17, t0.AddSeconds(13), "SetValue", @"HKLM\SYSTEM\CurrentControlSet\Services\TempDeletedSvc", "ImagePath", @"C:\ProgramData\Deleted\temp_svc.exe", "installer.exe", 500, IsPersistence: true),
                        new(18, t0.AddSeconds(14), "DeleteKey", @"HKLM\SYSTEM\CurrentControlSet\Services\TempDeletedSvc", null, null, "installer.exe", 500, IsPersistence: true),
                        new(19, t0.AddSeconds(15), "SetValue", @"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules", "MyRule", "v2.30|Action=Allow", "installer.exe", 500, IsPersistence: true),
                        new(20, t0.AddSeconds(16), "SetValue", @"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\MyApp", "EventMessageFile", @"C:\ProgramData\MyApp\msg.dll", "installer.exe", 500, IsPersistence: true),
                    ],
                    Network: []);
                db.MergeGuestBatch("Watch Seed Lab", boot1Batch, Guid.NewGuid());
                db.InsertHostMemoryCaptureEvent(
                    new TelemetryFileEvent(99, t0.AddSeconds(17), "MemoryCapture", @"C:\ProgramData\Sandvisor\telemetry\memcaptures\capture.exe", "installer.exe", 500, 4096, "aa", true, TelemetrySource.UserApiHook));

                seed = db.GetPersistentWatchlistSeed();
            }

            Assert.Contains(@"C:\Users\admin\AppData\Local\persist_app.exe", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(@"C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\boot_helper.vbs", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(@"C:\ProgramData\MySvc\svc_daemon.exe", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(@"C:\ProgramData\MyTool\launcher.bat", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(@"C:\Users\admin\AppData\Local\implant.dll", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(@"C:\Users\admin\My App\run.ps1", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);

            // Must exclude deleted persistence targets, generic Windows hosts, non-runnable docs, WinSxS/desktop.ini noise, MemoryCaptures, and stock OS tasks/services.
            Assert.DoesNotContain(@"C:\ProgramData\Deleted\removed.exe", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(@"C:\ProgramData\Deleted\temp_svc.exe", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(@"C:\Windows\System32\cmd.exe", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(@"C:\Users\admin\Documents\readme.txt", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(@"C:\Windows\WinSxS\amd64_pkg\noise.exe", seed.WatchLaunchPaths, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(seed.WatchLaunchPaths, p => p.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(seed.WatchLaunchPaths, p => p.Contains("memcaptures", StringComparison.OrdinalIgnoreCase));

            Assert.Contains("MyPersistSvc", seed.WatchServiceNames, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain("TempDeletedSvc", seed.WatchServiceNames, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain("SharedAccess", seed.WatchServiceNames, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain("EventLog", seed.WatchServiceNames, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(@"MyApp\AutoSync", seed.WatchScheduledTaskNames, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("RegPersistTask", seed.WatchScheduledTaskNames, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain(seed.WatchScheduledTaskNames, t => t.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase));

            // 2. Drive Boot #2 GuestAgent: early-boot processes/services/tasks start BEFORE ConfigureTelemetry arrives.
            using var collector = new KernelTelemetryCollector(
                sessionName: $"SandvisorEarlyBoot_{Guid.NewGuid():N}",
                enableEtwSession: false);
            collector.SetTelemetryEnabled(true);

            await using var server = new GuestControlServer(
                telemetryCollector: collector,
                ownsTelemetryCollector: false,
                railTrackerPipeName: null,
                launchProcessesWithoutWindow: true);

            List<int> promotedPids = [];
            collector.TrackedProcessPromoted += (pid, _) => promotedPids.Add(pid);

            const int ExplorerPid = 4100;
            const int EarlyPersistPid = 4200;
            const int EarlyPersistChildPid = 4201;
            const int EarlyExplorerChildPid = 4300;
            const int EarlyServicePid = 4400;
            const int EarlyTaskPid = 4500;
            const int UnrelatedOsPid = 4600;

            collector.RecordProcessStart(ExplorerPid, 1000, @"C:\Windows\explorer.exe", startedAtUtc: t0, processStartKey: 10001UL);
            collector.RecordProcessStart(EarlyPersistPid, 900, @"C:\Users\admin\AppData\Local\persist_app.exe", startedAtUtc: t0.AddMilliseconds(100), processStartKey: 10002UL);
            collector.RecordProcessStart(EarlyPersistChildPid, EarlyPersistPid, @"C:\Users\admin\AppData\Local\persist_child.exe", startedAtUtc: t0.AddMilliseconds(200), processStartKey: 10003UL);
            collector.RecordProcessStop(EarlyPersistChildPid, exitCode: 0, exitedAtUtc: t0.AddMilliseconds(300), processStartKey: 10003UL);
            collector.RecordProcessStart(EarlyExplorerChildPid, ExplorerPid, @"C:\Program Files\MyApp\gui.exe", startedAtUtc: t0.AddMilliseconds(400), processStartKey: 10004UL);
            collector.RecordProcessStart(EarlyServicePid, 700, @"C:\ProgramData\MySvc\svc_daemon.exe", startedAtUtc: t0.AddMilliseconds(500), processStartKey: 10005UL);
            collector.HandleServiceStarted(EarlyServicePid, "MyPersistSvc", @"C:\ProgramData\MySvc\svc_daemon.exe");
            collector.RecordProcessStart(EarlyTaskPid, 800, @"C:\ProgramData\TaskWorker\worker.exe", startedAtUtc: t0.AddMilliseconds(600), processStartKey: 10006UL);
            collector.HandleScheduledTaskProcessStarted(@"\RegPersistTask", @"C:\ProgramData\TaskWorker\worker.exe", EarlyTaskPid);
            collector.RecordProcessStart(UnrelatedOsPid, 700, @"C:\Windows\System32\unrelated_bg.exe", startedAtUtc: t0.AddMilliseconds(700), processStartKey: 10007UL);

            // Before ConfigureTelemetry arrives, none of these early-boot processes are tracked yet.
            GuestTelemetryBatch beforeConfig = collector.DrainOrGetSince(0);
            Assert.Empty(beforeConfig.Processes);

            // 3. Deliver ConfigureTelemetry with persistent seed (WatchPersistentPaths kept separate from active WatchLaunchPaths) + TrackInteractiveShellChildren = true.
            GuestControlResponse configResp = await server.HandleRequestAsync(
                new GuestControlRequest(
                    RequestId: "cfg-persistent-boot2",
                    Command: GuestControlCommands.ConfigureTelemetry,
                    TelemetryEnabled: true,
                    TrackInteractiveShellChildren: true,
                    WatchPersistentPaths: seed.WatchLaunchPaths,
                    WatchServiceNames: seed.WatchServiceNames,
                    WatchScheduledTaskNames: seed.WatchScheduledTaskNames),
                ct);
            Assert.True(configResp.Success, configResp.ErrorMessage);

            GuestTelemetryBatch afterConfig = collector.DrainOrGetSince(0);
            Assert.Contains(afterConfig.Processes, p => p.ProcessId == EarlyPersistPid && p.IsTrackedRoot);
            Assert.Contains(afterConfig.Processes, p => p.ProcessId == EarlyPersistChildPid && p.ParentProcessId == EarlyPersistPid && !p.IsAlive);
            Assert.Contains(afterConfig.Processes, p => p.ProcessId == EarlyExplorerChildPid && p.IsTrackedRoot);
            Assert.Contains(afterConfig.Processes, p => p.ProcessId == EarlyServicePid && p.CreationMethod == "PersistenceService" && p.IsTrackedRoot);
            Assert.Contains(afterConfig.Processes, p => p.ProcessId == EarlyTaskPid && p.CreationMethod == "PersistenceScheduledTask" && p.IsTrackedRoot);
            Assert.DoesNotContain(afterConfig.Processes, p => p.ProcessId == UnrelatedOsPid);

            // 4. Subsequent post-config seeded service & task starts match immediately too.
            const int LateServicePid = 4700;
            const int LateTaskPid = 4800;
            collector.HandleServiceStarted(LateServicePid, "MyPersistSvc", @"C:\ProgramData\MySvc\late_svc.exe");
            collector.HandleScheduledTaskProcessStarted(@"\MyApp\AutoSync", @"C:\ProgramData\MyApp\sync.exe", LateTaskPid);

            GuestTelemetryBatch afterLate = collector.DrainOrGetSince(afterConfig.LastSequence);
            Assert.Contains(afterLate.Processes, p => p.ProcessId == LateServicePid && p.CreationMethod == "PersistenceService");
            Assert.Contains(afterLate.Processes, p => p.ProcessId == LateTaskPid && p.CreationMethod == "PersistenceScheduledTask");
            Assert.NotEmpty(promotedPids);
        }
        finally
        {
            SandboxTelemetryDatabase.DeleteDatabaseFiles(dbPath);
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    [Fact]
    public void InspectTierAFileProbeFastPathDetectsAgentDirectoryAcrossDeviceAndDrivePaths()
    {
        using var collector = new KernelTelemetryCollector(
            sessionName: $"SandvisorTierAFastPath_{Guid.NewGuid():N}",
            enableEtwSession: false);
        collector.SetTelemetryEnabled(true);
        collector.ConfigureReverseMonitoringIdentity(
            serviceName: "SandvisorTestSvc",
            railTrackerPipeName: "SandvisorTestPipe",
            agentDirectory: @"C:\ProgramData\Svc_Rand999");
        collector.RegisterMountPointMapping(@"\Device\TestVol1", @"C:\");

        long nowFileTime = DateTimeOffset.UtcNow.ToFileTime();

        // Unrelated high-frequency path must not emit any tamper signal.
        collector.InspectTierAFileProbe(5001, 70001UL, @"\Device\TestVol1\Users\admin\Desktop\notes.txt", nowFileTime);
        GuestTelemetryBatch benignBatch = collector.DrainOrGetSince(0);
        Assert.True(benignBatch.SecuritySignals is null or { Count: 0 });

        // NT device path matching agent directory must emit AgentPipeOrPathProbed.
        collector.InspectTierAFileProbe(5001, 70001UL, @"\Device\TestVol1\ProgramData\Svc_Rand999\agent.exe", nowFileTime);
        GuestTelemetryBatch ntPathBatch = collector.DrainOrGetSince(0);
        Assert.NotNull(ntPathBatch.SecuritySignals);
        Assert.Contains(ntPathBatch.SecuritySignals, s => s.SignalCode == "AgentPipeOrPathProbed");

        // NT \??\ drive path variant for a distinct PID must also emit AgentPipeOrPathProbed.
        collector.InspectTierAFileProbe(5002, 70002UL, @"\??\C:\ProgramData\Svc_Rand999\config.json", nowFileTime);
        GuestTelemetryBatch dosPathBatch = collector.DrainOrGetSince(0);
        Assert.NotNull(dosPathBatch.SecuritySignals);
        Assert.Contains(dosPathBatch.SecuritySignals, s => s.SignalCode == "AgentPipeOrPathProbed" && s.ProcessId == 5002);

        // Direct drive directory match (no trailing backslash) must also emit AgentPipeOrPathProbed.
        collector.InspectTierAFileProbe(5003, 70003UL, @"C:\ProgramData\Svc_Rand999", nowFileTime);
        GuestTelemetryBatch exactDirBatch = collector.DrainOrGetSince(0);
        Assert.NotNull(exactDirBatch.SecuritySignals);
        Assert.Contains(exactDirBatch.SecuritySignals, s => s.SignalCode == "AgentPipeOrPathProbed" && s.ProcessId == 5003);

        // Out-of-order cross-stream timestamps (HookRing draining slightly ahead of ETW by 150ms)
        // must NOT wipe the rolling bulk-sweep window, while file mutations must NEVER be suppressed.
        const int sweeperPid = 5004;
        long hookTicks = DateTimeOffset.UtcNow.UtcTicks;
        for (int targetPid = 6000; targetPid < 6012; targetPid++)
        {
            collector.RecordCallerProcessEnumTarget(sweeperPid, targetPid, hookTicks);
        }

        long earlierEtwTicks = hookTicks - TimeSpan.FromMilliseconds(150).Ticks;
        Assert.True(collector.IsCallerDoingBulkProcessSweep(sweeperPid, earlierEtwTicks));
        collector.RecordCallerProcessEnumTarget(sweeperPid, 6099, earlierEtwTicks);
        Assert.True(collector.IsCallerDoingBulkProcessSweep(sweeperPid, hookTicks));

        long earlierEtwFileTime = DateTimeOffset.FromFileTime(nowFileTime).AddMilliseconds(-150).ToFileTime();
        collector.InspectTierAFileProbe(sweeperPid, 70004UL, @"C:\ProgramData\Svc_Rand999\agent.exe", earlierEtwFileTime, createOptions: 1u << 24, eventId: 12, isMutation: false);
        GuestTelemetryBatch sweepReadBatch = collector.DrainOrGetSince(exactDirBatch.LastSequence);
        Assert.DoesNotContain(sweepReadBatch.SecuritySignals ?? [], s => s.ProcessId == sweeperPid);

        // Mutation or FILE_SUPERSEDE (disposition=0) must still alert even during an active bulk sweep.
        collector.InspectTierAFileProbe(sweeperPid, 70004UL, @"C:\ProgramData\Svc_Rand999\agent.exe", earlierEtwFileTime, createOptions: 0u, eventId: 12, isMutation: false);
        GuestTelemetryBatch supersedeBatch = collector.DrainOrGetSince(exactDirBatch.LastSequence);
        Assert.NotNull(supersedeBatch.SecuritySignals);
        Assert.Contains(supersedeBatch.SecuritySignals, s => s.SignalCode == "AgentPipeOrPathProbed" && s.ProcessId == sweeperPid);
    }

    [Fact]
    public async Task StoppedSandboxHistoryRetentionDeleteRenameExportAndQuotaEndToEndAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorHistoryRetention_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);
        string dataRoot = Path.Combine(workspace, "data");
        string exportDir = Path.Combine(workspace, "exports");
        Directory.CreateDirectory(dataRoot);
        Directory.CreateDirectory(exportDir);

        string ownerSid = ProcessTokenHelper.GetCurrentUserSid();
        var ownerCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: false);
        var otherStandardCaller = new CallerIdentityInfo(1234, "S-1-5-21-999999999-111111111-222222222-1099", IsElevatedAdmin: false);
        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, ownerSid, IsElevatedAdmin: true);

        using var configStore = new SandvisorConfigStore(dataRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var warmStandbyPool = new WarmStandbyPool(configStore, hcsComputeManager, hcnNetworkManager, vhdxManager);

        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            templateProvisioningHook: null,
            logger: NullLogger<SandboxOrchestrator>.Instance,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady());

        try
        {
            await orchestrator.InitializeAsync(ct);

            DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-15);
            string ephId = "eph-0001aaaa";
            string ephDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, ephId);
            string memDir = Path.Combine(dataRoot, "telemetry", "memcaptures", ephId);
            Directory.CreateDirectory(memDir);
            string memFile = Path.Combine(memDir, "unpacked-stage.bin");
            byte[] memBytes = "MZ-TEST-MEMORY-PAYLOAD"u8.ToArray();
            await File.WriteAllBytesAsync(memFile, memBytes, ct);

            // Seed ephemeral DB with an alive process, a guest-disk artifact, a host MemoryCapture artifact, and XSS-containing text.
            using (var db = new SandboxTelemetryDatabase(ephId, "<script>alert(1)</script>Sample.exe", ephDbPath))
            {
                db.MergeGuestBatch("<script>alert(1)</script>Sample.exe", new GuestTelemetryBatch(
                    LastSequence: 3,
                    Processes:
                    [
                        new TelemetryProcessRecord(
                            ProcessId: 4100,
                            ParentProcessId: 1000,
                            ImageName: "sample.exe",
                            ImagePath: @"C:\SandvisorIncoming\sample.exe",
                            CommandLine: "\"sample.exe\" <img src=x onerror=alert(1)>",
                            StartedAtUtc: t0,
                            ExitedAtUtc: null,
                            ExitCode: null,
                            IsTrackedRoot: true,
                            IsAlive: true,
                            Source: TelemetrySource.LiveKernel),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(
                            Sequence: 1,
                            TimestampUtc: t0.AddSeconds(2),
                            Action: "Created",
                            Path: @"C:\Users\admin\AppData\Local\dropped.dll",
                            ProcessName: "sample.exe",
                            ProcessId: 4100,
                            SizeBytes: 4096,
                            Sha256: null,
                            CanExtract: true,
                            Source: TelemetrySource.LiveKernel),
                        // Guest-forged MemoryCapture (is_host_verified = 0) must NOT be treated as extractable after disk destruction.
                        new TelemetryFileEvent(
                            Sequence: 2,
                            TimestampUtc: t0.AddSeconds(3),
                            Action: "MemoryCapture",
                            Path: @"C:\Users\admin\AppData\Local\forged-memcapture.bin",
                            ProcessName: "sample.exe",
                            ProcessId: 4100,
                            SizeBytes: 512,
                            Sha256: "forged",
                            CanExtract: true,
                            Source: TelemetrySource.UserApiHook),
                    ],
                    Registry: [],
                    Network: []), ownerSid: ownerSid);

                // Genuine host-verified memory capture (is_host_verified = 1) staged in host memcaptures/.
                db.InsertHostMemoryCaptureEvent(new TelemetryFileEvent(
                    Sequence: 0,
                    TimestampUtc: t0.AddSeconds(4),
                    Action: "MemoryCapture",
                    Path: memFile,
                    ProcessName: "sample.exe",
                    ProcessId: 4100,
                    SizeBytes: memBytes.Length,
                    Sha256: "abc123",
                    CanExtract: true,
                    Source: TelemetrySource.UserApiHook));
            }

            // Archive the ephemeral sandbox via ArchiveSandboxTelemetry.
            orchestrator.TelemetryCoordinator.ArchiveSandboxTelemetry(new TelemetryArchiveMetadata(
                SandboxId: ephId,
                SandboxName: "<script>alert(1)</script>Sample.exe",
                LifecycleMode: LifecycleMode.Ephemeral,
                OwnerSid: ownerSid,
                TemplateName: "Default Template",
                LaunchTargetPath: @"C:\Downloads\sample.exe",
                LaunchTargetIsDirectory: false,
                StartedAtUtc: t0,
                ArchivedAtUtc: t0.AddMinutes(1),
                IsMonitoringEnabled: true,
                IsForensicHold: false));

            // 1. Overview returns archived record with HasDisk=false, ONLY host-verified memory capture counted as extractable,
            //    and releases archived DB connections promptly (no connection pinning).
            IpcResponse overviewResp = await orchestrator.HandleRequestAsync(
                new IpcRequest("ov-1", IpcCommandNames.GetTelemetryOverview),
                ownerCaller,
                ct);
            Assert.True(overviewResp.Success, overviewResp.ErrorMessage);
            Assert.Equal(0, orchestrator.TelemetryCoordinator.OpenDatabaseCount);
            TelemetrySandboxOverviewItem archivedOverview = Assert.Single(
                overviewResp.TelemetryOverview!.Items,
                i => i.SandboxId == ephId);
            Assert.True(archivedOverview.IsArchived);
            Assert.False(archivedOverview.HasDisk);
            Assert.Equal(LifecycleMode.Ephemeral, archivedOverview.LifecycleMode);
            Assert.Equal(3, archivedOverview.ArtifactCount);
            Assert.Equal(1, archivedOverview.ExtractableArtifactCount);
            Assert.True(archivedOverview.StorageSizeBytes > memBytes.Length);

            // Other standard user MUST NOT see owner's archived record in Overview.
            IpcResponse otherOverviewResp = await orchestrator.HandleRequestAsync(
                new IpcRequest("ov-other", IpcCommandNames.GetTelemetryOverview),
                otherStandardCaller,
                ct);
            Assert.True(otherOverviewResp.Success);
            Assert.DoesNotContain(otherOverviewResp.TelemetryOverview!.Items, i => i.SandboxId == ephId);

            // 2. Summary & paged Artifacts reflect archived state (processes marked exited, disk-only CanExtract=false, memcapture CanExtract=true).
            IpcResponse summaryResp = await orchestrator.HandleRequestAsync(
                new IpcRequest("sum-1", IpcCommandNames.GetSandboxTelemetrySummary, SandboxId: ephId),
                ownerCaller,
                ct);
            Assert.True(summaryResp.Success, summaryResp.ErrorMessage);
            Assert.True(summaryResp.TelemetrySummary!.IsArchived);
            Assert.False(summaryResp.TelemetrySummary.HasDisk);
            Assert.False(summaryResp.TelemetrySummary.CanOfflineScan);
            Assert.True(summaryResp.TelemetrySummary.HasExtractableArtifacts);
            Assert.All(summaryResp.TelemetrySummary.GraphProcesses, p => Assert.False(p.IsAlive));

            IpcResponse pageResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "page-1",
                    IpcCommandNames.QuerySandboxTelemetryPage,
                    SandboxId: ephId,
                    TelemetryPageQuery: new TelemetryPageQueryRequest(ephId, TelemetryPageTab.Artifacts)),
                ownerCaller,
                ct);
            Assert.True(pageResp.Success, pageResp.ErrorMessage);
            TelemetryArtifactRecord diskRow = Assert.Single(pageResp.TelemetryPage!.Artifacts!, a => a.FileName == "dropped.dll");
            TelemetryArtifactRecord forgedMemRow = Assert.Single(pageResp.TelemetryPage.Artifacts!, a => a.FileName == "forged-memcapture.bin");
            TelemetryArtifactRecord memRow = Assert.Single(pageResp.TelemetryPage.Artifacts!, a => a.FileName == "unpacked-stage.bin");
            Assert.False(diskRow.CanExtract);
            Assert.False(forgedMemRow.CanExtract);
            Assert.True(memRow.CanExtract);

            // Files tab must likewise only mark host-verified memory captures as extractable when disk is destroyed.
            IpcResponse filesPageResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "files-page-1",
                    IpcCommandNames.QuerySandboxTelemetryPage,
                    SandboxId: ephId,
                    TelemetryPageQuery: new TelemetryPageQueryRequest(ephId, TelemetryPageTab.Files)),
                ownerCaller,
                ct);
            Assert.True(filesPageResp.Success, filesPageResp.ErrorMessage);
            TelemetryFileEvent forgedFileEvent = Assert.Single(filesPageResp.TelemetryPage!.Files!, f => f.Path.EndsWith("forged-memcapture.bin", StringComparison.OrdinalIgnoreCase));
            TelemetryFileEvent verifiedFileEvent = Assert.Single(filesPageResp.TelemetryPage.Files!, f => f.Path.EndsWith("unpacked-stage.bin", StringComparison.OrdinalIgnoreCase));
            Assert.False(forgedFileEvent.CanExtract);
            Assert.True(verifiedFileEvent.CanExtract);

            // 3. Offline scan & EndSandboxAnalysis fallback on destroyed-disk archived record return PreconditionFailed;
            //    unauthorized caller is denied with ElevationRequired.
            IpcResponse scanResp = await orchestrator.HandleRequestAsync(
                new IpcRequest("scan-1", IpcCommandNames.RunOfflineDiskScan, SandboxId: ephId),
                ownerCaller,
                ct);
            Assert.False(scanResp.Success);
            Assert.Equal(IpcErrorCodes.PreconditionFailed, scanResp.ErrorCode);

            IpcResponse endAnalysisResp = await orchestrator.HandleRequestAsync(
                new IpcRequest("end-analysis-1", IpcCommandNames.EndSandboxAnalysis, SandboxId: ephId),
                ownerCaller,
                ct);
            Assert.False(endAnalysisResp.Success);
            Assert.Equal(IpcErrorCodes.PreconditionFailed, endAnalysisResp.ErrorCode);

            IpcResponse endAnalysisDenied = await orchestrator.HandleRequestAsync(
                new IpcRequest("end-analysis-denied", IpcCommandNames.EndSandboxAnalysis, SandboxId: ephId),
                otherStandardCaller,
                ct);
            Assert.False(endAnalysisDenied.Success);
            Assert.Equal(IpcErrorCodes.ElevationRequired, endAnalysisDenied.ErrorCode);

            // 4. ExtractArtifacts succeeds on archived record by staging the host memcapture file!
            string extractZip = Path.Combine(exportDir, "mem-extract.zip");
            IpcResponse extractResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "ext-1",
                    IpcCommandNames.ExtractArtifacts,
                    SandboxId: ephId,
                    ExtractArtifacts: new ExtractArtifactsRequest(ephId, null, extractZip)),
                ownerCaller,
                ct);
            Assert.True(extractResp.Success, extractResp.ErrorMessage);
            Assert.True(File.Exists(extractZip));
            using (ZipArchive zip = EncryptedZipTestReader.OpenDecrypted(extractZip, ArtifactArchiveFormat.Password))
            {
                ZipArchiveEntry memEntry = Assert.Single(
                    zip.Entries,
                    e => e.FullName.Contains("unpacked-stage.bin", StringComparison.OrdinalIgnoreCase));
                await using Stream memStream = memEntry.Open();
                using var memContent = new MemoryStream();
                await memStream.CopyToAsync(memContent, ct);
                Assert.Equal(memBytes, memContent.ToArray());
            }

            // The capture was planted as plain bytes, like an older release left it. The export encrypts it first.
            AssertEncryptedCapture(memFile, memBytes);

            // The background conversion after startup does the same for every sandbox, keeps the file time and
            // cleans up after an interrupted run.
            string legacyDir = Path.Combine(dataRoot, "telemetry", "memcaptures", "sbx-legacy-captures");
            Directory.CreateDirectory(legacyDir);
            string legacyFile = Path.Combine(legacyDir, "legacy.pe.bin");
            string staleTempFile = legacyFile + ".converting";
            DateTime legacyTimeUtc = new(2026, 3, 4, 5, 6, 7, DateTimeKind.Utc);
            await File.WriteAllBytesAsync(legacyFile, memBytes, ct);
            await File.WriteAllBytesAsync(staleTempFile, memBytes, ct);
            File.SetLastWriteTimeUtc(legacyFile, legacyTimeUtc);
            Assert.True(MemoryCaptureFile.IsConversionTempFile(staleTempFile));
            Assert.Equal(memBytes.Length, orchestrator.TelemetryCoordinator.ComputeSandboxMemoryCapturesBytes("sbx-legacy-captures"));

            // A program that keeps the file open stops the conversion. The plain file stays and nothing is left over.
            using (new FileStream(legacyFile, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                await orchestrator.TelemetryCoordinator.ConvertLegacyMemoryCapturesAsync(ct);
                Assert.Equal([legacyFile], Directory.GetFiles(legacyDir));
                Assert.Equal(memBytes, await File.ReadAllBytesAsync(legacyFile, ct));
            }

            await orchestrator.TelemetryCoordinator.ConvertLegacyMemoryCapturesAsync(ct);
            AssertEncryptedCapture(legacyFile, memBytes);
            Assert.Equal(legacyTimeUtc, File.GetLastWriteTimeUtc(legacyFile));
            Assert.False(File.Exists(staleTempFile));

            // A second run leaves the container alone, and a changed container is rejected.
            byte[] container = await File.ReadAllBytesAsync(legacyFile, ct);
            await orchestrator.TelemetryCoordinator.ConvertLegacyMemoryCapturesAsync(ct);
            Assert.Equal(container, await File.ReadAllBytesAsync(legacyFile, ct));
            container[^1] ^= 1;
            await File.WriteAllBytesAsync(legacyFile, container, ct);
            Assert.Throws<InvalidDataException>(() => MemoryCaptureFile.Read(legacyFile, maxContentBytes: 1024));
            Directory.Delete(legacyDir, recursive: true);

            static void AssertEncryptedCapture(string path, byte[] expectedContent)
            {
                Assert.Equal(-1, File.ReadAllBytes(path).AsSpan().IndexOf(expectedContent));
                Assert.Equal(expectedContent, MemoryCaptureFile.Read(path, maxContentBytes: 1024));
            }

            // 5. ExportBehaviorReport (HTML XSS-encoded + JSON + multi-sandbox ZIP).
            string htmlPath = Path.Combine(exportDir, "single.html");
            IpcResponse htmlResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "exp-html",
                    IpcCommandNames.ExportBehaviorReport,
                    ExportBehaviorReport: new ExportBehaviorReportRequest([ephId], OutputPath: htmlPath, Format: "html")),
                ownerCaller,
                ct);
            Assert.True(htmlResp.Success, htmlResp.ErrorMessage);
            string htmlContent = await File.ReadAllTextAsync(htmlPath, ct);
            Assert.DoesNotContain("<script>alert(1)</script>", htmlContent, StringComparison.Ordinal);
            Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", htmlContent, StringComparison.Ordinal);
            Assert.DoesNotContain("<img src=x onerror=alert(1)>", htmlContent, StringComparison.Ordinal);

            string jsonPath = Path.Combine(exportDir, "single.json");
            IpcResponse jsonResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "exp-json",
                    IpcCommandNames.ExportBehaviorReport,
                    ExportBehaviorReport: new ExportBehaviorReportRequest([ephId], OutputPath: jsonPath, Format: "json")),
                ownerCaller,
                ct);
            Assert.True(jsonResp.Success, jsonResp.ErrorMessage);
            BehaviorReportDocument? parsedDoc = System.Text.Json.JsonSerializer.Deserialize(
                await File.ReadAllTextAsync(jsonPath, ct),
                BehaviorReportJsonContext.Default.BehaviorReportDocument);
            Assert.NotNull(parsedDoc);
            Assert.Equal(ephId, parsedDoc.SandboxId);
            Assert.True(parsedDoc.IsArchived);
            Assert.Equal(1, parsedDoc.ExtractableArtifactCount);

            // 6. RenameSandboxTelemetry works on archived record and rejects unauthorized caller.
            IpcResponse unauthRename = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "ren-unauth",
                    IpcCommandNames.RenameSandboxTelemetry,
                    SandboxId: ephId,
                    RenameTelemetry: new RenameTelemetryRequest(ephId, "Hijacked")),
                otherStandardCaller,
                ct);
            Assert.False(unauthRename.Success);
            Assert.Equal(IpcErrorCodes.ElevationRequired, unauthRename.ErrorCode);

            IpcResponse renameResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "ren-ok",
                    IpcCommandNames.RenameSandboxTelemetry,
                    SandboxId: ephId,
                    RenameTelemetry: new RenameTelemetryRequest(ephId, "Renamed Malware Trace")),
                ownerCaller,
                ct);
            Assert.True(renameResp.Success, renameResp.ErrorMessage);

            // Post-merge M1-2 regression: generating a report on an archived/renamed sandbox resolves
            // db.SandboxName without error even though the sandbox is absent from state.json & runtime.
            IpcResponse archivedGenReportResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "rep-archived-1",
                    IpcCommandNames.GenerateReport,
                    SandboxId: ephId,
                    DetectionReport: new DetectionReportRequest(ephId)),
                ownerCaller,
                ct);
            Assert.True(archivedGenReportResp.Success, archivedGenReportResp.ErrorMessage);
            Assert.NotNull(archivedGenReportResp.DetectionReport?.LatestReport);

            // 7. Empty unmonitored ephemeral DB is deleted on archive (no empty stub left behind).
            string emptyEphId = "eph-0000eeee";
            string emptyEphDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, emptyEphId);
            using (var emptyDb = new SandboxTelemetryDatabase(emptyEphId, "Empty Run", emptyEphDbPath))
            {
            }

            orchestrator.TelemetryCoordinator.ArchiveSandboxTelemetry(new TelemetryArchiveMetadata(
                SandboxId: emptyEphId,
                SandboxName: "Empty Run",
                LifecycleMode: LifecycleMode.Ephemeral,
                OwnerSid: ownerSid,
                TemplateName: null,
                LaunchTargetPath: null,
                LaunchTargetIsDirectory: false,
                StartedAtUtc: t0,
                ArchivedAtUtc: t0.AddSeconds(5),
                IsMonitoringEnabled: false,
                IsForensicHold: false));
            Assert.False(File.Exists(emptyEphDbPath));

            // 7b. Corrupt ephemeral DB quarantine during startup reconciliation preserves .corrupt-* and memcaptures/
            //     and leaves zero open archived DB connections behind.
            string corruptEphId = "eph-corrupt01";
            string corruptEphDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, corruptEphId);
            Directory.CreateDirectory(Path.GetDirectoryName(corruptEphDbPath)!);
            await File.WriteAllBytesAsync(corruptEphDbPath, "NOT-A-VALID-SQLITE-DATABASE-FILE"u8.ToArray(), ct);
            string corruptMemDir = Path.Combine(dataRoot, "telemetry", "memcaptures", corruptEphId);
            Directory.CreateDirectory(corruptMemDir);
            string corruptMemFile = Path.Combine(corruptMemDir, "preserved.bin");
            await File.WriteAllTextAsync(corruptMemFile, "FORENSIC-CAPTURE", ct);

            orchestrator.TelemetryCoordinator.ReconcileUnclosedEphemeralDatabasesOnStartup();
            Assert.Equal(0, orchestrator.TelemetryCoordinator.OpenDatabaseCount);
            Assert.False(File.Exists(corruptEphDbPath));
            Assert.True(SandboxTelemetryDatabase.HasQuarantinedDatabaseFiles(corruptEphDbPath));
            Assert.True(File.Exists(corruptMemFile));

            // Surviving orphan sweep also preserves companion memcaptures/ for quarantined DBs.
            await HostEnvironmentService.SweepOrphanedTelemetryDatabasesBestEffortAsync(configStore, NullLogger.Instance, ct);
            Assert.True(File.Exists(corruptMemFile));

            // 8. Persistent sandbox DeleteSandbox with KeepTelemetry=true archives telemetry instead of deleting it!
            string keepPersistId = "sbx-keep-1111";
            string keepVhdx = Path.Combine(dataRoot, "sandboxes", keepPersistId, "active.vhdx");
            Directory.CreateDirectory(Path.GetDirectoryName(keepVhdx)!);
            await File.WriteAllBytesAsync(keepVhdx, [0x01, 0x02], ct);
            await configStore.UpsertSandboxAsync(new SandboxProfile(
                Id: keepPersistId,
                Name: "Persistent Keep",
                TemplateId: "tpl-1",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: keepVhdx,
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: t0,
                LastUsedAtUtc: t0,
                OwnerSid: ownerSid), ct);

            string keepPersistDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, keepPersistId);
            using (var pDb = new SandboxTelemetryDatabase(keepPersistId, "Persistent Keep", keepPersistDbPath))
            {
                pDb.MergeGuestBatch("Persistent Keep", new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes:
                    [
                        new TelemetryProcessRecord(2222, 1000, "tool.exe", @"C:\tool.exe", null, t0, t0.AddSeconds(10), 0, true, false),
                    ],
                    Files: [],
                    Registry: [],
                    Network: []), ownerSid: ownerSid);
            }

            IpcResponse delKeepResp = await orchestrator.HandleRequestAsync(
                new IpcRequest("del-keep", IpcCommandNames.DeleteSandbox, SandboxId: keepPersistId, KeepTelemetry: true),
                ownerCaller,
                ct);
            Assert.True(delKeepResp.Success, delKeepResp.ErrorMessage);
            Assert.False(File.Exists(keepVhdx));
            Assert.True(File.Exists(keepPersistDbPath));

            // Surviving orphan sweep confirms archived persistent DB stays retained.
            await HostEnvironmentService.SweepOrphanedTelemetryDatabasesBestEffortAsync(configStore, NullLogger.Instance, ct);
            Assert.True(File.Exists(keepPersistDbPath));

            // Multi-sandbox ZIP report export across both archived records.
            string batchZip = Path.Combine(exportDir, "batch.zip");
            IpcResponse zipResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "exp-zip",
                    IpcCommandNames.ExportBehaviorReport,
                    ExportBehaviorReport: new ExportBehaviorReportRequest([ephId, keepPersistId], OutputPath: batchZip, Format: "zip")),
                ownerCaller,
                ct);
            Assert.True(zipResp.Success, zipResp.ErrorMessage);
            using (ZipArchive batchArchive = ZipFile.OpenRead(batchZip))
            {
                Assert.Equal(4, batchArchive.Entries.Count); // 2 * (report.html + report.json)
            }

            // 9. Ephemeral retention quota (= 2) evicts oldest ephemeral record while sparing ForensicHold,
            //    unarchived mid-teardown eph-*.db, and archived persistent records!
            void SeedArchivedEphemeral(string id, DateTimeOffset archivedAt, bool forensicHold)
            {
                string path = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, id);
                using var d = new SandboxTelemetryDatabase(id, id, path);
                d.MergeGuestBatch(id, new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes: [new TelemetryProcessRecord(3000, 1000, "p.exe", @"C:\p.exe", null, archivedAt.AddMinutes(-1), archivedAt, 0, true, false)],
                    Files: [],
                    Registry: [],
                    Network: []), ownerSid: ownerSid);
                d.MarkArchived(new TelemetryArchiveMetadata(
                    id, id, LifecycleMode.Ephemeral, ownerSid, null, null, false, archivedAt.AddMinutes(-1), archivedAt, true, forensicHold));
            }

            string ephOldest = "eph-00001111";
            string ephForensic = "eph-00002222";
            string ephNewest = "eph-00003333";
            string ephMidTeardown = "eph-00004444";
            SeedArchivedEphemeral(ephOldest, t0.AddMinutes(-5), forensicHold: false);
            SeedArchivedEphemeral(ephForensic, t0.AddMinutes(-10), forensicHold: true);
            SeedArchivedEphemeral(ephNewest, t0.AddMinutes(5), forensicHold: false);
            using (var midDb = new SandboxTelemetryDatabase(ephMidTeardown, ephMidTeardown, SandboxTelemetryDatabase.GetDatabasePath(dataRoot, ephMidTeardown)))
            {
                midDb.MergeGuestBatch(ephMidTeardown, new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes: [new TelemetryProcessRecord(3001, 1000, "p.exe", @"C:\p.exe", null, t0.AddMinutes(-20), null, null, true, true)],
                    Files: [],
                    Registry: [],
                    Network: []), ownerSid: ownerSid);
            }

            SandvisorStateDocument currentState = await configStore.GetStateAsync(ct);
            IpcResponse quotaResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "set-quota",
                    IpcCommandNames.UpdateSettings,
                    Settings: currentState.Settings with { MaxRetainedEphemeralTelemetryCount = 2 }),
                adminCaller,
                ct);
            Assert.True(quotaResp.Success, quotaResp.ErrorMessage);
            Assert.False(File.Exists(SandboxTelemetryDatabase.GetDatabasePath(dataRoot, ephOldest)));
            Assert.True(File.Exists(SandboxTelemetryDatabase.GetDatabasePath(dataRoot, ephForensic)));
            Assert.True(File.Exists(SandboxTelemetryDatabase.GetDatabasePath(dataRoot, ephMidTeardown)));
            Assert.True(File.Exists(SandboxTelemetryDatabase.GetDatabasePath(dataRoot, ephId)));
            Assert.True(File.Exists(SandboxTelemetryDatabase.GetDatabasePath(dataRoot, ephNewest)));
            Assert.True(File.Exists(keepPersistDbPath));

            // Orphaned memcaptures/<id> with no .db requires admin to delete in batch mode.
            string orphanMemId = "eph-orphanmem1";
            string orphanMemDir = Path.Combine(dataRoot, "telemetry", "memcaptures", orphanMemId);
            Directory.CreateDirectory(orphanMemDir);
            await File.WriteAllTextAsync(Path.Combine(orphanMemDir, "dump.bin"), "secret", ct);
            IpcResponse unauthOrphanMemResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "del-orphan-mem-unauth",
                    IpcCommandNames.DeleteSandboxTelemetry,
                    DeleteTelemetry: new DeleteTelemetryRequest([ephNewest, orphanMemId])),
                otherStandardCaller,
                ct);
            Assert.False(unauthOrphanMemResp.Success);
            Assert.Equal(IpcErrorCodes.ElevationRequired, unauthOrphanMemResp.ErrorCode);
            Assert.True(Directory.Exists(orphanMemDir));

            // 10. DeleteSandboxTelemetry batch: unauthorized rejected pre-flight; authorized deletes archived + clears existing persistent.
            string livePersistId = "sbx-live-2222";
            await configStore.UpsertSandboxAsync(new SandboxProfile(
                Id: livePersistId,
                Name: "Existing Persistent",
                TemplateId: "tpl-1",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: Path.Combine(dataRoot, "sandboxes", livePersistId, "active.vhdx"),
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: t0,
                LastUsedAtUtc: t0,
                OwnerSid: ownerSid), ct);
            string livePersistDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, livePersistId);
            using (var lpDb = new SandboxTelemetryDatabase(livePersistId, "Existing Persistent", livePersistDbPath))
            {
                lpDb.MergeGuestBatch("Existing Persistent", new GuestTelemetryBatch(
                    LastSequence: 1,
                    Processes: [new TelemetryProcessRecord(5000, 1000, "app.exe", @"C:\app.exe", null, t0, t0.AddSeconds(5), 0, true, false)],
                    Files: [],
                    Registry: [],
                    Network: []), ownerSid: ownerSid);
            }

            // Rename existing persistent via telemetry rename must be rejected with PreconditionFailed.
            IpcResponse renamePersistResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "ren-persist",
                    IpcCommandNames.RenameSandboxTelemetry,
                    SandboxId: livePersistId,
                    RenameTelemetry: new RenameTelemetryRequest(livePersistId, "Nope")),
                ownerCaller,
                ct);
            Assert.False(renamePersistResp.Success);
            Assert.Equal(IpcErrorCodes.PreconditionFailed, renamePersistResp.ErrorCode);

            // Unauthorized delete must fail pre-flight without touching any file.
            IpcResponse unauthDelResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "del-unauth",
                    IpcCommandNames.DeleteSandboxTelemetry,
                    DeleteTelemetry: new DeleteTelemetryRequest([ephId, livePersistId])),
                otherStandardCaller,
                ct);
            Assert.False(unauthDelResp.Success);
            Assert.Equal(IpcErrorCodes.ElevationRequired, unauthDelResp.ErrorCode);
            Assert.True(File.Exists(ephDbPath));

            // Authorized batch delete deletes archived DB+memcaptures and clears existing persistent DB while keeping profile.
            IpcResponse batchDelResp = await orchestrator.HandleRequestAsync(
                new IpcRequest(
                    "del-batch",
                    IpcCommandNames.DeleteSandboxTelemetry,
                    DeleteTelemetry: new DeleteTelemetryRequest([ephId, livePersistId])),
                ownerCaller,
                ct);
            Assert.True(batchDelResp.Success, batchDelResp.ErrorMessage);
            Assert.Contains(ephId, batchDelResp.DeleteTelemetryResult!.DeletedSandboxIds);
            Assert.Contains(livePersistId, batchDelResp.DeleteTelemetryResult.ClearedSandboxIds);
            Assert.True(batchDelResp.DeleteTelemetryResult.FreedBytes > 0);
            Assert.False(File.Exists(ephDbPath));
            Assert.False(Directory.Exists(memDir));
            Assert.False(File.Exists(livePersistDbPath));
            Assert.NotNull(await configStore.GetSandboxAsync(livePersistId, ct));
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    [Fact]
    public async Task BehaviorRedesignCoverageAccuracyAntiEvasionReadOnlyWalAndPipeBackpressureEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorRedesignCoreE2E_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            DateTimeOffset t0 = new(2026, 6, 15, 10, 0, 0, TimeSpan.Zero);

            // 1. Coverage accuracy: randomized ETW session drops use monotonic counter deltas (never sticky),
            //    1s Bulk-vs-Primary skew never triggers false partial coverage or wipes ransomware rolling FileRateState!
            var adapter = new DetectionEventAdapter(bootSeq: 1);
            var outEvents = new List<OpenEvent>();
            var outCoinc = new List<HookCoincidenceSignal>();

            // Repeated identical cumulative health watermark (EventsLost=5 then EventsLost=5):
            // First batch records delta=+5 -> Primary randomized session ("SysDiagTrace_9a2f") triggers Critical drop;
            // Second batch with identical cumulative EventsLost=5 -> delta=0 -> NO false sticky drop!
            var primaryDropBatch = new GuestTelemetryBatch(
                LastSequence: 10,
                Processes: [new TelemetryProcessRecord(400, 100, "sample.exe", @"C:\sample.exe", null, t0, null, null, true, true)],
                Files: [],
                Registry: [],
                Network: [],
                HealthMetrics: [new TelemetryHealthMetric(t0, "SysDiagTrace_9a2f", EventsLost: 5, RealTimeBuffersLost: 0, RingDropped: 0, HookRingDropped: 0)]);
            EventCategoryMask maskFirst = adapter.ComputePreBatchGapMask(primaryDropBatch);
            Assert.True(maskFirst.HasFlag(EventCategoryMask.Process));
            Assert.True(maskFirst.HasFlag(EventCategoryMask.Network));

            EventCategoryMask maskSecondSameWatermark = adapter.ComputePreBatchGapMask(primaryDropBatch with { LastSequence = 11 });
            Assert.Equal(EventCategoryMask.None, maskSecondSameWatermark);

            // Randomized _Bulk session drop maps cleanly to File/Registry without falsely flagging Critical Process!
            var bulkDropBatch = new GuestTelemetryBatch(
                LastSequence: 12,
                Processes: [],
                Files: [],
                Registry: [],
                Network: [],
                HealthMetrics: [new TelemetryHealthMetric(t0.AddSeconds(2), "PerfMonSess_7c1e_Bulk", EventsLost: 3, RealTimeBuffersLost: 0, RingDropped: 0, HookRingDropped: 0)]);
            EventCategoryMask bulkMask = adapter.ComputePreBatchGapMask(bulkDropBatch);
            Assert.True(bulkMask.HasFlag(EventCategoryMask.FileMutation));
            Assert.True(bulkMask.HasFlag(EventCategoryMask.Registry));
            Assert.False(bulkMask.HasFlag(EventCategoryMask.Process));

            // Real file-rate rule via OpenRuleSet + AstaRuleBatchEvaluator: 1s Bulk clock skew MUST NOT reset
            // the rolling ransomware file-rate counter or set AnyPartial!
            const string FileRateRuleJson = """
                {
                  "version": 2,
                  "lists": {
                    "docExts": ["docx", "xlsx", "txt"]
                  },
                  "rules": [
                    {
                      "id": "e2e.file_rate_burst",
                      "title": "Rapid document modification",
                      "severity": "suspicious",
                      "fileRate": {
                        "activity": "write",
                        "extensions": "docExts",
                        "tier": 0,
                        "count": 4,
                        "withinMilliseconds": 10000
                      }
                    }
                  ]
                }
                """;
            OpenRuleSet ratePack = OpenRuleSet.Parse(Encoding.UTF8.GetBytes(FileRateRuleJson));
            var evaluator = new AstaRuleBatchEvaluator([ratePack]);

            // Deliver 3 writes at t0+6s, then 1 late-arriving Bulk write at t0+5s (1s skew backwards!).
            // Without skew tolerance this would reset the ring and drop count to 1; with our fix it reaches 4 and fires!
            outEvents.Clear();
            outCoinc.Clear();
            adapter.AdaptGuestBatch(
                new GuestTelemetryBatch(
                    LastSequence: 25,
                    Processes:
                    [
                        new TelemetryProcessRecord(400, 100, "sample.exe", @"C:\sample.exe", null, t0, null, null, true, true, ProcessStartKey: 4001),
                        new TelemetryProcessRecord(401, 400, "encryptor.exe", @"C:\encryptor.exe", null, t0.AddSeconds(4), null, null, true, false, ProcessStartKey: 4002),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(15, t0.AddSeconds(6), "Modified", @"C:\Users\admin\Documents\a.docx", "encryptor.exe", 401, 64, null, true, ProcessStartKey: 4002),
                        new TelemetryFileEvent(16, t0.AddSeconds(6).AddMilliseconds(100), "Modified", @"C:\Users\admin\Documents\b.docx", "encryptor.exe", 401, 64, null, true, ProcessStartKey: 4002),
                        new TelemetryFileEvent(17, t0.AddSeconds(6).AddMilliseconds(200), "Modified", @"C:\Users\admin\Documents\c.docx", "encryptor.exe", 401, 64, null, true, ProcessStartKey: 4002),
                        new TelemetryFileEvent(18, t0.AddSeconds(5), "Modified", @"C:\Users\admin\Documents\d.docx", "encryptor.exe", 401, 64, null, true, ProcessStartKey: 4002),
                    ],
                    Registry: [],
                    Network: []),
                outEvents,
                outCoinc);
            AstaBatchEvaluationResult skewEval = evaluator.EvaluateBatch(outEvents, EventCategoryMask.None);
            Assert.False(skewEval.AnyPartial);
            Assert.False(skewEval.AnyHighPriorityPartial);
            Assert.Contains(skewEval.Matches, m => m.RuleId == "e2e.file_rate_burst");

            // 2. Historical v6 ReadOnly WAL recovery + outlier 1601 timestamp + full overview density cache + RO->RW upgrade!
            string dataRoot = Path.Combine(workspace, "data");
            string legacyId = "sbx-legacy-v6-hist";
            string legacyDbPath = SandboxTelemetryDatabase.GetDatabasePath(dataRoot, legacyId);
            Directory.CreateDirectory(Path.GetDirectoryName(legacyDbPath)!);

            // Create an authentic v6 WAL database with an uncheckpointed -wal sidecar AND an outlier 1601 timestamp.
            using (var seedDb = new SandboxTelemetryDatabase(legacyId, "Legacy Stopped V6", legacyDbPath, readOnly: false))
            {
                seedDb.MergeGuestBatch("Legacy Stopped V6", new GuestTelemetryBatch(
                    LastSequence: 10,
                    Processes:
                    [
                        new TelemetryProcessRecord(900, 100, "legacy.exe", @"C:\legacy.exe", null, t0, null, null, true, true, ProcessStartKey: 9001),
                    ],
                    Files:
                    [
                        new TelemetryFileEvent(1, new DateTimeOffset(1601, 1, 1, 0, 0, 0, TimeSpan.Zero), "Created", @"C:\outlier.tmp", "legacy.exe", 900, 16, null, false, TelemetrySource.LiveKernel, ProcessStartKey: 9001),
                        new TelemetryFileEvent(2, t0.AddSeconds(5), "Created", @"C:\early.bin", "legacy.exe", 900, 128, null, true, TelemetrySource.LiveKernel, ProcessStartKey: 9001),
                    ],
                    Registry: [],
                    Network: []));
            }

            // Downgrade cleanly to authentic v6 (drop v7-only tables, set user_version=6) and write a late event into an uncheckpointed dirty WAL!
            using (var rawConn = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = legacyDbPath,
                Mode = SqliteOpenMode.ReadWrite,
                Pooling = false,
            }.ToString()))
            {
                rawConn.Open();
                using SqliteCommand downgrade = rawConn.CreateCommand();
                downgrade.CommandText = """
                    DROP TABLE IF EXISTS unified_event_links;
                    DROP TABLE IF EXISTS unified_events;
                    DROP TABLE IF EXISTS timeline_density_1s;
                    UPDATE meta SET value = '6' WHERE key = 'schema_version';
                    PRAGMA user_version = 6;
                    PRAGMA wal_checkpoint(TRUNCATE);
                    PRAGMA journal_mode = WAL;
                    PRAGMA wal_autocheckpoint = 0;
                    INSERT INTO file_events(sequence, timestamp_utc, action, path, process_name, process_id, process_start_key, size_bytes, can_extract, source)
                    VALUES (3, '2026-06-15T10:00:35.0000000+00:00', 'Modified', 'C:\late.bin', 'legacy.exe', 900, 9001, 256, 1, 0);
                    UPDATE sandbox_counters SET value = 3 WHERE metric = 'files';
                    """;
                downgrade.ExecuteNonQuery();

                // Copy both main .db and uncheckpointed -wal to a fresh path using FileShare.ReadWrite
                // while the writer connection is still open, simulating a crash/hard-stop leftover dirty WAL!
                string dirtyCopyPath = legacyDbPath + ".dirty";
                CopyFileShared(legacyDbPath, dirtyCopyPath);
                if (File.Exists(legacyDbPath + "-wal"))
                {
                    CopyFileShared(legacyDbPath + "-wal", dirtyCopyPath + "-wal");
                }

                rawConn.Close();
                SqliteConnection.ClearAllPools();
                File.Move(dirtyCopyPath, legacyDbPath, overwrite: true);
                if (File.Exists(dirtyCopyPath + "-wal"))
                {
                    File.Move(dirtyCopyPath + "-wal", legacyDbPath + "-wal", overwrite: true);
                }
            }

            // Open strictly ReadOnly: MUST auto-recover dirty WAL without bumping user_version or creating .bak-v6!
            using (var roDb = new SandboxTelemetryDatabase(legacyId, "Legacy Stopped V6", legacyDbPath, readOnly: true))
            {
                Assert.True(roDb.IsReadOnly);
                Assert.Equal(6, roDb.LoadedSchemaVersion);
                Assert.False(roDb.HasUnifiedEventsTable);
                Assert.False(roDb.HasTimelineDensityTable);

                // Query Timeline with narrow zoomed window -> MUST succeed, bound outlier 1601, and preserve full-session overview density!
                SandboxTimelineResponse tlZoomed = roDb.QueryTimeline(new SandboxTimelineRequest(
                    SandboxId: legacyId,
                    Page: 1,
                    PageSize: 100,
                    WindowStartUtc: t0.AddSeconds(2),
                    WindowEndUtc: t0.AddSeconds(12),
                    BucketCount: 32,
                    IncludeProcessSpans: true,
                    IncludeDensityBuckets: true));

                Assert.NotNull(tlZoomed.SessionStartUtc);
                Assert.NotNull(tlZoomed.SessionEndUtc);
                Assert.True(tlZoomed.SessionStartUtc!.Value.Year >= 2020, $"Outlier 1601 leaked into SessionStartUtc: {tlZoomed.SessionStartUtc}");
                Assert.Single(tlZoomed.Events);
                Assert.Equal(@"C:\early.bin", tlZoomed.Events[0].Target);
                Assert.True(tlZoomed.DensityBuckets.Sum(static b => b.TotalCount) >= 2, "ReadOnly v6 overview density cache must retain full-session buckets even when zoomed.");

                // SeekTimestampUtc resolves page containing the target timestamp!
                SandboxTimelineResponse tlSeek = roDb.QueryTimeline(new SandboxTimelineRequest(
                    SandboxId: legacyId,
                    Page: 1,
                    PageSize: 1,
                    SeekTimestampUtc: t0.AddSeconds(35),
                    IncludeProcessSpans: false,
                    IncludeDensityBuckets: false));
                Assert.Single(tlSeek.Events);
                Assert.Equal(@"C:\late.bin", tlSeek.Events[0].Target);

                // QueryUnifiedBehaviorPage gracefully falls back on ReadOnly v6!
                UnifiedBehaviorPageResponse legacyUnified = roDb.QueryUnifiedBehaviorPage(
                    new UnifiedBehaviorPageRequest(legacyId, UnifiedBehaviorDomain.Files));
                Assert.True(legacyUnified.IsLegacyReadOnlyFallback);
                Assert.Equal(3, legacyUnified.TotalCount);
            }

            // Verify user_version remained strictly 6 and NO .bak-v6 backup was created on ReadOnly inspection!
            Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(legacyDbPath)!, "*.bak*"));
            using (var checkVerConn = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = legacyDbPath,
                Mode = SqliteOpenMode.ReadOnly,
                Pooling = false,
            }.ToString()))
            {
                checkVerConn.Open();
                using SqliteCommand verCmd = checkVerConn.CreateCommand();
                verCmd.CommandText = "PRAGMA user_version;";
                Assert.Equal(6L, Convert.ToInt64(verCmd.ExecuteScalar(), CultureInfo.InvariantCulture));
            }

            // Now verify RW open migrates v6 -> v8 cleanly, backfills unified_events + timeline_density_1s + static_profiles,
            // and MarkArchived converts journal_mode WAL -> DELETE!
            using (var rwDb = new SandboxTelemetryDatabase(legacyId, "Legacy Stopped V6", legacyDbPath, readOnly: false))
            {
                Assert.False(rwDb.IsReadOnly);
                Assert.Equal(8, rwDb.LoadedSchemaVersion);
                Assert.True(rwDb.HasUnifiedEventsTable);
                Assert.True(rwDb.HasTimelineDensityTable);
                Assert.True(rwDb.HasStaticProfilesTable);
                Assert.True(rwDb.HasFindingsPackIdColumn);

                UnifiedBehaviorPageResponse upgradedFiles = rwDb.QueryUnifiedBehaviorPage(
                    new UnifiedBehaviorPageRequest(legacyId, UnifiedBehaviorDomain.Files));
                Assert.False(upgradedFiles.IsLegacyReadOnlyFallback);
                Assert.Equal(3, upgradedFiles.TotalCount);

                rwDb.MarkArchived(new TelemetryArchiveMetadata(
                    legacyId, "Legacy Stopped V6", LifecycleMode.Persistent, null, null, null, false, t0, t0.AddSeconds(40), true, false));
            }

            using (var checkJournalConn = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = legacyDbPath,
                Mode = SqliteOpenMode.ReadOnly,
                Pooling = false,
            }.ToString()))
            {
                checkJournalConn.Open();
                using SqliteCommand jmCmd = checkJournalConn.CreateCommand();
                jmCmd.CommandText = "PRAGMA journal_mode;";
                string? mode = Convert.ToString(jmCmd.ExecuteScalar(), CultureInfo.InvariantCulture);
                Assert.Equal("delete", mode, ignoreCase: true);
            }

            // 3. Real Named Pipe IpcErrorCodes.Busy backpressure: client retries politely and NEVER disconnects!
            string testPipeName = $"SandvisorRedesignBusyE2E_{Guid.NewGuid():N}";
            int attemptCount = 0;
            bool everDisconnectedAfterFirstConnect = false;
            await using var pipeServer = new NamedPipeIpcServer(
                (req, _, _) =>
                {
                    int attempt = Interlocked.Increment(ref attemptCount);
                    if (attempt == 2)
                    {
                        return Task.FromResult(new IpcResponse(
                            req.RequestId,
                            Success: false,
                            ErrorMessage: "Server busy",
                            ErrorCode: IpcErrorCodes.Busy));
                    }

                    return Task.FromResult(new IpcResponse(req.RequestId, Success: true));
                },
                pipeName: testPipeName,
                allowedUserSid: null,
                logger: NullLogger<NamedPipeIpcServer>.Instance,
                serviceImagePath: null,
                serviceSignerThumbprint: null,
                useExplicitSignerThumbprint: false);
            pipeServer.Start();

            using var pipeClient = new NamedPipeBackendClient(pipeName: testPipeName);
            pipeClient.ConnectionStateChanged += connected =>
            {
                if (!connected && Volatile.Read(ref attemptCount) >= 1)
                {
                    everDisconnectedAfterFirstConnect = true;
                }
            };

            IpcResponse warmResp = await pipeClient.SendAsync(new IpcRequest("warm-1", IpcCommandNames.GetStatus), ct);
            Assert.True(warmResp.Success);
            Assert.True(pipeClient.IsServiceConnected);

            // Second logical call receives Busy on first wire attempt -> auto-retries politely -> succeeds!
            IpcResponse busyRecoveredResp = await pipeClient.SendAsync(
                new IpcRequest("timeline-1", IpcCommandNames.QuerySandboxTimeline, SandboxId: legacyId),
                ct);
            Assert.True(busyRecoveredResp.Success, busyRecoveredResp.ErrorMessage);
            Assert.True(pipeClient.IsServiceConnected);
            Assert.False(everDisconnectedAfterFirstConnect, "Transient IpcErrorCodes.Busy must never flip IsServiceConnected to false.");
            Assert.True(attemptCount >= 3);
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    [Fact]
    public void BehaviorRedesignUnifiedEtwApiCorrelationLateEnrichmentQuotaCascadeAndCliParityEndToEnd()
    {
        string workspace = Path.Combine(Path.GetTempPath(), $"SandvisorUnifiedE2E_{Guid.NewGuid():N}");
        Directory.CreateDirectory(workspace);

        try
        {
            DateTimeOffset t0 = new(2026, 6, 15, 11, 0, 0, TimeSpan.Zero);
            string dbPath = Path.Combine(workspace, "unified.db");
            using var db = new SandboxTelemetryDatabase("sbx-unified-1", "Unified Correlation Lab", dbPath, readOnly: false);

            // 1. Ingest Processes + ETW File/Registry/Network + API Hooks covering:
            //    - Process child_pid enrichment via CreateProcessInternalW
            //    - ETW + API File path fusion (ETW first, API second)
            //    - Late ETW Network enrichment (API connect first, ETW arrives 800ms later -> SAME unified_seq!)
            //    - Registry unique value match fusion vs ambiguous (Default) fail-safe separation
            //    - Handle-only NtWriteFile & data-plane WSASend & TpAllocWork (Memory & Injection) staying in Api!
            db.MergeGuestBatch("Unified Correlation Lab", new GuestTelemetryBatch(
                LastSequence: 100,
                Processes:
                [
                    new TelemetryProcessRecord(1000, 500, "loader.exe", @"C:\loader.exe", null, t0, null, null, true, true, ProcessStartKey: 10001),
                    new TelemetryProcessRecord(1050, 1000, "child_payload.exe", @"C:\child_payload.exe", null, t0.AddSeconds(1), null, null, true, false, ProcessStartKey: 10050),
                ],
                Files:
                [
                    // Exact File ETW event that will fuse with NtCreateFile below.
                    new TelemetryFileEvent(10, t0.AddSeconds(2), "Created", @"C:\Users\admin\AppData\Local\Temp\drop.dll", "loader.exe", 1000, 4096, null, true, TelemetrySource.LiveKernel, ProcessStartKey: 10001),
                    // Pure ETW File event (no API counterpart).
                    new TelemetryFileEvent(11, t0.AddSeconds(3), "Modified", @"C:\Users\admin\AppData\Local\Temp\etw_only.log", "loader.exe", 1000, 512, null, false, TelemetrySource.LiveKernel, ProcessStartKey: 10001),
                ],
                Registry:
                [
                    // Unique value name -> fuses with RegSetValueExW
                    new TelemetryRegistryEvent(20, t0.AddSeconds(4), "SetValue", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "UniqueUpdaterVal", @"C:\loader.exe", "loader.exe", 1000, true, TelemetrySource.LiveKernel, ProcessStartKey: 10001),
                    // Two ambiguous (Default) values within window -> fail-safe MUST NOT guess/merge!
                    new TelemetryRegistryEvent(21, t0.AddSeconds(5), "SetValue", @"HKCU\Software\AppA", "(Default)", "val1", "loader.exe", 1000, false, TelemetrySource.LiveKernel, ProcessStartKey: 10001),
                    new TelemetryRegistryEvent(22, t0.AddSeconds(5).AddMilliseconds(50), "SetValue", @"HKCU\Software\AppB", "(Default)", "val2", "loader.exe", 1000, false, TelemetrySource.LiveKernel, ProcessStartKey: 10001),
                ],
                Network: [],
                ApiEvents:
                [
                    // Process creation enrichment via child_pid!
                    new TelemetryApiEvent(30, t0.AddSeconds(1), 1, "Process", "CreateProcessInternalW", "kernelbase.dll", "child_pid=1050, path=\"C:\\child_payload.exe\"", "0x0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, CallerTrustTier: 1, CallerModule: "loader.exe", TargetProcessId: 1050),
                    // Fuses with File ETW seq 10 on normalized path!
                    new TelemetryApiEvent(31, t0.AddSeconds(2).AddMilliseconds(120), 2, "File", "NtCreateFile", "ntdll.dll", "path=\"\\??\\C:\\Users\\admin\\AppData\\Local\\Temp\\drop.dll\"", "0x0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, CallerTrustTier: 1, CallerModule: "loader.exe"),
                    // API-only File event (explicit path, no ETW event yet)
                    new TelemetryApiEvent(32, t0.AddSeconds(3).AddMilliseconds(200), 2, "File", "CreateFileW", "kernelbase.dll", "path=\"C:\\Users\\admin\\AppData\\Local\\Temp\\api_only.dat\"", "0x0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, CallerTrustTier: 1, CallerModule: "loader.exe"),
                    // Handle-only NtWriteFile (no path) -> fail-safe stays in Api!
                    new TelemetryApiEvent(33, t0.AddSeconds(3).AddMilliseconds(300), 3, "File", "NtWriteFile", "ntdll.dll", "handle=0x140, len=512", "0x0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, CallerTrustTier: 1, CallerModule: "loader.exe"),
                    // Network API connect arriving BEFORE ETW (real Sandvisor.Hook TLV format: socket=..., endpoint=...)!
                    new TelemetryApiEvent(34, t0.AddSeconds(6), 4, "Network", "connect", "ws2_32.dll", "socket=0x220, endpoint=203.0.113.77:443", "0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, CallerTrustTier: 1, CallerModule: "loader.exe", AuxPort: 443),
                    // Data-plane WSASend -> stays in Api!
                    new TelemetryApiEvent(35, t0.AddSeconds(6).AddMilliseconds(100), 5, "Network", "WSASend", "ws2_32.dll", "socket=0x220, len=256", "0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, CallerTrustTier: 1, CallerModule: "loader.exe"),
                    // Registry unique value name (real Sandvisor.Hook TLV format: valueName=...) -> fuses with Registry ETW seq 20!
                    new TelemetryApiEvent(36, t0.AddSeconds(4).AddMilliseconds(80), 6, "Registry", "RegSetValueExW", "advapi32.dll", "valueName=\"UniqueUpdaterVal\", data=\"C:\\loader.exe\"", "0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, CallerTrustTier: 1, CallerModule: "loader.exe"),
                    // Registry ambiguous (Default) -> MUST stay fail-safe in Api!
                    new TelemetryApiEvent(37, t0.AddSeconds(5).AddMilliseconds(120), 6, "Registry", "RegSetValueExW", "advapi32.dll", "valueName=\"(Default)\", data=\"unknown\"", "0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, CallerTrustTier: 1, CallerModule: "loader.exe"),
                    // Cross-process PoolParty injection API -> MUST classify into Api subcategory "memory"!
                    new TelemetryApiEvent(38, t0.AddSeconds(7), 7, "Process", "TpAllocWork", "ntdll.dll", "target_pid=1050", "0x0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, CallerTrustTier: 2, CallerModule: "unbacked", TargetProcessId: 1050),
                ]));

            // Check Process Tree child_pid enrichment!
            TelemetryPageResponse procPage = db.QueryPage(new TelemetryPageQueryRequest("sbx-unified-1", TelemetryPageTab.ProcessTree));
            TelemetryProcessRecord childProc = Assert.Single(procPage.Processes!, p => p.ProcessId == 1050);
            Assert.Equal("CreateProcessInternalW", childProc.CreationMethod);

            // Capture Network API-only unified_seq BEFORE late ETW arrives!
            UnifiedBehaviorPageResponse netBeforeLateEtw = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Network));
            UnifiedBehaviorEventDto netPre = Assert.Single(netBeforeLateEtw.Items);
            Assert.Equal(UnifiedSourceMask.Api, netPre.Sources);
            long stableNetUnifiedSeq = netPre.UnifiedSeq;

            // Now deliver LATE ETW Network event 400ms after API connect -> MUST enrich existing unified_seq IN PLACE!
            db.MergeGuestBatch("Unified Correlation Lab", new GuestTelemetryBatch(
                LastSequence: 120,
                Processes: [],
                Files: [],
                Registry: [],
                Network:
                [
                    new TelemetryNetworkEvent(101, t0.AddSeconds(6).AddMilliseconds(400), "TCP", "203.0.113.77", DomainName: "c2.example.net", RemotePort: 443, ProcessName: "loader.exe", ProcessId: 1000, IsBlocked: false, BytesSent: 1024, Source: TelemetrySource.LiveKernel, ProcessStartKey: 10001),
                ]));

            UnifiedBehaviorPageResponse netAfterLateEtw = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Network));
            UnifiedBehaviorEventDto netPost = Assert.Single(netAfterLateEtw.Items);
            Assert.Equal(stableNetUnifiedSeq, netPost.UnifiedSeq);
            Assert.Equal(UnifiedSourceMask.EtwAndApi, netPost.Sources);
            Assert.Equal(2, netPost.LinkedRecordCount);

            // Check Files domain: 1 fused ETW+API (drop.dll), 1 ETW-only (etw_only.log), 1 API-only (api_only.dat) -> 3 total!
            UnifiedBehaviorPageResponse filesAll = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Files, SourceFilter: "all"));
            Assert.Equal(3, filesAll.TotalCount);
            UnifiedBehaviorEventDto fusedDrop = Assert.Single(filesAll.Items, f => f.Target.EndsWith("drop.dll", StringComparison.OrdinalIgnoreCase));
            Assert.Equal(UnifiedSourceMask.EtwAndApi, fusedDrop.Sources);
            Assert.Equal(2, fusedDrop.LinkedRecordCount);

            // Inclusive SourceFilter bit matching ("etw" returns ETW + Dual = 2; "api" returns API + Dual = 2)!
            UnifiedBehaviorPageResponse filesEtw = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Files, SourceFilter: "etw"));
            Assert.Equal(2, filesEtw.TotalCount);
            Assert.All(filesEtw.Items, f => Assert.True((f.Sources & UnifiedSourceMask.Etw) != 0));

            UnifiedBehaviorPageResponse filesApi = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Files, SourceFilter: "api"));
            Assert.Equal(2, filesApi.TotalCount);
            Assert.All(filesApi.Items, f => Assert.True((f.Sources & UnifiedSourceMask.Api) != 0));

            // Lazy evidence loader returns BOTH raw ETW file_events + API api_events records for fused drop.dll!
            UnifiedBehaviorEvidenceResponse dropEvidence = db.GetUnifiedBehaviorEvidence(
                new UnifiedBehaviorEvidenceRequest("sbx-unified-1", fusedDrop.UnifiedSeq));
            Assert.Equal(2, dropEvidence.Records.Count);
            Assert.Contains(dropEvidence.Records, r => r.SourceKind == "ETW" && r.SourceTable == "file_events");
            Assert.Contains(dropEvidence.Records, r => r.SourceKind == "API" && r.SourceTable == "api_events");

            // Check Registry fusion vs fail-safe ambiguous separation!
            UnifiedBehaviorPageResponse regAll = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Registry));
            UnifiedBehaviorEventDto fusedReg = Assert.Single(regAll.Items, r => string.Equals(r.ValueName, "UniqueUpdaterVal", StringComparison.Ordinal));
            Assert.Equal(UnifiedSourceMask.EtwAndApi, fusedReg.Sources);
            Assert.Equal(2, fusedReg.LinkedRecordCount);
            Assert.Equal(3, regAll.TotalCount); // UniqueUpdaterVal (fused) + AppA (ETW) + AppB (ETW); ambiguous API stayed in Api!

            // Check Api domain: contains handle-only NtWriteFile, data-plane WSASend, ambiguous RegSetValueExW, and TpAllocWork (subcategory "memory")!
            UnifiedBehaviorPageResponse apiAll = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Api));
            Assert.Contains(apiAll.Items, a => a.PrimaryApiName == "NtWriteFile");
            Assert.Contains(apiAll.Items, a => a.PrimaryApiName == "WSASend");
            Assert.Contains(apiAll.Items, a => a.PrimaryApiName == "RegSetValueExW");
            UnifiedBehaviorEventDto poolParty = Assert.Single(apiAll.Items, a => a.PrimaryApiName == "TpAllocWork");
            Assert.Equal("memory", poolParty.Subcategory);

            // Filter by subcategory "memory" returns TpAllocWork cleanly!
            UnifiedBehaviorPageResponse apiMem = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Api, SubcategoryFilter: "memory"));
            Assert.Single(apiMem.Items, a => a.PrimaryApiName == "TpAllocWork");

            // Round 1 F1 Regression: TelemetryStreamProtocol binary round-trip preserves TargetProcessId & AuxPort over SVE2!
            var wireBatch = new GuestTelemetryBatch(
                LastSequence: 125,
                Processes: [],
                Files: [],
                Registry: [],
                Network: [],
                ApiEvents:
                [
                    new TelemetryApiEvent(121, t0.AddSeconds(8), 1, "Process", "CreateProcessInternalW", "kernelbase.dll", "path=\"C:\\wire.exe\"", "0x0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, TargetProcessId: 2050),
                    new TelemetryApiEvent(122, t0.AddSeconds(8), 4, "Network", "WinHttpConnect", "winhttp.dll", "server=wire.example.net", "0x0", ProcessName: "loader.exe", ProcessId: 1000, ThreadId: 1001, ProcessStartKey: 10001, AuxPort: 8443),
                ]);
            byte[] encoded = TelemetryStreamProtocol.EncodePayload(new TelemetryStreamFrame(TelemetryStreamFrameKind.Batch, Batch: wireBatch));
            TelemetryStreamFrame decoded = TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, encoded);
            Assert.NotNull(decoded.Batch?.ApiEvents);
            Assert.Equal(2050, decoded.Batch!.ApiEvents![0].TargetProcessId);
            Assert.Equal((ushort)8443, decoded.Batch.ApiEvents[1].AuxPort);

            // Round 1 F2/U8 + Round 2 B3/B4 Regression: Unified Network destination Equals filter works for BOTH domain AND raw IP,
            // late ETW fusion updates Action ("TCP") and Target ("c2.example.net:443"), and IPv6 stays bracketed without fake domain!
            UnifiedBehaviorPageResponse netFiltered = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest(
                    "sbx-unified-1",
                    UnifiedBehaviorDomain.Network,
                    FilterGroup: new TelemetryFilterGroup(
                        TelemetryFilterLogic.And,
                        [new TelemetryFilterCondition("destination", TelemetryFilterOperator.Equals, "c2.example.net")])));
            UnifiedBehaviorEventDto netFilteredRow = Assert.Single(netFiltered.Items);
            Assert.Equal("TCP", netFilteredRow.Action);
            Assert.Equal("c2.example.net:443", netFilteredRow.Target);

            UnifiedBehaviorPageResponse netIpFiltered = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest(
                    "sbx-unified-1",
                    UnifiedBehaviorDomain.Network,
                    FilterGroup: new TelemetryFilterGroup(
                        TelemetryFilterLogic.And,
                        [new TelemetryFilterCondition("destination", TelemetryFilterOperator.Equals, "203.0.113.77")])));
            Assert.Single(netIpFiltered.Items);

            TelemetryCorrelationEngine.ApiClassification v6Cls = TelemetryCorrelationEngine.ClassifyApiEvent(
                new TelemetryApiEvent(124, t0.AddSeconds(9), 4, "Network", "connect", "ws2_32.dll", "socket=0x220, endpoint=[2001:db8::1]:443", "0", ProcessName: "loader.exe", ProcessId: 1000));
            Assert.Equal(UnifiedBehaviorDomain.Network, v6Cls.Domain);
            Assert.Equal("[2001:db8::1]:443", v6Cls.Target);
            Assert.Equal("HTTPS", v6Cls.Action);
            Assert.Null(v6Cls.ExtractedDomain);

            // Round 2 B6 Regression: Multi-path MoveFileWithProgressW extracts dst (not src)!
            TelemetryCorrelationEngine.ApiClassification moveCls = TelemetryCorrelationEngine.ClassifyApiEvent(
                new TelemetryApiEvent(125, t0.AddSeconds(9), 2, "File", "MoveFileWithProgressW", "kernel32.dll", @"C:\Temp\stage.tmp, C:\Temp\payload.exe", "1", ProcessName: "loader.exe", ProcessId: 1000));
            Assert.Equal(UnifiedBehaviorDomain.Files, moveCls.Domain);
            Assert.EndsWith(@"Temp\payload.exe", moveCls.Target, StringComparison.OrdinalIgnoreCase);

            // Round 2 U1 Regression: Unhook/Integrity category with CallerTrustTier=1 stays in system AND is flagged!
            TelemetryApiEvent unhookEv = new(126, t0.AddSeconds(9), 8, "Unhook", "NtOpenSection", "ntdll.dll", @"\KnownDlls\ntdll.dll", "0x0", ProcessName: "loader.exe", ProcessId: 1000, CallerTrustTier: 1);
            Assert.Equal("system", TelemetryCorrelationEngine.ClassifyApiSubcategory(unhookEv.Category, unhookEv.ApiName, unhookEv.ModuleName));
            Assert.True(TelemetryCorrelationEngine.IsFlaggedApiEvent(unhookEv));

            // Round 2 U4 + B2 Regression: LocateItemKey "file:<apiSeq>" locates API-only file row, and keyset cursor pages cleanly!
            UnifiedBehaviorEventDto apiOnlyFile = Assert.Single(filesAll.Items, f => f.Sources == UnifiedSourceMask.Api);
            UnifiedBehaviorPageResponse locatedApiFile = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Files, LocateItemKey: $"file:{apiOnlyFile.AnchorSeq}"));
            Assert.NotNull(locatedApiFile.LocatedRowIndexOnPage);
            Assert.Equal(apiOnlyFile.UnifiedSeq, locatedApiFile.Items[locatedApiFile.LocatedRowIndexOnPage!.Value].UnifiedSeq);

            UnifiedBehaviorPageResponse keysetPage1 = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Files, Page: 1, PageSize: 2, SortColumn: "Sequence", SortDescending: true));
            Assert.Equal(2, keysetPage1.Items.Count);
            UnifiedBehaviorPageResponse keysetPage2 = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Files, Page: 2, PageSize: 2, SortColumn: "Sequence", SortDescending: true, CursorSequence: keysetPage1.Items[^1].UnifiedSeq, CursorDirection: TelemetryCursorDirections.Next));
            UnifiedBehaviorEventDto page2Only = Assert.Single(keysetPage2.Items);
            Assert.True(page2Only.UnifiedSeq < keysetPage1.Items[^1].UnifiedSeq);

            // _Classes hive canonicalizes to HKCU\Software\Classes (aligned with KernelTelemetryCollector & DetectionEventAdapter),
            // non-TLV RegSetValueExW parses positional valueName, and TryExtractNamedField enforces delimiter boundaries!
            Assert.Equal(
                @"HKCU\Software\Classes\ms-settings\Shell\Open\command",
                TelemetryCorrelationEngine.NormalizeRegistryKeyPath(@"\REGISTRY\USER\S-1-5-21-123-1001_Classes\ms-settings\Shell\Open\command"));
            Assert.Null(TelemetryCorrelationEngine.TryExtractNamedField("filename=foo.txt, skip=1", "name"));
            Assert.Null(TelemetryCorrelationEngine.TryExtractNamedField("filename=foo.txt, skip=1", "ip"));
            TelemetryCorrelationEngine.ApiClassification nonTlvReg = TelemetryCorrelationEngine.ClassifyApiEvent(
                new TelemetryApiEvent(123, t0.AddSeconds(9), 6, "Registry", "RegSetValueExW", "advapi32.dll", "MyRunVal, C:\\payload.exe", "0", ProcessName: "loader.exe", ProcessId: 1000));
            Assert.True(nonTlvReg.IsRegistryValueOnlyCandidate);
            Assert.Equal("MyRunVal", nonTlvReg.ExtractedValueName);

            // Round 1 U6 Regression: ProcessId scope on SecuritySignals preserves OR FilterGroup semantics!
            db.MergeGuestBatch("Unified Correlation Lab", new GuestTelemetryBatch(
                LastSequence: 135,
                Processes: [],
                Files: [],
                Registry: [],
                Network: [],
                SecuritySignals:
                [
                    new TelemetrySecuritySignal(130, t0.AddSeconds(9), "DirectSyscallDetected", "SyscallMonitor", TelemetrySignalSeverity.Critical, TelemetryTrustLevel.GuestReported, 95, "Syscall", null, "loader.exe", 1000, 10001, TelemetrySource.UserApiHook),
                    new TelemetrySecuritySignal(131, t0.AddSeconds(9), "PoolPartyInjection", "Injection", TelemetrySignalSeverity.High, TelemetryTrustLevel.GuestReported, 90, "PoolParty", null, "other.exe", 2000, 20002, TelemetrySource.UserApiHook),
                ]));
            TelemetryPageResponse scopedOrSignals = db.QueryPage(new TelemetryPageQueryRequest(
                "sbx-unified-1",
                TelemetryPageTab.SecuritySignals,
                FilterGroup: new TelemetryFilterGroup(
                    TelemetryFilterLogic.Or,
                    [
                        new TelemetryFilterCondition("Severity", TelemetryFilterOperator.Equals, "Critical"),
                        new TelemetryFilterCondition("Severity", TelemetryFilterOperator.Equals, "High"),
                    ]),
                ProcessId: 1000,
                ProcessStartKey: 10001));
            TelemetrySecuritySignal onlyScopedSig = Assert.Single(scopedOrSignals.SecuritySignals!);
            Assert.Equal(1000, onlyScopedSig.ProcessId);

            // CLI Raw Parity: QueryPage(Files) & QueryPage(Api) still return untouched raw tables!
            TelemetryPageResponse rawFiles = db.QueryPage(new TelemetryPageQueryRequest("sbx-unified-1", TelemetryPageTab.Files));
            Assert.Equal(2, rawFiles.TotalCount);
            TelemetryPageResponse rawApis = db.QueryPage(new TelemetryPageQueryRequest("sbx-unified-1", TelemetryPageTab.Api));
            Assert.Equal(9, rawApis.TotalCount);

            // 3-Step Rolling-Quota Cascade: insert newer filler file_events (keeping seq 10 oldest) and older filler api_events
            // (keeping seq 31 NtCreateFile newest), then trigger EnforceRollingQuotaNow so seq 10 is pruned while seq 31 survives!
            var fillerFiles = new List<TelemetryFileEvent>(12);
            for (int f = 0; f < 12; f++)
            {
                fillerFiles.Add(new TelemetryFileEvent(
                    200 + f, t0.AddSeconds(20 + f), "Modified",
                    $@"C:\Users\admin\AppData\Local\Temp\filler_{f:00}.tmp",
                    "loader.exe", 1000, 128, null, false, TelemetrySource.LiveKernel, ProcessStartKey: 10001));
            }

            db.MergeGuestBatch("Unified Correlation Lab", new GuestTelemetryBatch(
                LastSequence: 250,
                Processes: [],
                Files: fillerFiles,
                Registry: [],
                Network: []));

            // Force 1 pass of real rolling-quota eviction (maxStorageBytes=1024 guarantees currentBytes >> softThreshold).
            db.EnforceRollingQuotaNow(maxStorageBytes: 1024);

            // Verify unified_events & unified_event_links remained 100% consistent with surviving raw rows (zero dangling links!).
            UnifiedBehaviorPageResponse filesAfterPrune = db.QueryUnifiedBehaviorPage(
                new UnifiedBehaviorPageRequest("sbx-unified-1", UnifiedBehaviorDomain.Files));
            Assert.True(filesAfterPrune.TotalCount < 15, "Rolling quota cascade must prune evicted unified file rows.");
            Assert.All(filesAfterPrune.Items, item =>
            {
                UnifiedBehaviorEvidenceResponse ev = db.GetUnifiedBehaviorEvidence(
                    new UnifiedBehaviorEvidenceRequest("sbx-unified-1", item.UnifiedSeq));
                Assert.Equal(item.LinkedRecordCount, ev.Records.Count);
                Assert.True(ev.Records.Count >= 1, "Every surviving unified_events row must have >= 1 live raw link.");
            });
        }
        finally
        {
            if (Directory.Exists(workspace))
            {
                try
                {
                    Directory.Delete(workspace, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    private static void CopyFileShared(string sourcePath, string destinationPath)
    {
        using var src = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var dst = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None);
        src.CopyTo(dst);
    }
}
