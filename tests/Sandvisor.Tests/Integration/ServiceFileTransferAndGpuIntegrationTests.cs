using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Services;
using Sandvisor.GuestAgent.WinFsp;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class ServiceFileTransferAndGpuIntegrationTests : ServiceOrchestratorTestBase
{
    [Fact]
    public async Task MultiPathLaunchPlansDropFolderDeliveryDeduplicatesNamesAndValidatesAdditionalPaths()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        string batchRoot = Path.Combine(TempRoot, "batch-drop");
        string sourceDirA = Path.Combine(batchRoot, "A");
        string sourceDirB = Path.Combine(batchRoot, "B");
        string folderA = Path.Combine(sourceDirA, "Assets");
        string folderB = Path.Combine(sourceDirB, "Assets");
        Directory.CreateDirectory(folderA);
        Directory.CreateDirectory(folderB);

        string fileA = Path.Combine(sourceDirA, "report.txt");
        string fileB = Path.Combine(sourceDirB, "report.txt");
        await File.WriteAllTextAsync(fileA, "alpha", ct);
        await File.WriteAllTextAsync(fileB, "beta", ct);

        // 1. Named Pipe LaunchSandbox rejects missing paths inside AdditionalTargetPaths before booting any VM.
        string missingPath = Path.Combine(batchRoot, "does-not-exist.txt");
        IpcResponse missingAdditionalResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: fileA,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Ephemeral,
                    AdditionalTargetPaths: [missingPath]),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(missingAdditionalResp.Success);
        Assert.Contains("does-not-exist.txt", missingAdditionalResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 2. ResolveGuestDropFolder honors DefaultDropLocation ("downloads" vs "desktop", defaulting to desktop)
        //    under the guest user's profile folder (defaulting to "admin"), supports custom guest usernames,
        //    and safely falls back to "admin" when the username is blank or contains invalid path characters.
        Assert.Equal(
            @"C:\Users\admin\Downloads",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("downloads"));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("desktop"));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxDeliveryPlanner.ResolveGuestDropFolder(null));
        Assert.Equal(
            @"C:\Users\customuser\Desktop",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("desktop", "customuser"));
        Assert.Equal(
            @"C:\Users\customuser\Downloads",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("downloads", "  customuser  "));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("desktop", ".."));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("desktop", "."));
        Assert.Equal(
            @"C:\Users\admin\Downloads",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("downloads", @"bad\user"));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("desktop", "   "));

        // 3. PlanDeliveryAndLaunch stages colliding files and mounts colliding folders into the drop folder,
        //    then launches explorer.exe targeting the drop folder.
        string desktopDrop = SandboxDeliveryPlanner.ResolveGuestDropFolder("desktop");
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var profile = new SandboxProfile(
            Id: "sbx-batch-plan",
            Name: "Batch Plan",
            TemplateId: "tpl-clean",
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0071E3",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        List<PlannedShareMount> plannedMounts = [];
        List<PlannedSingleCopyFile> plannedCopies = [];
        IReadOnlyList<string> mixedBatch = [fileA, fileB, folderA, folderB];

        GuestLaunchDescriptor launchDescriptor = SandboxDeliveryPlanner.PlanDeliveryAndLaunch(
            profile: profile,
            targetPaths: mixedBatch,
            arguments: null,
            guestDropFolder: desktopDrop,
            fromStandby: false,
            restoringSavedState: false,
            plannedMounts: plannedMounts,
            plannedCopies: plannedCopies);

        Assert.Equal(@"C:\Windows\explorer.exe", launchDescriptor.ExecutablePath);
        Assert.Equal(desktopDrop, launchDescriptor.WorkingDirectory);
        Assert.Equal($"\"{desktopDrop}\"", launchDescriptor.Arguments);
        Assert.Equal("report.txt (+3)", SandboxDeliveryPlanner.DeriveDisplayName(mixedBatch, "Clean System"));

        Assert.Equal(2, plannedCopies.Count);
        Assert.Equal(Path.Combine(desktopDrop, "report.txt"), plannedCopies[0].GuestDestinationPath);
        Assert.Equal(Path.Combine(desktopDrop, "report (2).txt"), plannedCopies[1].GuestDestinationPath);

        Assert.Equal(2, plannedMounts.Count);
        Assert.All(plannedMounts, m => Assert.True(m.ReadOnly));
        Assert.Equal(Path.Combine(desktopDrop, "Assets"), plannedMounts[0].GuestMountPoint);
        Assert.Equal(Path.Combine(desktopDrop, "Assets (2)"), plannedMounts[1].GuestMountPoint);

        // 4. Restoring from saved state rejects batches containing directories, while allowing file-only batches.
        using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
        {
            InvalidOperationException restoreDirEx = Assert.Throws<InvalidOperationException>(() =>
                SandboxDeliveryPlanner.PlanDeliveryAndLaunch(
                    profile: profile,
                    targetPaths: mixedBatch,
                    arguments: null,
                    guestDropFolder: desktopDrop,
                    fromStandby: false,
                    restoringSavedState: true,
                    plannedMounts: [],
                    plannedCopies: []));
            Assert.Contains("saved state", restoreDirEx.Message, StringComparison.OrdinalIgnoreCase);
        }

        List<PlannedShareMount> savedStateMounts = [];
        List<PlannedSingleCopyFile> savedStateCopies = [];
        GuestLaunchDescriptor fileOnlyDescriptor = SandboxDeliveryPlanner.PlanDeliveryAndLaunch(
            profile: profile,
            targetPaths: [fileA, fileB],
            arguments: null,
            guestDropFolder: desktopDrop,
            fromStandby: false,
            restoringSavedState: true,
            plannedMounts: savedStateMounts,
            plannedCopies: savedStateCopies);

        Assert.Empty(savedStateMounts);
        Assert.Equal(2, savedStateCopies.Count);
        Assert.Equal(desktopDrop, fileOnlyDescriptor.WorkingDirectory);

        // 5. Strict per-sandbox copy isolation: EVERY single dropped file (.txt, .exe, .msix, .iso, .zip)
        //    is copied directly into guestDropFolder (e.g. C:\Users\admin\Desktop) and NEVER mounts its host parent
        //    directory via Plan 9, while dropping an explicit directory mounts ONLY that exact directory read-only
        //    inside guestDropFolder, and extra shares default to C:\Shared\<AccessName>.
        string isolatedDir = Path.Combine(batchRoot, "secret-host-folder");
        Directory.CreateDirectory(isolatedDir);
        string[] singleDropFileNames = ["notes.txt", "tool.exe", "pkg.msix", "disc.iso", "archive.zip"];
        foreach (string fileName in singleDropFileNames)
        {
            string hostFile = Path.Combine(isolatedDir, fileName);
            await File.WriteAllTextAsync(hostFile, $"payload:{fileName}", ct);

            List<PlannedShareMount> singleMounts = [];
            List<PlannedSingleCopyFile> singleCopies = [];
            GuestLaunchDescriptor singleDesc = SandboxDeliveryPlanner.PlanDeliveryAndLaunch(
                profile: profile,
                targetPaths: [hostFile],
                arguments: null,
                guestDropFolder: desktopDrop,
                fromStandby: false,
                restoringSavedState: false,
                plannedMounts: singleMounts,
                plannedCopies: singleCopies);

            Assert.Empty(singleMounts);
            PlannedSingleCopyFile copy = Assert.Single(singleCopies);
            Assert.Equal(hostFile, copy.HostFilePath);
            Assert.Equal(Path.Combine(desktopDrop, fileName), copy.GuestDestinationPath);
            Assert.Equal(desktopDrop, singleDesc.WorkingDirectory);
        }

        List<PlannedShareMount> dirMounts = [];
        List<PlannedSingleCopyFile> dirCopies = [];
        GuestLaunchDescriptor dirDesc = SandboxDeliveryPlanner.PlanDeliveryAndLaunch(
            profile: profile,
            targetPaths: [folderA],
            arguments: null,
            guestDropFolder: desktopDrop,
            fromStandby: false,
            restoringSavedState: false,
            plannedMounts: dirMounts,
            plannedCopies: dirCopies);

        Assert.Empty(dirCopies);
        PlannedShareMount dirMount = Assert.Single(dirMounts);
        Assert.Equal(folderA, dirMount.Share.Path);
        Assert.Equal("incoming", dirMount.Share.Name);
        Assert.Equal("Incoming", dirMount.Share.AccessName);
        Assert.Equal(Path.Combine(desktopDrop, "Assets"), dirMount.GuestMountPoint);
        Assert.True(dirMount.ReadOnly);
        Assert.NotNull(dirDesc.ExecutablePath);
        Assert.Equal(Path.Combine(desktopDrop, "Assets"), dirDesc.WorkingDirectory);

        var defaultMountRule = new SharedFolderRule("sf-extra", folderA, string.Empty, ReadOnly: true);
        HcsPlan9Share defaultExtraShare = HcsComputeManager.CreatePlan9Share(defaultMountRule, SandvisorConstants.Plan9Port);
        Assert.Equal(
            $@"C:\Shared\{defaultExtraShare.AccessName}",
            SandboxDeliveryPlanner.ResolveGuestMountPoint(defaultMountRule, defaultExtraShare));
    }

    [Fact]
    public async Task DropEntryAllocationAndDeliveredDropPathsDeduplicateWithoutCollisions()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string tempVhdx = Path.Combine(TempRoot, "unique-names-test.vhdx");
        await File.WriteAllBytesAsync(tempVhdx, [0], ct);

        ActiveSandboxSession session = CreateSyntheticRunningSession(
            sandboxId: "sbx-unique-drop",
            name: "Unique Drop",
            templateId: "tpl-clean",
            lifecycleMode: LifecycleMode.Ephemeral,
            vhdxPath: tempVhdx,
            network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0066CC",
            ownerSid: "S-1-5-21-1-2-3-1000",
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);

        try
        {
            const string DropFolder = @"C:\Users\admin\Desktop";
            string firstGuestPath = Path.Combine(DropFolder, "setup.exe");
            session.RecordDeliveredDropPath(firstGuestPath);
            session.RecordDeliveredDropPath(Path.Combine(DropFolder, "Assets"));

            IReadOnlyList<string> delivered = session.GetDeliveredDropPathsSnapshot();
            Assert.Contains(firstGuestPath, delivered);
            Assert.Contains(Path.Combine(DropFolder, "Assets"), delivered);

            var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < delivered.Count; i++)
            {
                string leaf = Path.GetFileName(delivered[i]);
                if (!string.IsNullOrWhiteSpace(leaf))
                {
                    usedNames.Add(leaf);
                }
            }

            Assert.Equal("SETUP (2).EXE", SandboxDeliveryPlanner.AllocateUniqueDropEntryName(@"C:\host\SETUP.EXE", isDirectory: false, usedNames));
            Assert.Equal("setup (3).exe", SandboxDeliveryPlanner.AllocateUniqueDropEntryName(@"C:\host\setup.exe", isDirectory: false, usedNames));
            Assert.Equal("archive.zip", SandboxDeliveryPlanner.AllocateUniqueDropEntryName(@"C:\host\archive.zip", isDirectory: false, usedNames));
            Assert.Equal("ASSETS (2)", SandboxDeliveryPlanner.AllocateUniqueDropEntryName(@"C:\host\ASSETS", isDirectory: true, usedNames));
            Assert.Equal("Docs", SandboxDeliveryPlanner.AllocateUniqueDropEntryName(@"C:\host\Docs", isDirectory: true, usedNames));
        }
        finally
        {
            await session.RdpTunnel.DisposeAsync();
            session.SystemHandle.Dispose();
            session.WatcherCts.Dispose();
            session.SessionLock.Dispose();
        }
    }

    [Fact]
    public async Task OfflineDifferAndTelemetryCoordinatorDiffFilesRealRegistryHivesAndExtractSafeArtifactZip()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        // 1. Stage realistic template and active directory trees with created, modified, unchanged, and noisy files.
        string diffRoot = Path.Combine(TempRoot, "offline-diff");
        string templateRoot = Path.Combine(diffRoot, "template");
        string activeRoot = Path.Combine(diffRoot, "active");

        string unchangedRelPath = Path.Combine("Program Files", "CommonApp", "readme.txt");
        string modifiedRelPath = Path.Combine("Users", "admin", "Documents", "notes.txt");
        string createdDesktopRelPath = Path.Combine("Users", "admin", "Desktop", "dropped.exe");
        string createdProgramDataRelPath = Path.Combine("ProgramData", "AcmeTool", "settings.ini");

        GuestEnvironmentLayout diffLayout = GuestEnvironmentLayoutGenerator.Generate();
        DateTimeOffset diffNow = DateTimeOffset.UtcNow;
        var diffBaseImage = new BaseImageRecord(
            Id: "base-diff-exclusions",
            Name: "Win11 Pure v2 Diff Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: Path.Combine(diffRoot, "base.vhdx"),
            VirtualSizeBytes: 1024,
            FileSizeBytes: 1024,
            GuestUsername: string.Empty,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: diffNow,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion,
            Architecture: "amd64",
            ImageLanguage: "en-US");
        var diffTemplate = new SoftwareTemplateRecord(
            Id: "tpl-diff-exclusions",
            Name: "Win11 Randomized Diff Template",
            Description: "Template owning randomized guest infrastructure layout",
            BaseImageId: diffBaseImage.Id,
            VhdxPath: Path.Combine(diffRoot, "template.vhdx"),
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: diffNow,
            UpdatedAtUtc: diffNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            GuestAgentExecutablePath: diffLayout.GuestAgentExecutablePath,
            GuestAgentServiceName: diffLayout.GuestAgentServiceName,
            GuestRailTrackerPipeName: diffLayout.GuestRailTrackerPipeName,
            GuestEtwSessionName: diffLayout.GuestEtwSessionName,
            GuestVpnDirectory: diffLayout.GuestVpnDirectory,
            GuestVpnTunnelExecutablePath: diffLayout.GuestVpnTunnelExecutablePath,
            GuestVpnAdapterName: diffLayout.GuestVpnAdapterName,
            GuestWinFspInstallDirectory: diffLayout.GuestWinFspInstallDirectory,
            GuestComputerName: diffLayout.GuestComputerName);
        IReadOnlyList<string> baseOnlyExclusions =
            GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(null, diffBaseImage);
        Assert.Equal([@"ProgramData\Microsoft\Windows\SysCacheHook\"], baseOnlyExclusions);
        string randomizedHookDir = GuestEnvironmentLayoutGenerator.GenerateHookStagingDirectory();
        Assert.True(GuestEnvironmentLayoutGenerator.IsValidHookStagingDirectory(randomizedHookDir));
        (string derivedHookX64, string derivedHookX86) =
            GuestEnvironmentLayoutGenerator.DeriveHookFileNames(randomizedHookDir);
        Assert.EndsWith(".dll", derivedHookX64, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith(".dll", derivedHookX86, StringComparison.OrdinalIgnoreCase);
        Assert.True(derivedHookX64.Length <= 23 && derivedHookX86.Length <= 23);

        IReadOnlyList<string> infraExclusions =
            GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                diffTemplate,
                diffBaseImage,
                randomizedHookDir);
        Assert.Equal(5, infraExclusions.Count);

        string noisyAgentRelPath = GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(diffLayout.GuestAgentExecutablePath);
        string noisyVpnRelPath = GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(diffLayout.GuestVpnTunnelExecutablePath);
        string noisyWinFspRelPath = Path.Combine(
            GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(diffLayout.GuestWinFspInstallDirectory),
            "bin",
            "winfsp-x64.dll");
        string noisyHookRelPath = Path.Combine(
            GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(randomizedHookDir),
            derivedHookX64);
        string noisyLegacyHookRelPath = Path.Combine(
            "ProgramData",
            "Microsoft",
            "Windows",
            "SysCacheHook",
            "Sandvisor.Hook.x64.dll");
        string noisyDefenderRelPath = Path.Combine("ProgramData", "Microsoft", "Windows Defender", "scan.dat");
        string noisyWebCacheRelPath = Path.Combine("Users", "admin", "AppData", "Local", "Microsoft", "Windows", "WebCache", "V01.log");
        string noisyEtlRelPath = Path.Combine("Windows", "Temp", "trace.etl");

        DateTime baselineTimestamp = new(2026, 12, 1, 12, 0, 0, DateTimeKind.Utc);
        await WriteTestFileAsync(Path.Combine(templateRoot, unchangedRelPath), "unchanged baseline content", baselineTimestamp, ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, unchangedRelPath), "unchanged baseline content", baselineTimestamp, ct);

        await WriteTestFileAsync(Path.Combine(templateRoot, modifiedRelPath), "original notes", baselineTimestamp, ct);
        byte[] modifiedBytes = "modified notes with extra payload data"u8.ToArray();
        await WriteTestBytesAsync(Path.Combine(activeRoot, modifiedRelPath), modifiedBytes, baselineTimestamp.AddMinutes(5), ct);

        byte[] droppedExeBytes = "MZ_SIMULATED_PE_ARTIFACT_PAYLOAD"u8.ToArray();
        await WriteTestBytesAsync(Path.Combine(activeRoot, createdDesktopRelPath), droppedExeBytes, baselineTimestamp.AddMinutes(6), ct);

        byte[] settingsBytes = "[agent]\nmode=isolated\n"u8.ToArray();
        await WriteTestBytesAsync(Path.Combine(activeRoot, createdProgramDataRelPath), settingsBytes, baselineTimestamp.AddMinutes(7), ct);

        // Seed noisy files (including randomized GuestAgent, VPN, WinFsp, and Hook staging directories) that must be dynamically excluded.
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyAgentRelPath), "guest helper", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyVpnRelPath), "vpn tunnel", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyWinFspRelPath), "winfsp driver", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyHookRelPath), "randomized hook dll", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyLegacyHookRelPath), "legacy hook dll", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyDefenderRelPath), "defender cache", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyWebCacheRelPath), "webcache", baselineTimestamp.AddMinutes(8), ct);
        await WriteTestFileAsync(Path.Combine(activeRoot, noisyEtlRelPath), "etl trace", baselineTimestamp.AddMinutes(8), ct);

        // 2. Build two real Windows Registry hive files (NTUSER.DAT) via RegLoadAppKeyW (no elevation required!)
        //    to verify real offline registry diffing + persistence flagging.
        string templateNtUserPath = Path.Combine(templateRoot, "Users", "admin", "NTUSER.DAT");
        string activeNtUserPath = Path.Combine(activeRoot, "Users", "admin", "NTUSER.DAT");
        TestHiveWriter.CreateNtUserHive(
            templateNtUserPath,
            runValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["LegitApp"] = @"C:\Tools\legit.exe",
            },
            environmentValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["TEMP"] = @"C:\Users\admin\AppData\Local\Temp",
            });
        TestHiveWriter.CreateNtUserHive(
            activeNtUserPath,
            runValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["LegitApp"] = @"C:\Tools\legit.exe",
                ["DropperPersist"] = @"C:\Users\admin\Desktop\dropped.exe",
            },
            environmentValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["TEMP"] = @"C:\Users\admin\AppData\Local\CustomTemp",
            });

        // 3. Run VhdxOfflineDiffer.DiffDirectories with dynamic randomized infrastructure exclusions.
        OfflineDiffResult diff = VhdxOfflineDiffer.DiffDirectories(
            templateRoot,
            activeRoot,
            new DateTimeOffset(baselineTimestamp),
            infraExclusions,
            cancellationToken: ct);

        string expectedDroppedSha256 = Convert.ToHexStringLower(SHA256.HashData(droppedExeBytes));
        string expectedModifiedSha256 = Convert.ToHexStringLower(SHA256.HashData(modifiedBytes));
        string expectedSettingsSha256 = Convert.ToHexStringLower(SHA256.HashData(settingsBytes));

        Assert.Equal(3, diff.Files.Count);

        TelemetryFileEvent droppedEvent = Assert.Single(
            diff.Files,
            f => string.Equals(f.Path, @"C:\Users\admin\Desktop\dropped.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("Created", droppedEvent.Action);
        Assert.Equal(droppedExeBytes.Length, droppedEvent.SizeBytes);
        Assert.Equal(expectedDroppedSha256, droppedEvent.Sha256);
        Assert.True(droppedEvent.CanExtract);
        Assert.Equal(TelemetrySource.DiskDiff, droppedEvent.Source);

        TelemetryFileEvent settingsEvent = Assert.Single(
            diff.Files,
            f => string.Equals(f.Path, @"C:\ProgramData\AcmeTool\settings.ini", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("Created", settingsEvent.Action);
        Assert.Equal(expectedSettingsSha256, settingsEvent.Sha256);

        TelemetryFileEvent modifiedEvent = Assert.Single(
            diff.Files,
            f => string.Equals(f.Path, @"C:\Users\admin\Documents\notes.txt", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("Modified", modifiedEvent.Action);
        Assert.Equal(modifiedBytes.Length, modifiedEvent.SizeBytes);
        Assert.Equal(expectedModifiedSha256, modifiedEvent.Sha256);

        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("readme.txt", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains(diffLayout.GuestAgentFileName, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains(diffLayout.GuestVpnTunnelFileName, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("winfsp-x64.dll", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains(derivedHookX64, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("SysCacheHook", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("Windows Defender", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.Contains("WebCache", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(diff.Files, f => f.Path.EndsWith(".etl", StringComparison.OrdinalIgnoreCase));

        // 4. Exercise SandboxTelemetryCoordinator merging live kernel telemetry + offline diff + ExtractArtifacts zip!
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-tel-01", "Win11 Telemetry Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Telemetry Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync(
            "sbx-tel-01",
            "Malware Analysis Box",
            template.Id,
            ct);

        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager);
        var guestControlClient = new GuestControlClient();
        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager,
            warmStandbyPool,
            guestControlClient,
            NullLogger.Instance);
        var telemetryActivityLog = new ActivityLogStore();
        using var telemetryCoordinator = new SandboxTelemetryCoordinator(
            ConfigStore,
            guestControlClient,
            runtimeCoordinator,
            new VhdxOfflineDiffer(),
            telemetryActivityLog,
            openOfflineVolumeAsync: (_, _) => Task.FromResult<IOfflineVolumeMount>(new DirectoryVolumeMount(activeRoot)));

        DateTimeOffset liveStartUtc = DateTimeOffset.UtcNow.AddSeconds(-30);
        telemetryCoordinator.MergeGuestBatch(
            sandbox.Id,
            sandbox.Name,
            new GuestTelemetryBatch(
                LastSequence: 12,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 4040,
                        ParentProcessId: 1020,
                        ImageName: "dropped.exe",
                        ImagePath: @"C:\Users\admin\Desktop\dropped.exe",
                        CommandLine: "\"C:\\Users\\admin\\Desktop\\dropped.exe\" --silent",
                        StartedAtUtc: liveStartUtc,
                        IsAlive: true,
                        IsTrackedRoot: true),
                ],
                Files:
                [
                    new TelemetryFileEvent(
                        Sequence: 1,
                        TimestampUtc: liveStartUtc.AddSeconds(2),
                        Action: "Created",
                        Path: @"C:\Users\admin\Desktop\dropped.exe",
                        ProcessName: "dropped.exe",
                        ProcessId: 4040,
                        SizeBytes: droppedExeBytes.Length,
                        Sha256: expectedDroppedSha256,
                        CanExtract: true,
                        Source: TelemetrySource.LiveKernel),
                ],
                Registry: [],
                Network:
                [
                    new TelemetryNetworkEvent(
                        Sequence: 2,
                        TimestampUtc: liveStartUtc.AddSeconds(3),
                        Protocol: "TCP",
                        RemoteEndpoint: "93.184.216.34",
                        DomainName: "example.com",
                        RemotePort: 443,
                        ProcessName: "dropped.exe",
                        ProcessId: 4040,
                        IsBlocked: false,
                        BytesSent: 512,
                        Source: TelemetrySource.LiveKernel),
                ]));

        telemetryCoordinator.MergeOfflineArtifacts(sandbox.Id, sandbox.Name, diff);

        var caller = new CallerIdentityInfo(ProcessId: Environment.ProcessId, Sid: ProcessTokenHelper.GetCurrentUserSid());
        IpcResponse telemetryResp = await telemetryCoordinator.HandleGetSandboxTelemetryAsync(
            "tel-1",
            sandbox.Id,
            afterSequence: null,
            caller,
            ct);
        Assert.True(telemetryResp.Success, telemetryResp.ErrorMessage);
        Assert.NotNull(telemetryResp.Telemetry);
        Assert.False(telemetryResp.Telemetry.IsRunning);
        Assert.True(telemetryResp.Telemetry.CanOfflineScan);
        Assert.True(telemetryResp.Telemetry.HasOfflineScan);
        Assert.Single(telemetryResp.Telemetry.Processes);
        Assert.Single(telemetryResp.Telemetry.Network);
        // Offline scan writes ONLY to Artifacts (not to realtime Files or Registry timelines).
        Assert.Single(telemetryResp.Telemetry.Files);
        Assert.Empty(telemetryResp.Telemetry.Registry);

        IpcResponse artifactPageResp = await telemetryCoordinator.HandleQuerySandboxTelemetryPageAsync(
            "art-1",
            new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.Artifacts, Page: 1, PageSize: 50),
            caller,
            ct);
        Assert.True(artifactPageResp.Success, artifactPageResp.ErrorMessage);
        Assert.Equal(3, artifactPageResp.TelemetryPage?.TotalCount);

        string artifactZipPath = Path.Combine(TempRoot, "extracted-artifacts.zip");
        IpcResponse extractResp = await telemetryCoordinator.HandleExtractArtifactsAsync(
            "ext-1",
            new ExtractArtifactsRequest(
                SandboxId: sandbox.Id,
                GuestPaths: null,
                OutputZipPath: artifactZipPath),
            caller,
            ct);

        Assert.True(extractResp.Success, extractResp.ErrorMessage);
        Assert.Equal(Path.GetFullPath(artifactZipPath), extractResp.ExtractedArtifactPath, StringComparer.OrdinalIgnoreCase);
        Assert.True(File.Exists(artifactZipPath));

        using (ZipArchive zip = EncryptedZipTestReader.OpenDecrypted(artifactZipPath, ArtifactArchiveFormat.Password))
        {
            string manifestText = await ReadZipEntryTextAsync(zip, "manifest.txt", ct);
            Assert.Contains(@"C:\Users\admin\Desktop\dropped.exe", manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(@"C:\Users\admin\Documents\notes.txt", manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(@"C:\ProgramData\AcmeTool\settings.ini", manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(expectedDroppedSha256, manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(expectedModifiedSha256, manifestText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(expectedSettingsSha256, manifestText, StringComparison.OrdinalIgnoreCase);

            List<ZipArchiveEntry> artifactEntries = [];
            foreach (ZipArchiveEntry entry in zip.Entries)
            {
                if (entry.FullName.StartsWith("files/", StringComparison.Ordinal))
                {
                    artifactEntries.Add(entry);
                }
            }

            Assert.Equal(3, artifactEntries.Count);
            Assert.All(artifactEntries, e => Assert.EndsWith(".artifact", e.FullName, StringComparison.Ordinal));

            ZipArchiveEntry droppedEntry = Assert.Single(
                artifactEntries,
                e => e.FullName.EndsWith("_dropped.exe.artifact", StringComparison.OrdinalIgnoreCase));
            await using Stream droppedStream = droppedEntry.Open();
            using var ms = new MemoryStream();
            await droppedStream.CopyToAsync(ms, ct);
            Assert.Equal(expectedDroppedSha256, Convert.ToHexStringLower(SHA256.HashData(ms.ToArray())));
        }

        // 5. Verify Named Pipe IPC routing for GetSandboxTelemetry, RunOfflineDiskScan guard on running sandbox,
        //    and RunningSandboxInfo.GuestAgentExecutablePath + GuestRailTrackerPipeName propagation.
        string customAgentPath = diffLayout.GuestAgentExecutablePath;
        string customRailPipeName = diffLayout.GuestRailTrackerPipeName;
        ActiveSandboxSession runningSession = CreateSyntheticRunningSession(
            sandboxId: sandbox.Id,
            name: sandbox.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandbox.ActiveVhdxPath,
            network: sandbox.Network,
            borderAccentHex: sandbox.BorderAccentHex,
            ownerSid: ProcessTokenHelper.GetCurrentUserSid(),
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            guestAgentExecutablePath: customAgentPath,
            guestRailTrackerPipeName: customRailPipeName);
        Orchestrator.RegisterRunningSessionForTesting(runningSession);

        IpcResponse statusWithAgentPath = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            ct);
        Assert.True(statusWithAgentPath.Success, statusWithAgentPath.ErrorMessage);
        RunningSandboxInfo runningInfo = Assert.Single(
            statusWithAgentPath.RunningSandboxes!,
            r => string.Equals(r.SandboxId, sandbox.Id, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(customAgentPath, runningInfo.GuestAgentExecutablePath);
        Assert.Equal(customRailPipeName, runningInfo.GuestRailTrackerPipeName);

        IpcResponse pipeTelemetryResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetSandboxTelemetry,
                SandboxId: sandbox.Id),
            ct);
        Assert.True(pipeTelemetryResp.Success, pipeTelemetryResp.ErrorMessage);
        Assert.NotNull(pipeTelemetryResp.Telemetry);
        Assert.True(pipeTelemetryResp.Telemetry.IsRunning);
        Assert.False(pipeTelemetryResp.Telemetry.CanOfflineScan);

        IpcResponse blockedScanEn = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RunOfflineDiskScan,
                SandboxId: sandbox.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(blockedScanEn.Success);
        Assert.Contains("offline disk scan", blockedScanEn.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse blockedScanZh = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RunOfflineDiskScan,
                SandboxId: sandbox.Id,
                ClientLanguage: SandvisorLocalizer.SimplifiedChineseLanguageCode),
            ct);
        Assert.False(blockedScanZh.Success);
        Assert.Contains("离线磁盘扫描", blockedScanZh.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        IpcResponse stopResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(stopResp.Success, stopResp.ErrorMessage);

        IpcResponse dumpStoppedResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DumpProcessMemory,
                DumpProcessMemory: new DumpProcessMemoryRequest(sandbox.Id, ProcessId: 4040),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(dumpStoppedResp.Success);
        Assert.Contains("not currently running", dumpStoppedResp.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task OfflineTelemetryVolumeMappingDedupGpuMmioAndJunctionGuardsEnforced()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        // 1. TryMapGuestPathIntoVolume must accept real mounted VHDX \\?\Volume{GUID}\ roots without doubling backslashes.
        const string VolumeGuidRoot = @"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\";
        string? mappedVolumePath = SandboxTelemetryCoordinator.TryMapGuestPathIntoVolume(
            VolumeGuidRoot,
            @"C:\Users\admin\Downloads\dropped.bin");
        Assert.Equal(
            @"\\?\Volume{12345678-1234-1234-1234-1234567890ab}\Users\admin\Downloads\dropped.bin",
            mappedVolumePath);
        Assert.Null(
            SandboxTelemetryCoordinator.TryMapGuestPathIntoVolume(
                VolumeGuidRoot,
                @"C:\Users\..\..\Windows\System32\cmd.exe"));

        // 2. HcsComputeManager.CreateComputeSystemDocument attaches the read-only GPU driver cache VHDX on SCSI LUN 1
        //    with zero Plan 9 HostDriverStore shares and lets HCS manage Gen 2 UEFI MMIO apertures automatically.
        var hcsComputeManager = new HcsComputeManager();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var disabledGpuProfile = new SandboxProfile(
            Id: "sbx-mmio-check",
            Name: "MMIO Check",
            TemplateId: "tpl-mmio",
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: Path.Combine(TempRoot, "standby-mmio.vhdx"),
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 4096),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0071E3",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        HcsComputeSystemDocument cpuOnlyDoc = hcsComputeManager.CreateComputeSystemDocument(
            disabledGpuProfile,
            disabledGpuProfile.ActiveVhdxPath);
        Assert.NotNull(cpuOnlyDoc.VirtualMachine.Devices.Scsi);
        Assert.False(cpuOnlyDoc.VirtualMachine.Devices.Scsi["0"].Attachments.ContainsKey("1"));
        Assert.Null(cpuOnlyDoc.VirtualMachine.Devices.Plan9);

        // 2b. WarmStandbyPool uses Option C: read-only SCSI LUN 1 driver cache VHDX + PrepareGpuDrivers before pause,
        //     deferred UpdateGpuRuntimeAsync on claim, tracks GpuMode + HasGpuPv + GpuDriverCacheHash on ActiveVmHandle,
        //     and enforces exact GpuMode + GpuDriverCacheHash matching on claim.
        var syntheticHostGpus = new HostGpuDeviceInfo[]
        {
            new(
                Name: "Synthetic Partitionable GPU",
                DeviceInterfacePath: @"\\?\PCI#VEN_10DE&DEV_2684#0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV",
                DriverStoreFolderPath: @"C:\Windows\System32\DriverStore\FileRepository\nv_dispig.inf_amd64_test"),
        };

        var seedShare = new HcsPlan9Share(
            Name: "standby-seed",
            AccessName: "LocalSeed",
            Path: TempRoot,
            Port: SandvisorConstants.Plan9Port,
            Flags: (int)(HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths));

        SandboxProfile gpuStandbyProfile = WarmStandbyPool.BuildStandbyProfile(
            templateId: "tpl-standby-gpu",
            vhdxPath: disabledGpuProfile.ActiveVhdxPath,
            networkConfig: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            processorCount: 4,
            memoryLimitMb: 4096,
            gpuMode: GpuMode.Default);
        Assert.Equal(GpuMode.Default, gpuStandbyProfile.Gpu.Mode);
        HcsGpuConfiguration? standbyGpuConfig = HcsComputeManager.BuildGpuConfiguration(gpuStandbyProfile.Gpu, syntheticHostGpus);
        Assert.NotNull(standbyGpuConfig);
        Assert.Equal("List", standbyGpuConfig.AssignmentMode);

        const string FakeStandbyCachePath = @"C:\ProgramData\Sandvisor\cache\gpu-drivers-abcdef0123456789.vhdx";
        HcsComputeSystemDocument gpuStandbyDoc = hcsComputeManager.CreateComputeSystemDocument(
            profile: gpuStandbyProfile,
            vhdxPath: gpuStandbyProfile.ActiveVhdxPath,
            plan9Shares: [seedShare],
            gpuDriverCacheVhdxPath: FakeStandbyCachePath);
        Assert.True(gpuStandbyDoc.VirtualMachine.Devices.Scsi!["0"].Attachments.TryGetValue("1", out HcsAttachment? standbyLun1));
        Assert.Equal(FakeStandbyCachePath, standbyLun1.Path);
        Assert.True(standbyLun1.ReadOnly);
        Assert.Single(gpuStandbyDoc.VirtualMachine.Devices.Plan9!.Shares!);

        SandboxProfile cpuStandbyProfile = WarmStandbyPool.BuildStandbyProfile(
            templateId: "tpl-standby-gpu",
            vhdxPath: disabledGpuProfile.ActiveVhdxPath,
            networkConfig: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            processorCount: 4,
            memoryLimitMb: 4096,
            gpuMode: GpuMode.Disabled);
        Assert.Equal(GpuMode.Disabled, cpuStandbyProfile.Gpu.Mode);
        Assert.Null(HcsComputeManager.BuildGpuConfiguration(cpuStandbyProfile.Gpu, syntheticHostGpus));

        HcsComputeSystemDocument cpuStandbyDoc = hcsComputeManager.CreateComputeSystemDocument(
            profile: cpuStandbyProfile,
            vhdxPath: cpuStandbyProfile.ActiveVhdxPath,
            plan9Shares: [seedShare],
            gpuDriverCacheVhdxPath: null);
        Assert.False(cpuStandbyDoc.VirtualMachine.Devices.Scsi!["0"].Attachments.ContainsKey("1"));
        Assert.Single(cpuStandbyDoc.VirtualMachine.Devices.Plan9!.Shares!);

        using var standbyDummyHandle = new SafeHcsSystemHandle();
        var gpuStandbyHandle = new ActiveVmHandle(
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: Guid.NewGuid(),
            systemHandle: standbyDummyHandle,
            templateId: "tpl-standby-gpu",
            templateName: "GPU Standby Template",
            baseImageId: "base-standby",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: string.Empty,
            ephemeralVhdxPath: disabledGpuProfile.ActiveVhdxPath,
            vmgsPath: Path.ChangeExtension(disabledGpuProfile.ActiveVhdxPath, ".vmgs"),
            networkEndpoint: null,
            networkMode: NetworkIsolationMode.InternetOnly,
            seedPlan9Share: seedShare,
            bootedAtUtc: now,
            guestAgentReady: true,
            templateVhdxPath: disabledGpuProfile.ActiveVhdxPath,
            gpuMode: GpuMode.Default,
            hasGpuPv: true,
            gpuDriverCacheHash: "abcdef0123456789",
            gpuDriverDiffVhdxPath: FakeStandbyCachePath,
            targetHostGpus: syntheticHostGpus);

        Assert.Equal(GpuMode.Default, gpuStandbyHandle.GpuMode);
        Assert.True(gpuStandbyHandle.HasGpuPv);
        Assert.True(WarmStandbyPool.IsStandbyConfigurationMatch(
            gpuStandbyHandle,
            "tpl-standby-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            expectedGpuDriverCacheHash: "abcdef0123456789"));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            gpuStandbyHandle,
            "tpl-standby-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default,
            expectedGpuDriverCacheHash: "9999999999999999"));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            gpuStandbyHandle,
            "tpl-standby-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Disabled));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            gpuStandbyHandle,
            "tpl-standby-gpu",
            NetworkIsolationMode.AirGapped,
            GpuMode.Default,
            expectedGpuDriverCacheHash: "abcdef0123456789"));

        // 2c. BuildWatchLaunchPaths excludes explorer.exe, and collects delivered files, extra & profile mounts, and guestDropFolder.
        List<string> watchPaths = SandboxDeliveryPlanner.BuildWatchLaunchPaths(
            new GuestLaunchDescriptor(
                ExecutablePath: @"C:\Windows\explorer.exe",
                FilePath: @"C:\Users\admin\Desktop\sample.pdf"),
            [
                new PlannedSingleCopyFile(@"C:\host\sample.pdf", @"C:\Users\admin\Desktop\sample.pdf"),
                new PlannedSingleCopyFile(@"C:\host\tool.exe", @"C:\Users\admin\Downloads\tool.exe"),
            ],
            [
                new PlannedShareMount(
                    RuleId: null,
                    Share: seedShare,
                    GuestMountPoint: @"C:\Users\admin\Desktop\Incoming",
                    ReadOnly: true,
                    AddAtRuntime: false,
                    IsExtraShare: true),
                new PlannedShareMount(
                    RuleId: "sf-profile",
                    Share: seedShare,
                    GuestMountPoint: @"C:\Shared\ProfileDocs",
                    ReadOnly: true,
                    AddAtRuntime: false,
                    IsExtraShare: false),
            ],
            guestDropFolder: @"C:\Users\admin\Desktop");
        Assert.DoesNotContain(watchPaths, p => p.Contains("explorer.exe", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(@"C:\Users\admin\Desktop\sample.pdf", watchPaths);
        Assert.Contains(@"C:\Users\admin\Downloads\tool.exe", watchPaths);
        Assert.Contains(@"C:\Users\admin\Desktop\Incoming", watchPaths);
        Assert.Contains(@"C:\Shared\ProfileDocs", watchPaths);
        Assert.Contains(@"C:\Users\admin\Desktop", watchPaths);
        Assert.Equal(5, watchPaths.Count);

        // 3. MergeGuestBatch deduplicates overlapping and replayed sequence numbers across Files, Registry, and Network.
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-reg-01", "Win11 Regression Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Regression Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync(
            "sbx-reg-01",
            "Regression Box",
            template.Id,
            ct);

        string activeRoot = Path.Combine(TempRoot, "junction-active");
        string outsideHostDir = Path.Combine(TempRoot, "outside-host-secret");
        Directory.CreateDirectory(Path.Combine(activeRoot, "Users", "admin", "Desktop"));
        Directory.CreateDirectory(Path.Combine(activeRoot, "Users", "admin", "Documents"));
        Directory.CreateDirectory(outsideHostDir);

        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager);
        var guestControlClient = new GuestControlClient();
        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager,
            warmStandbyPool,
            guestControlClient,
            NullLogger.Instance);
        using var telemetryCoordinator = new SandboxTelemetryCoordinator(
            ConfigStore,
            guestControlClient,
            runtimeCoordinator,
            new VhdxOfflineDiffer(),
            openOfflineVolumeAsync: (_, _) => Task.FromResult<IOfflineVolumeMount>(new DirectoryVolumeMount(activeRoot)));

        var firstBatch = new GuestTelemetryBatch(
            LastSequence: 10,
            Processes: [],
            Files:
            [
                new TelemetryFileEvent(3, now, "Created", @"C:\Users\admin\Desktop\a.bin", "app.exe", 1001, 10, null, true),
            ],
            Registry:
            [
                new TelemetryRegistryEvent(5, now, "SetValue", @"HKCU\Environment", "A", "1", "app.exe", 1001),
            ],
            Network:
            [
                new TelemetryNetworkEvent(8, now, "TCP", "93.184.216.34", "example.com", 443, "app.exe", 1001),
            ]);

        var overlappingBatch = new GuestTelemetryBatch(
            LastSequence: 12,
            Processes: [],
            Files:
            [
                new TelemetryFileEvent(3, now, "Created", @"C:\Users\admin\Desktop\a.bin", "app.exe", 1001, 10, null, true),
                new TelemetryFileEvent(11, now.AddSeconds(1), "Created", @"C:\Users\admin\Desktop\b.bin", "app.exe", 1001, 20, null, true),
            ],
            Registry:
            [
                new TelemetryRegistryEvent(5, now, "SetValue", @"HKCU\Environment", "A", "1", "app.exe", 1001),
                new TelemetryRegistryEvent(12, now.AddSeconds(1), "SetValue", @"HKCU\Environment", "B", "2", "app.exe", 1001),
            ],
            Network:
            [
                new TelemetryNetworkEvent(8, now, "TCP", "93.184.216.34", "example.com", 443, "app.exe", 1001),
            ]);

        telemetryCoordinator.MergeGuestBatch(sandbox.Id, sandbox.Name, firstBatch);
        telemetryCoordinator.MergeGuestBatch(sandbox.Id, sandbox.Name, overlappingBatch);
        telemetryCoordinator.MergeGuestBatch(sandbox.Id, sandbox.Name, firstBatch);

        var caller = new CallerIdentityInfo(Environment.ProcessId, ProcessTokenHelper.GetCurrentUserSid());
        IpcResponse dedupSnapshotResp = await telemetryCoordinator.HandleGetSandboxTelemetryAsync(
            "dedup-1",
            sandbox.Id,
            afterSequence: null,
            caller,
            ct);
        Assert.True(dedupSnapshotResp.Success, dedupSnapshotResp.ErrorMessage);
        Assert.NotNull(dedupSnapshotResp.Telemetry);
        Assert.Equal(2, dedupSnapshotResp.Telemetry.Files.Count);
        Assert.Equal(2, dedupSnapshotResp.Telemetry.Registry.Count);
        Assert.Single(dedupSnapshotResp.Telemetry.Network);

        // 4. Real NTFS junctions pointing outside the sandbox root must be rejected by both VhdxOfflineDiffer
        //    and SandboxTelemetryCoordinator.HandleExtractArtifactsAsync.
        string legitFilePath = Path.Combine(activeRoot, "Users", "admin", "Desktop", "legit.bin");
        byte[] legitBytes = "LEGIT_SANDBOX_ARTIFACT"u8.ToArray();
        await File.WriteAllBytesAsync(legitFilePath, legitBytes, ct);

        string outsideSecretPath = Path.Combine(outsideHostDir, "host-secret.txt");
        await File.WriteAllTextAsync(outsideSecretPath, "HOST_SECRET_MUST_NOT_BE_EXTRACTED", ct);
        TestHiveWriter.CreateNtUserHive(
            Path.Combine(outsideHostDir, "NTUSER.DAT"),
            runValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["HostSecretPersistence"] = @"C:\outside\evil.exe",
            },
            environmentValues: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));

        string fileJunctionPath = Path.Combine(activeRoot, "Users", "admin", "Documents", "escaped-dir");
        string userJunctionPath = Path.Combine(activeRoot, "Users", "escapeduser");
        CreateNtfsJunction(fileJunctionPath, outsideHostDir);
        CreateNtfsJunction(userJunctionPath, outsideHostDir);

        try
        {
            Assert.False(VhdxOfflineDiffer.ContainsReparsePointInRelativePath(activeRoot, @"Users\admin\Desktop\legit.bin"));
            Assert.True(VhdxOfflineDiffer.ContainsReparsePointInRelativePath(activeRoot, @"Users\admin\Documents\escaped-dir\host-secret.txt"));
            Assert.True(VhdxOfflineDiffer.ContainsReparsePointInRelativePath(activeRoot, @"Users\escapeduser\NTUSER.DAT"));

            OfflineDiffResult junctionDiff = VhdxOfflineDiffer.DiffDirectories(
                templateRootDir: null,
                activeRootDir: activeRoot,
                createdAfterUtc: now.AddMinutes(-5),
                cancellationToken: ct);

            Assert.Contains(
                junctionDiff.Files,
                f => string.Equals(f.Path, @"C:\Users\admin\Desktop\legit.bin", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(
                junctionDiff.Files,
                f => f.Path.Contains("host-secret.txt", StringComparison.OrdinalIgnoreCase));

            string blockedOnlyZipPath = Path.Combine(TempRoot, "junction-blocked-only.zip");
            IpcResponse blockedExtractResp = await telemetryCoordinator.HandleExtractArtifactsAsync(
                "junc-1",
                new ExtractArtifactsRequest(
                    SandboxId: sandbox.Id,
                    GuestPaths: [@"C:\Users\admin\Documents\escaped-dir\host-secret.txt"],
                    OutputZipPath: blockedOnlyZipPath),
                caller,
                ct);
            Assert.False(blockedExtractResp.Success);
            Assert.False(File.Exists(blockedOnlyZipPath));

            string mixedZipPath = Path.Combine(TempRoot, "junction-mixed.zip");
            IpcResponse mixedExtractResp = await telemetryCoordinator.HandleExtractArtifactsAsync(
                "junc-2",
                new ExtractArtifactsRequest(
                    SandboxId: sandbox.Id,
                    GuestPaths:
                    [
                        @"C:\Users\admin\Desktop\legit.bin",
                        @"C:\Users\admin\Documents\escaped-dir\host-secret.txt",
                    ],
                    OutputZipPath: mixedZipPath),
                caller,
                ct);
            Assert.True(mixedExtractResp.Success, mixedExtractResp.ErrorMessage);
            Assert.True(File.Exists(mixedZipPath));

            using ZipArchive mixedZip = EncryptedZipTestReader.OpenDecrypted(mixedZipPath, ArtifactArchiveFormat.Password);
            ZipArchiveEntry onlyArtifact = Assert.Single(
                mixedZip.Entries,
                e => e.FullName.StartsWith("files/", StringComparison.Ordinal));
            Assert.EndsWith("_legit.bin.artifact", onlyArtifact.FullName, StringComparison.OrdinalIgnoreCase);

            string mixedManifest = await ReadZipEntryTextAsync(mixedZip, "manifest.txt", ct);
            Assert.Contains("host-secret.txt", mixedManifest, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Blocked reparse point", mixedManifest, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            TryDeleteJunction(fileJunctionPath);
            TryDeleteJunction(userJunctionPath);
        }
    }

    [Fact]
    public async Task ArtifactArchiveStreamsGuestFilesAndKeepsGoingWhenOneCannotBeRead()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        // Larger than the transfer buffer, so the transfer has to wait for the ZIP writer.
        byte[] largeFile = RandomNumberGenerator.GetBytes(3 * 1024 * 1024);
        byte[] partialFile = RandomNumberGenerator.GetBytes(200_000);
        ArtifactExportArchive archive = CreateArchive();
        archive.Add(@"C:\Users\admin\Desktop\样本1.exe", sizeHint: 0, DateTimeOffset.UtcNow, _ => OpenTransfer(largeFile));
        archive.Add(@"C:\gone.bin", sizeHint: 0, DateTimeOffset.UtcNow, _ => OpenTransfer([], new IOException("File not found in guest")));
        archive.Add(@"C:\cut-off.bin", sizeHint: 0, DateTimeOffset.UtcNow, _ => OpenTransfer(partialFile, new IOException("Connection closed")));
        archive.Add(@"C:\empty.txt", sizeHint: 0, DateTimeOffset.UtcNow, _ => OpenTransfer([]));

        string zipPath = Path.Combine(TempRoot, "streamed-artifacts.zip");
        await using (var output = new FileStream(zipPath, FileMode.CreateNew, FileAccess.ReadWrite))
        {
            await Task.Run(() => archive.Write(output, onWriting: _ => { }, ct), ct);
        }

        Assert.Equal(2, archive.CompleteFileCount);
        Assert.Equal(2, archive.SkippedCount);
        using (ZipArchive zip = EncryptedZipTestReader.OpenDecrypted(zipPath, ArtifactArchiveFormat.Password))
        {
            Assert.Equal(
                ["files/001_样本1.exe.artifact", "files/003_cut-off.bin.artifact", "files/004_empty.txt.artifact", "manifest.txt"],
                zip.Entries.Select(e => e.FullName));
            Assert.Equal(largeFile, ReadEntry(zip.Entries[0]));
            Assert.Equal(partialFile, ReadEntry(zip.Entries[1]));

            string manifest = await ReadZipEntryTextAsync(zip, "manifest.txt", ct);
            Assert.Contains("ExtractedCount: 2", manifest, StringComparison.Ordinal);
            Assert.Contains(Convert.ToHexStringLower(SHA256.HashData(largeFile)), manifest, StringComparison.Ordinal);
            Assert.Contains("Status: INCOMPLETE (Connection closed)", manifest, StringComparison.Ordinal);
            Assert.Contains(@"C:\gone.bin (File not found in guest)", manifest, StringComparison.Ordinal);
        }

        // Files over the size limit, sent by a real guest agent, take nothing from the space for the other files.
        string bigPath = Path.Combine(TempRoot, "too-big.bin");
        string smallPath = Path.Combine(TempRoot, "small.bin");
        await File.WriteAllBytesAsync(bigPath, new byte[6_000_000], ct);
        await File.WriteAllBytesAsync(smallPath, partialFile, ct);
        await using var guestServer = new GuestControlServer(
            new TcpListener(IPAddress.Loopback, 0),
            ensureUserProfileForPathOverride: null,
            resolveGuestUserProfilePathOverride: () => null);
        guestServer.Start();
        int guestPort = Assert.NotNull(guestServer.LocalListenPort);
        var guestClient = new GuestControlClient(
            logger: null,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, guestPort, token);
                return tcp.GetStream();
            });
        var limited = new ArtifactExportArchive(
            "sbx-archive",
            "Archive Box",
            maxFileBytes: 5_000_000,
            maxTotalBytes: 10_000_000,
            onReadFailed: (_, _) => { });
        foreach (string path in new[] { bigPath, bigPath, bigPath, smallPath })
        {
            limited.Add(path, sizeHint: 0, DateTimeOffset.UtcNow, limit => GuestFileReadStream.Open(
                (destination, transferToken) => guestClient.ReadFileToStreamAsync(
                    Guid.NewGuid(),
                    path,
                    destination,
                    maxBytes: limit,
                    cancellationToken: transferToken),
                ct));
        }

        string limitedZipPath = Path.Combine(TempRoot, "limited-artifacts.zip");
        await using (var output = new FileStream(limitedZipPath, FileMode.CreateNew, FileAccess.ReadWrite))
        {
            await Task.Run(() => limited.Write(output, onWriting: _ => { }, ct), ct);
        }

        Assert.Equal(1, limited.CompleteFileCount);
        Assert.Equal(3, limited.SkippedCount);
        using (ZipArchive zip = EncryptedZipTestReader.OpenDecrypted(limitedZipPath, ArtifactArchiveFormat.Password))
        {
            Assert.Equal(["files/004_small.bin.artifact", "manifest.txt"], zip.Entries.Select(e => e.FullName));
            Assert.Equal(partialFile, ReadEntry(zip.Entries[0]));
        }

        // A full host disk stops the export, and the transfer that is still running ends with it.
        ArtifactExportArchive stopped = CreateArchive();
        stopped.Add(@"C:\large.bin", sizeHint: 0, DateTimeOffset.UtcNow, _ => OpenTransfer(largeFile));
        IOException diskFull = await Assert.ThrowsAsync<IOException>(() => Task.Run(
            () => stopped.Write(new MemoryStream(), onWriting: _ => throw new IOException("Disk full"), ct),
            ct).WaitAsync(TimeSpan.FromSeconds(30), ct));
        Assert.Equal("Disk full", diskFull.Message);

        static ArtifactExportArchive CreateArchive() => new(
            "sbx-archive",
            "Archive Box",
            maxFileBytes: 16 * 1024 * 1024,
            maxTotalBytes: 64 * 1024 * 1024,
            onReadFailed: (_, _) => { });

        GuestFileReadStream OpenTransfer(byte[] content, IOException? failure = null) => GuestFileReadStream.Open(
            async (destination, transferToken) =>
            {
                foreach (byte[] chunk in content.Chunk(64 * 1024))
                {
                    await destination.WriteAsync(chunk, transferToken);
                }

                if (failure is not null)
                {
                    throw failure;
                }
            },
            ct);

        static byte[] ReadEntry(ZipArchiveEntry entry)
        {
            using Stream stream = entry.Open();
            using var content = new MemoryStream();
            stream.CopyTo(content);
            return content.ToArray();
        }
    }

    [Fact]
    public async Task GpuPvResolutionDegradesCleanlyOnZeroGpuHostsAndCoordinatorOwnsTelemetryState()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var hcsComputeManager = new HcsComputeManager();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string testVhdxPath = Path.Combine(TempRoot, "gpu-resolution-test.vhdx");

        var seedShare = new HcsPlan9Share(
            Name: "standby-seed",
            AccessName: "LocalSeed",
            Path: TempRoot,
            Port: SandvisorConstants.Plan9Port,
            Flags: (int)(HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths));

        // 1. On a 0-GPU host (empty list or null), GpuMode.Default / SpecificDevice / MirrorAll degrade cleanly
        //    to Disabled with no SCSI LUN 1 driver cache VHDX, zero Plan 9 HostDriverStore shares, and CanSaveVmState=true.
        IReadOnlyList<HostGpuDeviceInfo>?[] zeroGpuInputs = [[], null];
        const string ExplicitGpuPath = @"\\?\PCI#VEN_10DE&DEV_2684#0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV";
        GpuSettings[] requestedGpuVariants =
        [
            new(GpuMode.Default),
            new(GpuMode.SpecificDevice, DeviceInterfacePath: ExplicitGpuPath),
            new(GpuMode.SpecificDevice, DeviceInterfacePath: null),
            new(GpuMode.MirrorAll),
        ];

        for (int g = 0; g < zeroGpuInputs.Length; g++)
        {
            IReadOnlyList<HostGpuDeviceInfo>? noHostGpus = zeroGpuInputs[g];
            for (int r = 0; r < requestedGpuVariants.Length; r++)
            {
                (GpuSettings effectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? effectiveHostGpus, bool hasGpuPv) =
                    SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(requestedGpuVariants[r], noHostGpus);

                Assert.Equal(GpuMode.Disabled, effectiveGpu.Mode);
                Assert.Null(effectiveHostGpus);
                Assert.False(hasGpuPv);

                // Warm Standby profile with degraded GPU attaches no SCSI LUN 1 driver cache VHDX.
                SandboxProfile standbyProfile = WarmStandbyPool.BuildStandbyProfile(
                    templateId: "tpl-zero-gpu",
                    vhdxPath: testVhdxPath,
                    networkConfig: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                    processorCount: 4,
                    memoryLimitMb: 4096,
                    gpuMode: effectiveGpu.Mode) with
                {
                    Gpu = effectiveGpu,
                };

                HcsComputeSystemDocument standbyDoc = hcsComputeManager.CreateComputeSystemDocument(
                    profile: standbyProfile,
                    vhdxPath: testVhdxPath,
                    plan9Shares: [seedShare],
                    gpuDriverCacheVhdxPath: null);
                Assert.False(standbyDoc.VirtualMachine.Devices.Scsi!["0"].Attachments.ContainsKey("1"));
                Assert.Single(standbyDoc.VirtualMachine.Devices.Plan9!.Shares!);

                // Cold Boot persistent profile without Plan 9 folders preserves CanSaveVmState=true when degraded.
                var persistentProfile = new SandboxProfile(
                    Id: "sbx-zero-gpu-persist",
                    Name: "Zero GPU Persistent",
                    TemplateId: "tpl-zero-gpu",
                    LifecycleMode: LifecycleMode.Persistent,
                    ActiveVhdxPath: testVhdxPath,
                    SavedStateFilePath: null,
                    Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
                    Gpu: requestedGpuVariants[r],
                    Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                    Redirection: new DeviceRedirectionSettings(),
                    SharedFolders: [],
                    Snapshots: [],
                    BorderAccentHex: "#0071E3",
                    PinnedOnHome: false,
                    CreatedAtUtc: now,
                    LastUsedAtUtc: now);

                SandboxProfile effectivePersistentProfile = persistentProfile with { Gpu = effectiveGpu };
                HcsComputeSystemDocument coldDoc = hcsComputeManager.CreateComputeSystemDocument(
                    profile: effectivePersistentProfile,
                    vhdxPath: testVhdxPath,
                    gpuDriverCacheVhdxPath: null);
                Assert.Null(coldDoc.VirtualMachine.Devices.Plan9);
                Assert.False(coldDoc.VirtualMachine.Devices.Scsi!["0"].Attachments.ContainsKey("1"));
                Assert.True(HcsComputeManager.CanSaveVmState(effectivePersistentProfile));
            }
        }

        // Warm standby ActiveVmHandle tracks requested GpuMode=Default with HasGpuPv=false so claim & reconcile match without churn.
        using var zeroGpuDummyHandle = new SafeHcsSystemHandle();
        var degradedStandbyHandle = new ActiveVmHandle(
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: Guid.NewGuid(),
            systemHandle: zeroGpuDummyHandle,
            templateId: "tpl-zero-gpu",
            templateName: "Zero GPU Template",
            baseImageId: "base-zero-gpu",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: string.Empty,
            ephemeralVhdxPath: testVhdxPath,
            vmgsPath: Path.ChangeExtension(testVhdxPath, ".vmgs"),
            networkEndpoint: null,
            networkMode: NetworkIsolationMode.InternetOnly,
            seedPlan9Share: seedShare,
            bootedAtUtc: now,
            guestAgentReady: true,
            templateVhdxPath: testVhdxPath,
            gpuMode: GpuMode.Default,
            hasGpuPv: false);
        Assert.Equal(GpuMode.Default, degradedStandbyHandle.GpuMode);
        Assert.False(degradedStandbyHandle.HasGpuPv);
        Assert.True(WarmStandbyPool.IsStandbyConfigurationMatch(
            degradedStandbyHandle,
            "tpl-zero-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Default));
        Assert.False(WarmStandbyPool.IsStandbyConfigurationMatch(
            degradedStandbyHandle,
            "tpl-zero-gpu",
            NetworkIsolationMode.InternetOnly,
            GpuMode.Disabled));

        // 2. When a partitionable host GPU is present, Default and SpecificDevice resolve to AssignmentMode="List"
        //    with the canonical GPUPARAV interface path, while missing SpecificDevice paths degrade cleanly.
        HostGpuDeviceInfo[] syntheticHostGpus =
        [
            new(
                Name: "Synthetic Partitionable GPU",
                DeviceInterfacePath: ExplicitGpuPath,
                DriverStoreFolderPath: @"C:\Windows\System32\DriverStore\FileRepository\nv_dispig.inf_amd64_test"),
        ];

        (GpuSettings defaultGpu, IReadOnlyList<HostGpuDeviceInfo>? defaultHostGpus, bool defaultHasGpuPv) =
            SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(
                new GpuSettings(GpuMode.Default),
                syntheticHostGpus);
        Assert.Equal(GpuMode.Default, defaultGpu.Mode);
        Assert.NotNull(defaultHostGpus);
        Assert.Single(defaultHostGpus);
        Assert.True(defaultHasGpuPv);

        HcsGpuConfiguration? defaultHcsGpu = HcsComputeManager.BuildGpuConfiguration(defaultGpu, defaultHostGpus);
        Assert.NotNull(defaultHcsGpu);
        Assert.Equal("List", defaultHcsGpu.AssignmentMode);
        Assert.Equal((ushort)0xFFFF, defaultHcsGpu.AssignmentRequest![ExplicitGpuPath]);

        SandboxProfile activeGpuStandbyProfile = WarmStandbyPool.BuildStandbyProfile(
            templateId: "tpl-with-gpu",
            vhdxPath: testVhdxPath,
            networkConfig: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            processorCount: 4,
            memoryLimitMb: 4096,
            gpuMode: defaultGpu.Mode) with
        {
            Gpu = defaultGpu,
        };
        Assert.False(HcsComputeManager.CanSaveVmState(activeGpuStandbyProfile));

        (GpuSettings specificGpu, IReadOnlyList<HostGpuDeviceInfo>? specificHostGpus, bool specificHasGpuPv) =
            SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(
                new GpuSettings(GpuMode.SpecificDevice, DeviceInterfacePath: ExplicitGpuPath),
                syntheticHostGpus);
        Assert.Equal(GpuMode.SpecificDevice, specificGpu.Mode);
        Assert.Equal(ExplicitGpuPath, specificGpu.DeviceInterfacePath);
        Assert.NotNull(specificHostGpus);
        Assert.Single(specificHostGpus);
        Assert.True(specificHasGpuPv);

        HcsGpuConfiguration? specificHcsGpu = HcsComputeManager.BuildGpuConfiguration(specificGpu, specificHostGpus);
        Assert.NotNull(specificHcsGpu);
        Assert.Equal("List", specificHcsGpu.AssignmentMode);

        // Stale unplugged SpecificDevice path degrades cleanly rather than passing an invalid interface to HCS.
        (GpuSettings staleGpu, IReadOnlyList<HostGpuDeviceInfo>? staleHostGpus, bool staleHasGpuPv) =
            SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(
                new GpuSettings(GpuMode.SpecificDevice, DeviceInterfacePath: @"\\?\PCI#VEN_9999&DEV_0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV"),
                syntheticHostGpus);
        Assert.Equal(GpuMode.Disabled, staleGpu.Mode);
        Assert.Null(staleHostGpus);
        Assert.False(staleHasGpuPv);

        (GpuSettings disabledGpu, IReadOnlyList<HostGpuDeviceInfo>? disabledHostGpus, bool disabledHasGpuPv) =
            SandboxRuntimeCoordinator.ResolveEffectiveGpuSettings(
                new GpuSettings(GpuMode.Disabled),
                syntheticHostGpus);
        Assert.Equal(GpuMode.Disabled, disabledGpu.Mode);
        Assert.Null(disabledHostGpus);
        Assert.False(disabledHasGpuPv);

        // 3. Per-sandbox telemetry state lives on ActiveSandboxSession.IsTelemetryEnabled (global toggle is default for new sandboxes only),
        //    and WarmStandbyPool.ReconcileAsync serializes state reads under _gate.
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager);
        var guestControlClient = new GuestControlClient();
        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager,
            warmStandbyPool,
            guestControlClient,
            NullLogger.Instance);

        ActiveSandboxSession syntheticSession = CreateSyntheticRunningSession(
            sandboxId: "sbx-telemetry-toggle",
            name: "Telemetry Toggle Test",
            templateId: "tpl-01",
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: testVhdxPath,
            network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0066CC",
            ownerSid: ProcessTokenHelper.GetCurrentUserSid(),
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);
        Assert.True(syntheticSession.IsTelemetryEnabled);
        syntheticSession.IsTelemetryEnabled = false;
        Assert.False(syntheticSession.IsTelemetryEnabled);

        // Delivered drop paths track multi-file hot-drop files to prevent repeated same-name collisions.
        syntheticSession.RecordDeliveredDropPath(@"C:\Users\admin\Downloads\setup.exe");
        syntheticSession.RecordDeliveredDropPath(@"C:\Users\admin\Downloads\readme.txt");
        IReadOnlyList<string> delivered = syntheticSession.GetDeliveredDropPathsSnapshot();
        Assert.Contains(@"C:\Users\admin\Downloads\setup.exe", delivered);
        Assert.Contains(@"C:\Users\admin\Downloads\readme.txt", delivered);

        // Verify WarmStandbyPool.ReconcileAsync reflects serialized config updates cleanly without GetStatusAsync clobbering.
        SandvisorGlobalSettings initialSettings = await ConfigStore.GetSettingsAsync(ct);
        await ConfigStore.UpdateSettingsAsync(initialSettings with { EnableWarmStandby = true }, ct);
        await warmStandbyPool.ReconcileAsync(ct);
        Assert.True(warmStandbyPool.GetStatus().Enabled);

        await ConfigStore.UpdateSettingsAsync(initialSettings with { EnableWarmStandby = false }, ct);
        await Task.WhenAll(
            warmStandbyPool.ReconcileAsync(ct),
            warmStandbyPool.ReconcileAsync(ct),
            warmStandbyPool.GetStatusAsync(ct));

        WarmStandbyStatus disabledStatus = await warmStandbyPool.GetStatusAsync(ct);
        Assert.False(disabledStatus.Enabled);
        Assert.False(disabledStatus.Ready);
        Assert.False(disabledStatus.IsPreparing);
        Assert.Null(disabledStatus.LastError);
        Assert.False(warmStandbyPool.GetStatus().Enabled);
    }

    [Fact]
    public async Task GpuSessionAttachmentVhdxAndWarmStandbyFailureRecoveryWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        ConfigStore.EnsureDirectoryStructure();

        // 1. Real virtdisk.dll verification: two concurrent VMs get distinct ephemeral LUN 1 differencing
        //    VHDX files whose parent chains both resolve to the single immutable read-only GPU driver cache VHDX.
        var vhdxManager = new VhdxManager();
        var cacheManager = new GpuDriverCacheManager(ConfigStore.CacheDirectory, vhdxManager);
        string sharedCacheVhdx = GpuDriverCacheManager.GetCacheVhdxPath(ConfigStore.CacheDirectory, "0123456789abcdef");

        vhdxManager.CreateDynamicBaseVhdx(sharedCacheVhdx, maxSizeBytes: 64UL * 1024 * 1024);
        vhdxManager.SetReadOnlyLock(sharedCacheVhdx, readOnly: true);

        Guid vm1Guid = Guid.NewGuid();
        Guid vm2Guid = Guid.NewGuid();
        string vm1Lun1Diff = cacheManager.CreateSessionAttachmentVhdx(sharedCacheVhdx, ConfigStore.EphemeralDirectory, vm1Guid);
        string vm2Lun1Diff = cacheManager.CreateSessionAttachmentVhdx(sharedCacheVhdx, ConfigStore.EphemeralDirectory, vm2Guid);

        try
        {
            Assert.NotEqual(vm1Lun1Diff, vm2Lun1Diff, StringComparer.OrdinalIgnoreCase);
            Assert.True(File.Exists(vm1Lun1Diff));
            Assert.True(File.Exists(vm2Lun1Diff));
            Assert.StartsWith(
                GpuDriverCacheManager.SessionAttachmentFilePrefix,
                Path.GetFileName(vm1Lun1Diff),
                StringComparison.OrdinalIgnoreCase);
            Assert.StartsWith(
                GpuDriverCacheManager.SessionAttachmentFilePrefix,
                Path.GetFileName(vm2Lun1Diff),
                StringComparison.OrdinalIgnoreCase);

            IReadOnlyList<string> vm1Chain = vhdxManager.ResolveParentChain(vm1Lun1Diff);
            IReadOnlyList<string> vm2Chain = vhdxManager.ResolveParentChain(vm2Lun1Diff);
            Assert.Equal(2, vm1Chain.Count);
            Assert.Equal(2, vm2Chain.Count);
            Assert.Equal(Path.GetFullPath(sharedCacheVhdx), Path.GetFullPath(vm1Chain[1]), StringComparer.OrdinalIgnoreCase);
            Assert.Equal(Path.GetFullPath(sharedCacheVhdx), Path.GetFullPath(vm2Chain[1]), StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            HostEnvironmentService.TryDeleteDiskBestEffort(vhdxManager, vm1Lun1Diff);
            HostEnvironmentService.TryDeleteDiskBestEffort(vhdxManager, vm2Lun1Diff);
            vhdxManager.SetReadOnlyLock(sharedCacheVhdx, readOnly: false);
            HostEnvironmentService.TryDeleteDiskBestEffort(vhdxManager, sharedCacheVhdx);
        }

        // 2. Real WarmStandbyPool failure tracking & bounded automatic retry:
        //    Seed a compatible sealed template pointing at a non-VHDX file so ReplenishCoreAsync fails
        //    deterministically inside CreateDifferencingVhdx without touching live HCS/HCN host state.
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-standby-fail", "Win11 Standby Fail Base", ct);
        string invalidTemplateVhdx = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-standby-fail.vhdx");
        await File.WriteAllTextAsync(invalidTemplateVhdx, "not-a-valid-vhdx", ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var failingTemplate = new SoftwareTemplateRecord(
            Id: "tpl-standby-fail",
            Name: "Failing Template",
            Description: "Triggers deterministic standby replenish failure",
            BaseImageId: baseImage.Id,
            VhdxPath: invalidTemplateVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        await ConfigStore.UpsertTemplateAsync(failingTemplate, ct);
        SandvisorGlobalSettings settings = await ConfigStore.GetSettingsAsync(ct);
        await ConfigStore.UpdateSettingsAsync(
            settings with
            {
                EnableWarmStandby = true,
                DefaultTemplateId = failingTemplate.Id,
                DefaultNetworkMode = NetworkIsolationMode.AirGapped,
                DefaultGpuMode = GpuMode.Disabled,
            },
            ct);

        var activityLog = new ActivityLogStore();
        await using var warmStandbyPool = new WarmStandbyPool(
            ConfigStore,
            new HcsComputeManager(),
            new HcnNetworkManager(),
            vhdxManager);
        warmStandbyPool.AttachActivityLog(activityLog);
        warmStandbyPool.RetryBackoffDelays =
        [
            TimeSpan.FromMilliseconds(25),
            TimeSpan.FromMilliseconds(25),
        ];

        await warmStandbyPool.ReconcileAsync(ct);

        // Wait for initial attempt + 2 bounded retries (3 total StandbyFailed records) and verify retries stop.
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(5);
        int failedCount = 0;
        while (DateTimeOffset.UtcNow < deadline)
        {
            IReadOnlyList<ActivityLogEntry> entries = activityLog.GetSnapshot();
            failedCount = entries.Count(static e => string.Equals(e.TitleKey, "Activity.StandbyFailed", StringComparison.Ordinal));
            WarmStandbyStatus probe = warmStandbyPool.GetStatus();
            if (failedCount >= 3 && !probe.IsPreparing && !string.IsNullOrWhiteSpace(probe.LastError))
            {
                break;
            }

            await Task.Delay(25, ct);
        }

        // Wait one extra backoff interval to prove retries stay bounded (do not keep spinning).
        await Task.Delay(100, ct);
        int settledFailedCount = activityLog
            .GetSnapshot()
            .Count(static e => string.Equals(e.TitleKey, "Activity.StandbyFailed", StringComparison.Ordinal));
        Assert.Equal(3, settledFailedCount);

        WarmStandbyStatus failedSync = warmStandbyPool.GetStatus();
        WarmStandbyStatus failedAsync = await warmStandbyPool.GetStatusAsync(ct);
        Assert.True(failedSync.Enabled);
        Assert.False(failedSync.Ready);
        Assert.False(failedSync.IsPreparing);
        Assert.False(string.IsNullOrWhiteSpace(failedSync.LastError));
        Assert.True(failedAsync.Enabled);
        Assert.False(failedAsync.Ready);
        Assert.False(failedAsync.IsPreparing);
        Assert.Equal(failedSync.LastError, failedAsync.LastError);
        Assert.True(warmStandbyPool.NeedsRecovery());

        // Invalidating an unrelated template must NOT wipe out the default template's failed status.
        await warmStandbyPool.InvalidateTemplateAsync("tpl-unrelated-template", ct);
        WarmStandbyStatus afterUnrelatedInvalidate = warmStandbyPool.GetStatus();
        Assert.Equal(failedSync.LastError, afterUnrelatedInvalidate.LastError);
        Assert.True(warmStandbyPool.NeedsRecovery());

        // Invalidating the failed template clears LastError cleanly.
        await warmStandbyPool.InvalidateTemplateAsync(failingTemplate.Id, ct);
        WarmStandbyStatus afterMatchingInvalidate = warmStandbyPool.GetStatus();
        Assert.Null(afterMatchingInvalidate.LastError);

        // Re-trigger once so LastError is populated again, then verify disabling WarmStandby clears LastError and NeedsRecovery.
        warmStandbyPool.RetryBackoffDelays = [];
        await warmStandbyPool.ReconcileAsync(ct);
        DateTimeOffset retriggerDeadline = DateTimeOffset.UtcNow.AddSeconds(5);
        while (DateTimeOffset.UtcNow < retriggerDeadline)
        {
            WarmStandbyStatus probe = warmStandbyPool.GetStatus();
            if (!probe.IsPreparing && !string.IsNullOrWhiteSpace(probe.LastError))
            {
                break;
            }

            await Task.Delay(25, ct);
        }

        Assert.False(string.IsNullOrWhiteSpace(warmStandbyPool.GetStatus().LastError));
        await ConfigStore.UpdateSettingsAsync(settings with { EnableWarmStandby = false }, ct);
        await warmStandbyPool.ReconcileAsync(ct);

        WarmStandbyStatus clearedStatus = await warmStandbyPool.GetStatusAsync(ct);
        Assert.False(clearedStatus.Enabled);
        Assert.False(clearedStatus.Ready);
        Assert.False(clearedStatus.IsPreparing);
        Assert.Null(clearedStatus.LastError);
        Assert.False(warmStandbyPool.NeedsRecovery());
    }

    [Fact]
    public async Task SqliteTelemetryWalPaginationQuotaEvictionIconsAndPerSandboxLiveMonitoringWorkEndToEnd()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync("base-r3-sqlite", "Win11 R3 Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("R3 Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync(
            "sbx-r3-sqlite",
            "SQLite Telemetry Box",
            template.Id,
            ct);

        // 1. Direct real SQLite WAL persistence, DFS process tree + icons, multi-page LocateItemKey,
        //    artifacts-only offline scan merge, rolling quota eviction, and DB cleanup.
        string dbPath = SandboxTelemetryDatabase.GetDatabasePath(ConfigStore.DataRootPath, sandbox.Id);
        DateTimeOffset t0 = DateTimeOffset.UtcNow.AddMinutes(-3);
        const string fakePngBase64 =
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

        List<TelemetryFileEvent> files = new(130);
        for (int i = 1; i <= 130; i++)
        {
            files.Add(new TelemetryFileEvent(
                Sequence: i,
                TimestampUtc: t0.AddSeconds(i),
                Action: i == 120 ? "Created" : "Modified",
                Path: i == 120
                    ? @"C:\Users\admin\Downloads\target_payload.exe"
                    : $@"C:\Users\admin\AppData\Local\Temp\trace-{i:000}.log",
                ProcessName: i == 120 ? "child.exe" : "root.exe",
                ProcessId: i == 120 ? 2002 : 1001,
                SizeBytes: i == 120 ? 4096 : 128 * i,
                Sha256: i == 120 ? "aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222" : null,
                CanExtract: i == 120,
                Source: TelemetrySource.LiveKernel));
        }

        List<TelemetryRegistryEvent> regs = new(60);
        for (int i = 1; i <= 60; i++)
        {
            regs.Add(new TelemetryRegistryEvent(
                Sequence: 200 + i,
                TimestampUtc: t0.AddSeconds(i),
                Action: "SetValue",
                KeyPath: i == 55 ? @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run" : $@"HKCU\Software\Test\K{i:00}",
                ValueName: i == 55 ? "PersistEntry" : $"Val{i:00}",
                ValueData: new string('X', 256),
                ProcessName: "child.exe",
                ProcessId: 2002,
                IsPersistence: i == 55,
                Source: TelemetrySource.LiveKernel));
        }

        List<TelemetryNetworkEvent> nets = new(60);
        for (int i = 1; i <= 60; i++)
        {
            nets.Add(new TelemetryNetworkEvent(
                Sequence: 300 + i,
                TimestampUtc: t0.AddSeconds(i),
                Protocol: "TCP",
                RemoteEndpoint: $"203.0.113.{(i % 200) + 1}",
                DomainName: $"host-{i:00}.example.net",
                RemotePort: (ushort)(i == 52 ? 445 : 443),
                ProcessName: "child.exe",
                ProcessId: 2002,
                IsBlocked: i == 52,
                BytesSent: 512 * i,
                Source: TelemetrySource.LiveKernel));
        }

        var batch = new GuestTelemetryBatch(
            LastSequence: 400,
            Processes:
            [
                new TelemetryProcessRecord(1001, 400, "root.exe", @"C:\Apps\root.exe", "\"C:\\Apps\\root.exe\"", t0, null, null, true, true),
                new TelemetryProcessRecord(2002, 1001, "child.exe", @"C:\Apps\child.exe", "\"C:\\Apps\\child.exe\" /run", t0.AddSeconds(5), null, null, true, false),
            ],
            Files: files,
            Registry: regs,
            Network: nets,
            ProcessIconsBase64: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [@"C:\Apps\root.exe"] = fakePngBase64,
                [@"C:\Apps\child.exe"] = fakePngBase64,
            });

        using (var db = new SandboxTelemetryDatabase(sandbox.Id, sandbox.Name, dbPath))
        {
            db.MergeGuestBatch(sandbox.Name, batch, maxStorageBytes: SandboxTelemetryDatabase.DefaultMaxStorageBytes);

            // Offline scan adds ONLY to artifacts table (zero DiskDiff entries in file_events / registry_events).
            db.MergeOfflineArtifacts(
                sandbox.Name,
                new OfflineDiffResult(
                [
                    new TelemetryFileEvent(
                        Sequence: 0,
                        TimestampUtc: t0.AddMinutes(2),
                        Action: "Created",
                        Path: @"C:\Users\admin\Desktop\offline_found.dll",
                        ProcessName: "DiskDiff",
                        ProcessId: 0,
                        SizeBytes: 8192,
                        Sha256: "bbbb2222cccc3333dddd4444eeee5555ffff6666aaaa1111bbbb2222cccc3333",
                        CanExtract: true,
                        Source: TelemetrySource.DiskDiff),
                ]),
                DateTimeOffset.UtcNow);
        }

        Assert.True(File.Exists(dbPath));

        // Reopen from disk to prove WAL durability and verify pagination + LocateItemKey + icons + quota eviction.
        using (var reopened = new SandboxTelemetryDatabase(sandbox.Id, sandbox.Name, dbPath))
        {
            TelemetrySummaryResponse summary = reopened.GetSummary(
                sandbox.Name,
                isRunning: false,
                isMonitoringEnabled: true,
                canOfflineScan: true);
            Assert.Equal(2, summary.ProcessCount);
            Assert.Equal(130, summary.FileCount);
            Assert.Equal(60, summary.RegistryCount);
            Assert.Equal(60, summary.NetworkCount);
            Assert.True(summary.HasOfflineScan);
            Assert.True(summary.HasExtractableArtifacts);
            Assert.True(summary.DatabaseSizeBytes > 0);

            // ProcessTree returns DFS depths + cached PNG icons.
            TelemetryPageResponse procPage = reopened.QueryPage(
                new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.ProcessTree, Page: 1, PageSize: 50, IncludeIcons: true));
            Assert.Equal(2, procPage.TotalCount);
            Assert.Equal([0, 1], procPage.ProcessDepths);
            Assert.NotNull(procPage.ProcessIconsBase64);
            Assert.Equal(fakePngBase64, procPage.ProcessIconsBase64[@"C:\Apps\root.exe"]);

            // Artifacts tab contains offline_found.dll with DiskDiff source, while Files tab has ZERO DiskDiff rows.
            TelemetryPageResponse diskArtifacts = reopened.QueryPage(
                new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.Artifacts, Page: 1, PageSize: 50, FilterKey: "DiskDiff"));
            TelemetryArtifactRecord offlineArt = Assert.Single(diskArtifacts.Artifacts!);
            Assert.Equal("offline_found.dll", offlineArt.FileName);
            Assert.True(offlineArt.IsFromDiskScan);
            Assert.Null(offlineArt.ProcessName);

            TelemetryPageResponse filesSearchOffline = reopened.QueryPage(
                new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.Files, Page: 1, PageSize: 50, SearchText: "offline_found.dll"));
            Assert.Equal(0, filesSearchOffline.TotalCount);

            // LocateItemKey jumps straight to Page 3 for File #120 (index 119 -> Page 3, row index 19) and provides process path!
            TelemetryPageResponse locatedFile = reopened.QueryPage(
                new TelemetryPageQueryRequest(
                    sandbox.Id,
                    TelemetryPageTab.Files,
                    Page: 1,
                    PageSize: 50,
                    SortColumn: "Sequence",
                    SortDescending: false,
                    LocateItemKey: "file:120"));
            Assert.Equal(3, locatedFile.Page);
            Assert.Equal(19, locatedFile.LocatedRowIndexOnPage);
            Assert.Equal(120, locatedFile.Files![19].Sequence);
            Assert.NotNull(locatedFile.ProcessImagePathsByPid);
            Assert.Equal(@"C:\Apps\child.exe", locatedFile.ProcessImagePathsByPid[2002]);

            // Rolling quota eviction with tiny quota drops oldest ~15% from file/registry/network while preserving processes!
            reopened.EnforceRollingQuotaNow(maxStorageBytes: 1024);
            TelemetrySummaryResponse postEvict = reopened.GetSummary(sandbox.Name, isRunning: false, isMonitoringEnabled: true, canOfflineScan: true);
            Assert.Equal(2, postEvict.ProcessCount);
            Assert.True(postEvict.FileCount < 130, $"Expected file_events eviction (<130), got {postEvict.FileCount}");
            Assert.True(postEvict.RegistryCount < 60, $"Expected registry_events eviction (<60), got {postEvict.RegistryCount}");
            Assert.True(postEvict.NetworkCount < 60, $"Expected network_events eviction (<60), got {postEvict.NetworkCount}");
        }

        // 2. Named Pipe IPC: GetSandboxTelemetrySummary + QuerySandboxTelemetryPage + per-sandbox live BehaviorMonitoring toggle!
        ActiveSandboxSession runningSession = CreateSyntheticRunningSession(
            sandboxId: sandbox.Id,
            name: sandbox.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandbox.ActiveVhdxPath,
            network: sandbox.Network,
            borderAccentHex: sandbox.BorderAccentHex,
            ownerSid: ProcessTokenHelper.GetCurrentUserSid(),
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);
        Orchestrator.RegisterRunningSessionForTesting(runningSession);

        // Global EnableBehaviorMonitoring toggle MUST NOT overwrite existing running sandbox!
        SandvisorGlobalSettings currentSettings = await ConfigStore.GetSettingsAsync(ct);
        IpcResponse globalToggleOffResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: currentSettings with { EnableBehaviorMonitoring = false, MaxTelemetryStorageMb = 2048 }),
            ct);
        Assert.True(globalToggleOffResp.Success, globalToggleOffResp.ErrorMessage);
        Assert.Equal(2048, (await ConfigStore.GetSettingsAsync(ct)).MaxTelemetryStorageMb);
        Assert.True(runningSession.IsTelemetryEnabled);

        // Toggling per-sandbox EnableBehaviorMonitoring = false via SaveSandbox applies LIVE with zero restart!
        IpcResponse liveDisableResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.SaveSandbox,
                Profile: sandbox with { EnableBehaviorMonitoring = false }),
            ct);
        Assert.True(liveDisableResp.Success, liveDisableResp.ErrorMessage);
        Assert.False(liveDisableResp.RequiresRestart);
        Assert.NotNull(liveDisableResp.LiveAppliedChanges);
        Assert.Contains("BehaviorMonitoring", liveDisableResp.LiveAppliedChanges);
        Assert.False(runningSession.IsTelemetryEnabled);

        IpcResponse pipeSummaryResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetSandboxTelemetrySummary, SandboxId: sandbox.Id),
            ct);
        Assert.True(pipeSummaryResp.Success, pipeSummaryResp.ErrorMessage);
        Assert.NotNull(pipeSummaryResp.TelemetrySummary);
        Assert.False(pipeSummaryResp.TelemetrySummary.IsMonitoringEnabled);
        Assert.Equal(2, pipeSummaryResp.TelemetrySummary.ProcessCount);

        IpcResponse pipePageResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.QuerySandboxTelemetryPage,
                SandboxId: sandbox.Id,
                TelemetryPageQuery: new TelemetryPageQueryRequest(sandbox.Id, TelemetryPageTab.ProcessTree, Page: 1, PageSize: 50)),
            ct);
        Assert.True(pipePageResp.Success, pipePageResp.ErrorMessage);
        Assert.Equal(2, pipePageResp.TelemetryPage?.TotalCount);

        // Deleting the sandbox closes SQLite connections cleanly and removes .db / -wal / -shm files!
        IpcResponse stopResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.StopSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(stopResp.Success, stopResp.ErrorMessage);

        IpcResponse deleteResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteSandbox, SandboxId: sandbox.Id),
            ct);
        Assert.True(deleteResp.Success, deleteResp.ErrorMessage);
        Assert.False(File.Exists(dbPath));
        Assert.False(File.Exists(dbPath + "-wal"));
        Assert.False(File.Exists(dbPath + "-shm"));
    }

    [Fact]
    public async Task GpuPvV2MigrationInterfaceCanonicalizationCopyToVmValidationAndHibernateGuardsWork()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. SchemaVersion 3 -> 4 forward migration resets implicit Default GPU to Disabled, preserves SpecificDevice,
        //    converts retired MirrorAll -> Default, ignores legacy templateGpuMode/enableHostDriverStore, and handles gpu:null safely.
        string v3Dir = Path.Combine(TempRoot, "state-v3-to-v4-gpu-migration");
        Directory.CreateDirectory(v3Dir);
        const string ExplicitDevice = @"\\?\PCI#VEN_10DE&DEV_2684#0000#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV";
        string v3Json = $$"""
            {
              "schemaVersion": 3,
              "settings": {
                "dataRootPath": "C:\\SandvisorV3",
                "defaultGpuMode": "Default",
                "templateGpuMode": "Default"
              },
              "baseImages": [],
              "templates": [],
              "sandboxes": [
                {
                  "id": "sbx-default",
                  "name": "Implicit Default",
                  "templateId": "tpl-1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\SandvisorV3\\sbx-default.vhdx",
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "Default", "enableHostDriverStore": true },
                  "network": { "mode": "InternetOnly" },
                  "redirection": {},
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": false,
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-01T00:00:00Z"
                },
                {
                  "id": "sbx-specific",
                  "name": "Explicit GPU",
                  "templateId": "tpl-1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\SandvisorV3\\sbx-specific.vhdx",
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "SpecificDevice", "deviceInterfacePath": "{{ExplicitDevice.Replace("\\", "\\\\")}}", "enableHostDriverStore": true },
                  "network": { "mode": "InternetOnly" },
                  "redirection": {},
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": false,
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-01T00:00:00Z"
                },
                {
                  "id": "sbx-mirror",
                  "name": "Legacy Mirror",
                  "templateId": "tpl-1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\SandvisorV3\\sbx-mirror.vhdx",
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "MirrorAll", "enableHostDriverStore": true },
                  "network": { "mode": "InternetOnly" },
                  "redirection": {},
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": false,
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-01T00:00:00Z"
                },
                {
                  "id": "sbx-null-gpu",
                  "name": "Null GPU",
                  "templateId": "tpl-1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\SandvisorV3\\sbx-null-gpu.vhdx",
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": null,
                  "network": { "mode": "InternetOnly" },
                  "redirection": {},
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": false,
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-01T00:00:00Z"
                }
              ]
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(v3Dir, SandvisorConfigStore.StateFileName), v3Json, ct);

        using (var v3Store = new SandvisorConfigStore(v3Dir))
        {
            SandvisorStateDocument migrated = await v3Store.GetStateAsync(ct);
            Assert.Equal(5, migrated.SchemaVersion);
            Assert.True(File.Exists(Path.Combine(v3Dir, "state.json.bak-v3")));
            Assert.Equal(GpuMode.Disabled, migrated.Settings.DefaultGpuMode);

            Assert.Equal(GpuMode.Disabled, migrated.Sandboxes.Single(s => s.Id == "sbx-default").Gpu.Mode);
            SandboxProfile specific = migrated.Sandboxes.Single(s => s.Id == "sbx-specific");
            Assert.Equal(GpuMode.SpecificDevice, specific.Gpu.Mode);
            Assert.Equal(ExplicitDevice, specific.Gpu.DeviceInterfacePath);
            SandboxProfile mirror = migrated.Sandboxes.Single(s => s.Id == "sbx-mirror");
            Assert.Equal(GpuMode.Default, mirror.Gpu.Mode);
            Assert.Null(mirror.Gpu.DeviceInterfacePath);
            Assert.Equal(GpuMode.Disabled, migrated.Sandboxes.Single(s => s.Id == "sbx-null-gpu").Gpu.Mode);

            // Re-enabling GPU after v4 migration must persist intact across reloads.
            await v3Store.UpdateSandboxAsync("sbx-default", p => p with { Gpu = new GpuSettings(GpuMode.Default) }, ct);
            SandvisorStateDocument reloaded = await v3Store.ReloadAsync(ct);
            Assert.Equal(GpuMode.Default, reloaded.Sandboxes.Single(s => s.Id == "sbx-default").Gpu.Mode);
        }

        // 2. GPUPARAV interface canonicalization preserves prefix casing and uppercases GPUPARAV; rejects non-GPUPARAV paths.
        Assert.Equal(
            @"\\?\PCI#Ven_8086&Dev_E20C#{064092b3-625e-43bf-9eb5-dc845897dd59}\GPUPARAV",
            GpuDiscovery.NormalizeGpuParavInterfacePath(@"\\?\PCI#Ven_8086&Dev_E20C#{064092b3-625e-43bf-9eb5-dc845897dd59}\gpuparav"));
        Assert.Null(GpuDiscovery.NormalizeGpuParavInterfacePath(@"\\?\PCI#VEN_8086&DEV_E20C#{064092b3-625e-43bf-9eb5-dc845897dd59}"));

        // 3. CopyToVm parser accepts 1-string REG_SZ and 2-string REG_MULTI_SZ while rejecting traversal/rooted/invalid targets.
        string[] validMultiSz = [@"Sub\vulkan-1-64.dll", "vulkan-1.dll"];
        string[] escapeMultiSz = ["ok.dll", @"..\escape.dll"];
        Assert.True(GpuDiscovery.TryParseCopyToVmRegistryValue("ControlLib.dll", out string src1, out string dst1));
        Assert.Equal("ControlLib.dll", src1);
        Assert.Equal("ControlLib.dll", dst1);
        Assert.True(GpuDiscovery.TryParseCopyToVmRegistryValue(validMultiSz, out string src2, out string dst2));
        Assert.Equal(@"Sub\vulkan-1-64.dll", src2);
        Assert.Equal("vulkan-1.dll", dst2);
        Assert.False(GpuDiscovery.TryParseCopyToVmRegistryValue(@"..\evil.dll", out _, out _));
        Assert.False(GpuDiscovery.TryParseCopyToVmRegistryValue(@"C:\Windows\System32\evil.dll", out _, out _));
        Assert.False(GpuDiscovery.TryParseCopyToVmRegistryValue(escapeMultiSz, out _, out _));

        // 4. DriverStore file exclusions and diskpart Basic Data partition parser (skipping 16 MB MSR Partition 1).
        Assert.True(GpuDriverCacheManager.IsExcludedDriverStoreFile("libigd12umd64.so"));
        Assert.True(GpuDriverCacheManager.IsExcludedDriverStoreFile("libopencl-clang2.so.14"));
        Assert.True(GpuDriverCacheManager.IsExcludedDriverStoreFile("dxg_on_android.cab"));
        Assert.True(GpuDriverCacheManager.IsExcludedDriverStoreFile("atikmdag_dce.log"));
        Assert.False(GpuDriverCacheManager.IsExcludedDriverStoreFile("igd12umd64.dll"));
        Assert.Equal(nint.Size == 8 ? 140 : 96, DismImageInspector.NativeImageInfoSize);
        Assert.Equal(12, DiskVolumeDiscovery.NativeStorageDeviceNumberSize);
        Assert.True(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 专业版"));
        Assert.True(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 專業版"));
        Assert.True(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 专业工作站版"));
        Assert.True(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 專業工作站版"));
        Assert.False(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 家庭版"));
        Assert.False(BaseImageBuilder.IsEditionSupportedForRail(null, "Windows 11 家用版"));

        // 5. Running GPU-OFF persistent sandbox edited to GPU-ON latches HasPendingHardwareRestart and blocks Hibernate
        //    with distinct localized errors (preventing orphaned .vmrs files).
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);
        string currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-gpu-hib", "GPU Hib Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("GPU Hib Template", baseImage.Id, ct);
        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync("sbx-gpu-hib", "GPU Hib Workspace", template.Id, ct);
        ActiveSandboxSession runningSession = CreateSyntheticRunningSession(
            sandboxId: sandbox.Id,
            name: sandbox.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: sandbox.ActiveVhdxPath,
            network: sandbox.Network,
            borderAccentHex: sandbox.BorderAccentHex,
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: true);
        Orchestrator.RegisterRunningSessionForTesting(runningSession);

        Assert.True(runningSession.CanSaveVmState);
        Assert.False(runningSession.HasPendingHardwareRestart);

        // Editing GPU while running latches HasPendingHardwareRestart and disables CanSaveVmState immediately.
        IpcResponse gpuEditResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: sandbox with { Gpu = new GpuSettings(GpuMode.Default) }),
            ct);
        Assert.True(gpuEditResp.Success, gpuEditResp.ErrorMessage);
        Assert.True(gpuEditResp.RequiresRestart);
        Assert.True(runningSession.HasPendingHardwareRestart);
        Assert.False(runningSession.CanSaveVmState);
        Assert.True(runningSession.ToRunningInfo().HasPendingHardwareRestart);

        IpcResponse saveBlockedResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.SaveSandboxState, SandboxId: sandbox.Id),
            ct);
        Assert.False(saveBlockedResp.Success);
        Assert.Equal(SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStateGpu"), saveBlockedResp.ErrorMessage);

        // Editing CPU on a second GPU-OFF running session blocks Hibernate with PendingRestart error.
        SandboxProfile cpuSandbox = await CreatePersistentSandboxViaPipeAsync("sbx-cpu-hib", "CPU Hib Workspace", template.Id, ct);
        ActiveSandboxSession cpuSession = CreateSyntheticRunningSession(
            sandboxId: cpuSandbox.Id,
            name: cpuSandbox.Name,
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: cpuSandbox.ActiveVhdxPath,
            network: cpuSandbox.Network,
            borderAccentHex: cpuSandbox.BorderAccentHex,
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: true);
        Orchestrator.RegisterRunningSessionForTesting(cpuSession);

        IpcResponse cpuEditResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: cpuSandbox with { Resources = cpuSandbox.Resources with { ProcessorCount = cpuSandbox.Resources.ProcessorCount + 2 } }),
            ct);
        Assert.True(cpuEditResp.Success, cpuEditResp.ErrorMessage);
        Assert.True(cpuSession.HasPendingHardwareRestart);
        Assert.False(cpuSession.CanSaveVmState);

        IpcResponse cpuSaveResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.SaveSandboxState, SandboxId: cpuSandbox.Id),
            ct);
        Assert.False(cpuSaveResp.Success);
        Assert.Equal(SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStatePendingRestart"), cpuSaveResp.ErrorMessage);
    }

    [Fact]
    public async Task GuestControlDirectoryCopyAndFileMappingServiceGuardsEnforceRoute1ProgressAndCancellation()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        // 1. UpdateSettings clamps HomeFileDeliveryMode.MapReadWrite -> Auto (never persisted as default).
        IpcResponse getInitial = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            ct);
        Assert.True(getInitial.Success, getInitial.ErrorMessage);
        Assert.NotNull(getInitial.State);

        IpcResponse updateRwHomeResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: getInitial.State.Settings with { HomeFileDeliveryMode = FileDeliveryMode.MapReadWrite }),
            ct);
        Assert.True(updateRwHomeResp.Success, updateRwHomeResp.ErrorMessage);
        Assert.Equal(FileDeliveryMode.Auto, updateRwHomeResp.State?.Settings.HomeFileDeliveryMode);

        IpcResponse updateRoHomeResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.UpdateSettings,
                Settings: updateRwHomeResp.State!.Settings with { HomeFileDeliveryMode = FileDeliveryMode.MapReadOnly }),
            ct);
        Assert.True(updateRoHomeResp.Success, updateRoHomeResp.ErrorMessage);
        Assert.Equal(FileDeliveryMode.MapReadOnly, updateRoHomeResp.State?.Settings.HomeFileDeliveryMode);

        // 2. UpsertSandbox enforces Route 1 (rejects single-file RW) and HostPathMappingPolicy,
        //    while accepting single-file RO shares.
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-map-01", "Win11 Map Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Map Template", baseImage.Id, ct);

        string safeDir = Path.Combine(TempRoot, "safe-map-targets");
        string safeFile = Path.Combine(safeDir, "script.ps1");
        Directory.CreateDirectory(safeDir);
        await File.WriteAllTextAsync(safeFile, "Write-Host 'hello'", ct);

        var singleFileRwProfile = new SandboxProfile(
            Id: "sbx-file-rw-reject",
            Name: "File RW Reject",
            TemplateId: template.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [new SharedFolderRule("sf-file-rw", safeFile, @"C:\Shared\script.ps1", ReadOnly: false, UseSingleCopy: false, IsFile: true)],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            LastUsedAtUtc: DateTimeOffset.UtcNow);

        IpcResponse rwRejectResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.SaveSandbox, Profile: singleFileRwProfile),
            ct);
        Assert.False(rwRejectResp.Success);
        Assert.Equal(IpcErrorCodes.SingleFileReadWriteUnsupported, rwRejectResp.ErrorCode);

        SandboxProfile singleFileRoProfile = singleFileRwProfile with
        {
            Id = "sbx-file-ro-ok",
            Name = "File RO Allowed",
            SharedFolders = [new SharedFolderRule("sf-file-ro", safeFile, @"C:\Shared\script.ps1", ReadOnly: true, UseSingleCopy: false, IsFile: true)],
        };
        IpcResponse roAcceptResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.SaveSandbox, Profile: singleFileRoProfile),
            ct);
        Assert.True(roAcceptResp.Success, roAcceptResp.ErrorMessage);
        SharedFolderRule persistedRule = Assert.Single(roAcceptResp.Sandbox!.SharedFolders);
        Assert.True(persistedRule.IsFile);
        Assert.True(persistedRule.ReadOnly);

        // CancelLaunchOperation is idempotent when the operation already completed; UnmountSessionShare fails cleanly when absent.
        IpcResponse cancelMissing = await Client.CancelLaunchOperationAsync("op-does-not-exist", ct);
        Assert.True(cancelMissing.Success, cancelMissing.ErrorMessage);

        IpcResponse unmountMissing = await Client.UnmountSessionShareAsync("sbx-file-ro-ok", "share-missing", ct);
        Assert.False(unmountMissing.Success);

        // 3. Real GuestControlServer + GuestControlClient streaming directory copy over authenticated loopback:
        //    nested tree, empty directory preserved, timestamp alignment, copied-in baseline callback, progress, and cancel cleanup.
        byte[] sessionKey = RandomNumberGenerator.GetBytes(HvSocketChannelAuth.SessionKeyBytes);
        var keyStore = new GuestSessionKeyStore(enableVolatileRegistryPersistence: false);
        Assert.True(keyStore.TryInitializeKey(sessionKey));

        await using GuestControlServer guestServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            sessionKeyStore: keyStore);
        guestServer.Start();
        Assert.NotNull(guestServer.LocalListenPort);
        int serverPort = guestServer.LocalListenPort.Value;
        Assert.True(serverPort > 0);

        Guid fakeVmId = Guid.NewGuid();
        var controlClient = new GuestControlClient(
            NullLogger.Instance,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Loopback, serverPort, token).ConfigureAwait(false);
                return tcp.GetStream();
            });
        controlClient.RegisterVmSessionKey(fakeVmId, sessionKey);

        string sourceTree = Path.Combine(TempRoot, "copy-source-tree");
        string nestedDir = Path.Combine(sourceTree, "sub", "nested");
        string emptyDir = Path.Combine(sourceTree, "empty-folder");
        Directory.CreateDirectory(nestedDir);
        Directory.CreateDirectory(emptyDir);

        string fileA = Path.Combine(sourceTree, "alpha.txt");
        string fileB = Path.Combine(nestedDir, "beta.bin");
        byte[] bytesA = "alpha-content-12345"u8.ToArray();
        byte[] bytesB = new byte[4096];
        RandomNumberGenerator.Fill(bytesB);
        DateTime fixedTimestamp = new(2026, 7, 1, 8, 30, 0, DateTimeKind.Utc);
        await File.WriteAllBytesAsync(fileA, bytesA, ct);
        await File.WriteAllBytesAsync(fileB, bytesB, ct);
        File.SetLastWriteTimeUtc(fileA, fixedTimestamp);
        File.SetLastWriteTimeUtc(fileB, fixedTimestamp);

        string guestDestRoot = Path.Combine(TempRoot, "guest-dest", "copy-source-tree");
        var currentCaller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: ProcessTokenHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false);

        List<(int Done, int Total, long Bytes, long TotalBytes)> progressEvents = [];
        List<CopiedInBaselineFile> copiedBaseline = [];

        await controlClient.SendDirectoryAsync(
            fakeVmId,
            sourceTree,
            guestDestRoot,
            "Copy Box",
            currentCaller,
            dataRootPath: DataRoot,
            onProgress: (done, total, bytes, totalBytes) => progressEvents.Add((done, total, bytes, totalBytes)),
            onFileCopied: baseline => copiedBaseline.Add(baseline),
            cancellationToken: ct);

        Assert.True(Directory.Exists(Path.Combine(guestDestRoot, "empty-folder")));
        Assert.Equal(bytesA, await File.ReadAllBytesAsync(Path.Combine(guestDestRoot, "alpha.txt"), ct));
        Assert.Equal(bytesB, await File.ReadAllBytesAsync(Path.Combine(guestDestRoot, "sub", "nested", "beta.bin"), ct));
        Assert.Equal(fixedTimestamp, File.GetLastWriteTimeUtc(Path.Combine(guestDestRoot, "alpha.txt")));
        Assert.Equal(2, copiedBaseline.Count);
        Assert.NotEmpty(progressEvents);
        Assert.Equal(2, progressEvents[^1].Done);
        Assert.Equal(2, progressEvents[^1].Total);

        // Mid-copy cancellation cleans up the partial destination directory via CleanupPartialPath.
        string cancelDestRoot = Path.Combine(TempRoot, "guest-dest", "canceled-copy");
        using var cancelCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => controlClient.SendDirectoryAsync(
            fakeVmId,
            sourceTree,
            cancelDestRoot,
            "Copy Box",
            currentCaller,
            dataRootPath: DataRoot,
            onProgress: (done, _, _, _) =>
            {
                if (done >= 1)
                {
                    cancelCts.Cancel();
                }
            },
            cancellationToken: cancelCts.Token));

        Assert.False(Directory.Exists(cancelDestRoot));
    }

    [Fact]
    public async Task CopyBatchProgressStreamsMultiChunkSingleFileAndHidesOutsideActiveTransfer()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        byte[] sessionKey = RandomNumberGenerator.GetBytes(HvSocketChannelAuth.SessionKeyBytes);
        var keyStore = new GuestSessionKeyStore(enableVolatileRegistryPersistence: false);
        Assert.True(keyStore.TryInitializeKey(sessionKey));

        await using GuestControlServer guestServer = GuestControlServer.CreateForTcpLoopback(
            listenPort: 0,
            sessionKeyStore: keyStore);
        guestServer.Start();
        int serverPort = Assert.NotNull(guestServer.LocalListenPort);

        Guid fakeVmId = Guid.NewGuid();
        var controlClient = new GuestControlClient(
            NullLogger.Instance,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient { NoDelay = true };
                await tcp.ConnectAsync(IPAddress.Loopback, serverPort, token).ConfigureAwait(false);
                return tcp.GetStream();
            });
        controlClient.RegisterVmSessionKey(fakeVmId, sessionKey);

        var hcsComputeManager = new HcsComputeManager();
        using var hcnNetworkManager = new HcnNetworkManager();
        await using var warmStandbyPool = new WarmStandbyPool(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager);
        var runtimeCoordinator = new SandboxRuntimeCoordinator(
            ConfigStore,
            hcsComputeManager,
            hcnNetworkManager,
            VhdxManager,
            warmStandbyPool,
            controlClient,
            NullLogger.Instance);

        string sourceRoot = Path.Combine(TempRoot, "single-file-copy-progress");
        Directory.CreateDirectory(sourceRoot);

        // 2.5 MB file spans 3 x 1 MB FileTransferChunkBytes chunks so real-time chunk callbacks fire mid-transfer.
        const int LargeFileLength = (2 * 1024 * 1024) + (512 * 1024);
        string largeFile = Path.Combine(sourceRoot, "installer.bin");
        byte[] largePayload = new byte[LargeFileLength];
        RandomNumberGenerator.Fill(largePayload);
        await File.WriteAllBytesAsync(largeFile, largePayload, ct);

        const int SecondFileLength = 1280 * 1024;
        string secondFile = Path.Combine(sourceRoot, "archive.bin");
        byte[] secondPayload = new byte[SecondFileLength];
        RandomNumberGenerator.Fill(secondPayload);
        await File.WriteAllBytesAsync(secondFile, secondPayload, ct);

        var caller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: ProcessTokenHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false);

        // 1. Direct SendFileAsync streams real-time chunk-by-chunk progress (0 -> 1 MB -> 2 MB -> 2.5 MB).
        string directDest = Path.Combine(TempRoot, "guest-dest", "direct-installer.bin");
        List<(long Copied, long Total)> singleFileProgress = [];
        await controlClient.SendFileAsync(
            fakeVmId,
            largeFile,
            directDest,
            caller: caller,
            dataRootPath: DataRoot,
            onProgress: (copied, total) => singleFileProgress.Add((copied, total)),
            cancellationToken: ct);

        Assert.Equal(largePayload, await File.ReadAllBytesAsync(directDest, ct));
        Assert.Contains(singleFileProgress, p => p.Copied > 0 && p.Copied < LargeFileLength && p.Total == LargeFileLength);
        Assert.Equal((LargeFileLength, LargeFileLength), singleFileProgress[^1]);
        for (int i = 1; i < singleFileProgress.Count; i++)
        {
            Assert.True(singleFileProgress[i].Copied >= singleFileProgress[i - 1].Copied);
        }

        // 2. Registered TrackedCopyOperation is NOT exposed in GetActiveCopyOperationsForCaller before transfer begins
        //    (no premature 0/0 bar during VM boot), updates accurately mid-batch, and immediately disappears after
        //    DeliverCopyBatchAsync exits (even before CompleteAndUnregisterTrackedCopyOperation runs).
        using var opCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        (string trackingKey, SandboxRuntimeCoordinator.TrackedCopyOperation trackedOp) =
            runtimeCoordinator.RegisterTrackedCopyOperation(
                requestedOperationId: "op-live-batch-1",
                sandboxId: "sbx-copy-test",
                ownerSid: caller.Sid,
                targetName: "2 items",
                cts: opCts);

        try
        {
            // Before transfer starts (simulating VM Preparing): hidden from GetStatus, no bogus 0/0 snapshot.
            Assert.Null(runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false));
            Assert.Null(runtimeCoordinator.CurrentLaunchPhase);

            string batchDest1 = Path.Combine(TempRoot, "guest-dest", "batch-1.bin");
            string batchDest2 = Path.Combine(TempRoot, "guest-dest", "batch-2.bin");
            List<CopiedInBaselineFile> baselines = [];
            CopyProgressInfo? midBatchSnapshot = null;

            await runtimeCoordinator.DeliverCopyBatchAsync(
                runtimeVmId: fakeVmId,
                sandboxDisplayName: "Copy Box",
                looseCopies:
                [
                    new PlannedSingleCopyFile(largeFile, batchDest1),
                    new PlannedSingleCopyFile(secondFile, batchDest2),
                ],
                directoryCopies: [],
                caller: caller,
                callerUserProfilePath: null,
                copiedBaselineFiles: baselines,
                trackedCopyOp: trackedOp,
                onDestinationDelivered: deliveredPath =>
                {
                    if (string.Equals(deliveredPath, batchDest1, StringComparison.OrdinalIgnoreCase))
                    {
                        IReadOnlyList<CopyProgressInfo>? active =
                            runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false);
                        midBatchSnapshot = active is { Count: 1 } ? active[0] : null;
                    }
                },
                cancellationToken: ct);

            // Mid-batch after file 1 of 2: TotalBytes must reflect BOTH files (not jump to 100%).
            Assert.NotNull(midBatchSnapshot);
            Assert.Equal("op-live-batch-1", midBatchSnapshot.OperationId);
            Assert.Equal(1, midBatchSnapshot.FilesCompleted);
            Assert.Equal(2, midBatchSnapshot.TotalFiles);
            Assert.Equal(LargeFileLength, midBatchSnapshot.BytesCopied);
            Assert.Equal(LargeFileLength + SecondFileLength, midBatchSnapshot.TotalBytes);

            // Immediately after DeliverCopyBatchAsync returns (before unregister, simulating post-copy VPN/session work):
            // copy progress MUST no longer be reported as active.
            Assert.Null(runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false));
            Assert.Null(runtimeCoordinator.CurrentLaunchPhase);
            Assert.Equal(2, baselines.Count);

            // Multi-directory batch accumulates files & bytes monotonically across directories instead of resetting.
            string dirA = Path.Combine(sourceRoot, "dir-a");
            string dirB = Path.Combine(sourceRoot, "dir-b");
            Directory.CreateDirectory(dirA);
            Directory.CreateDirectory(dirB);
            byte[] dirBytesA = new byte[8192];
            byte[] dirBytesB = new byte[12288];
            RandomNumberGenerator.Fill(dirBytesA);
            RandomNumberGenerator.Fill(dirBytesB);
            await File.WriteAllBytesAsync(Path.Combine(dirA, "a.bin"), dirBytesA, ct);
            await File.WriteAllBytesAsync(Path.Combine(dirB, "b.bin"), dirBytesB, ct);

            string destDirA = Path.Combine(TempRoot, "guest-dest", "dir-a");
            string destDirB = Path.Combine(TempRoot, "guest-dest", "dir-b");
            CopyProgressInfo? afterFirstDir = null;
            CopyProgressInfo? afterSecondDir = null;
            await runtimeCoordinator.DeliverCopyBatchAsync(
                runtimeVmId: fakeVmId,
                sandboxDisplayName: "Copy Box",
                looseCopies: [],
                directoryCopies:
                [
                    new PlannedDirectoryCopy(dirA, destDirA),
                    new PlannedDirectoryCopy(dirB, destDirB),
                ],
                caller: caller,
                callerUserProfilePath: null,
                copiedBaselineFiles: baselines,
                trackedCopyOp: trackedOp,
                onDestinationDelivered: deliveredPath =>
                {
                    IReadOnlyList<CopyProgressInfo>? active =
                        runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false);
                    if (string.Equals(deliveredPath, destDirA, StringComparison.OrdinalIgnoreCase))
                    {
                        afterFirstDir = active is { Count: 1 } ? active[0] : null;
                    }
                    else if (string.Equals(deliveredPath, destDirB, StringComparison.OrdinalIgnoreCase))
                    {
                        afterSecondDir = active is { Count: 1 } ? active[0] : null;
                    }
                },
                cancellationToken: ct);

            Assert.NotNull(afterFirstDir);
            Assert.NotNull(afterSecondDir);
            Assert.Equal(1, afterFirstDir.FilesCompleted);
            Assert.Equal(dirBytesA.Length, afterFirstDir.BytesCopied);
            Assert.Equal(2, afterSecondDir.FilesCompleted);
            Assert.Equal(2, afterSecondDir.TotalFiles);
            Assert.Equal(dirBytesA.Length + dirBytesB.Length, afterSecondDir.BytesCopied);
            Assert.Equal(dirBytesA.Length + dirBytesB.Length, afterSecondDir.TotalBytes);
            Assert.Null(runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false));
        }
        finally
        {
            runtimeCoordinator.CompleteAndUnregisterTrackedCopyOperation(trackingKey, trackedOp);
        }

        // 3. Cancellation still works during Preparing (before BeginTransfer), while GetActiveCopyOperationsForCaller stays null.
        using var cancelOpCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        (string cancelKey, SandboxRuntimeCoordinator.TrackedCopyOperation cancelOp) =
            runtimeCoordinator.RegisterTrackedCopyOperation(
                requestedOperationId: "op-cancel-preparing",
                sandboxId: "sbx-copy-test",
                ownerSid: caller.Sid,
                targetName: "installer.bin",
                cts: cancelOpCts);
        try
        {
            Assert.Null(runtimeCoordinator.GetActiveCopyOperationsForCaller(caller, isAdmin: false));
            IpcResponse cancelResponse = await runtimeCoordinator.HandleCancelLaunchOperationAsync(
                "req-cancel-1",
                "op-cancel-preparing",
                caller);
            Assert.True(cancelResponse.Success);
            Assert.True(cancelOpCts.IsCancellationRequested);
        }
        finally
        {
            runtimeCoordinator.CompleteAndUnregisterTrackedCopyOperation(cancelKey, cancelOp);
        }
    }

    [Fact]
    public async Task GuestUserProfilePathValidationRebasingAndLoopbackPropagationWorkEndToEnd()
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));
        CancellationToken ct = timeoutCts.Token;

        // 1. Host security validation accepts legitimate standard and ProfSvc-disambiguated profile paths,
        //    and rejects injection, traversal, UNC, ADS, built-in folders, wrong users, and overlong paths.
        Assert.Equal(@"C:\Users\admin", SandboxDeliveryPlanner.TryValidateGuestUserProfilePath(@"C:\Users\admin", "admin"));
        Assert.Equal(@"C:\Users\admin", SandboxDeliveryPlanner.TryValidateGuestUserProfilePath(@"C:\Users\admin\", "admin"));
        Assert.Equal(
            @"C:\Users\admin.DESKTOP-DMN4YNR",
            SandboxDeliveryPlanner.TryValidateGuestUserProfilePath(@"C:\Users\admin.DESKTOP-DMN4YNR", "admin"));
        Assert.Equal(
            @"C:\Users\admin.DESKTOP-DMN4YNR.000",
            SandboxDeliveryPlanner.TryValidateGuestUserProfilePath(@"C:\Users\admin.DESKTOP-DMN4YNR.000", "admin"));
        Assert.Equal(
            @"D:\Users\admin.WORKSTATION_01",
            SandboxDeliveryPlanner.TryValidateGuestUserProfilePath(@"D:\Users\admin.WORKSTATION_01", "admin"));

        string[] rejectedProfilePaths =
        [
            string.Empty,
            "   ",
            @"\\server\Users\admin",
            @"C:\Users\admin\Desktop",
            @"C:\Windows\System32",
            @"C:\Users\Public",
            @"C:\Users\Default",
            @"C:\Users\Default User",
            @"C:\Users\All Users",
            @"C:\Users\desktop.ini",
            @"C:\Users\otheruser",
            @"C:\Users\admin2",
            @"C:\Users\admin.",
            @"C:\Users\admin..DESKTOP",
            @"C:\Users\admin.DESKTOP-1.",
            @"C:\Users\admin.DESKTOP-1 bar",
            "C:\\Users\\admin\" /c calc",
            @"C:\Users\admin:ads",
            "C:\\Users\\admin\r\n",
            @"C:\Users\admin/Desktop",
            @"C:\Users\admin." + new string('A', 260),
        ];
        for (int i = 0; i < rejectedProfilePaths.Length; i++)
        {
            Assert.Null(SandboxDeliveryPlanner.TryValidateGuestUserProfilePath(rejectedProfilePaths[i], "admin"));
        }

        // 2. ResolveGuestDropFolder honors validated disambiguated profile paths and falls back cleanly when invalid.
        Assert.Equal(
            @"C:\Users\admin.DESKTOP-DMN4YNR\Desktop",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("desktop", "admin", @"C:\Users\admin.DESKTOP-DMN4YNR"));
        Assert.Equal(
            @"C:\Users\admin.DESKTOP-DMN4YNR\Downloads",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("downloads", "admin", @"C:\Users\admin.DESKTOP-DMN4YNR"));
        Assert.Equal(
            @"C:\Users\admin\Desktop",
            SandboxDeliveryPlanner.ResolveGuestDropFolder("desktop", "admin", @"C:\Users\otheruser"));

        // 3. RebasePlannedDeliveryAndLaunch updates drop-folder targets and Explorer folder Arguments,
        //    preserves HCS Share objects, enforces strict path boundaries, and never mutates custom .exe CLI args.
        const string OldDrop = @"C:\Users\admin\Desktop";
        const string NewDrop = @"C:\Users\admin.DESKTOP-DMN4YNR\Desktop";

        var originalShare = new HcsPlan9Share("incoming", "Incoming", @"C:\Host\workbuddy2api-hub", SandvisorConstants.Plan9Port, 1);
        List<PlannedShareMount> plannedMounts =
        [
            new PlannedShareMount(
                RuleId: null,
                Share: originalShare,
                GuestMountPoint: $@"{OldDrop}\workbuddy2api-hub",
                ReadOnly: true,
                AddAtRuntime: true,
                IsExtraShare: true),
            new PlannedShareMount(
                RuleId: "sf-1",
                Share: new HcsPlan9Share("sf-1", "Docs", @"C:\Host\Docs", SandvisorConstants.Plan9Port, 1),
                GuestMountPoint: @"C:\Shared\Docs",
                ReadOnly: true,
                AddAtRuntime: true,
                IsExtraShare: false),
            new PlannedShareMount(
                RuleId: "sf-explicit-desktop",
                Share: new HcsPlan9Share("sf-explicit-desktop", "ExplicitWork", @"C:\Host\ExplicitWork", SandvisorConstants.Plan9Port, 1),
                GuestMountPoint: $@"{OldDrop}\ExplicitWork",
                ReadOnly: true,
                AddAtRuntime: true,
                IsExtraShare: false),
        ];
        List<PlannedSingleCopyFile> plannedCopies =
        [
            new PlannedSingleCopyFile(@"C:\Host\a.txt", $@"{OldDrop}\a.txt"),
            new PlannedSingleCopyFile(@"C:\Host\sibling.txt", @"C:\Users\admin\Desktop2\sibling.txt"),
            new PlannedSingleCopyFile(@"C:\Host\explicit.txt", $@"{OldDrop}\PinnedCopy\explicit.txt", HasExplicitGuestPath: true),
        ];
        List<PlannedDirectoryCopy> plannedDirCopies =
        [
            new PlannedDirectoryCopy(@"C:\Host\Proj", $@"{OldDrop}\Proj"),
            new PlannedDirectoryCopy(@"C:\Host\PinnedDir", $@"{OldDrop}\PinnedDir", HasExplicitGuestPath: true),
        ];
        List<PlannedVirtualFileMount> plannedVirtualMounts =
        [
            new PlannedVirtualFileMount(
                ShareId: "vmap-1",
                ShareAccessName: SandboxDeliveryPlanner.AggregatedMappedFilesShareAccessName,
                VirtualFileName: "spec.pdf",
                HostFilePath: @"C:\Host\spec.pdf",
                GuestMountPoint: $@"{OldDrop}\Mapped Files",
                IsProfileRule: false),
            new PlannedVirtualFileMount(
                ShareId: "vmap-2",
                ShareAccessName: "vfile-abc",
                VirtualFileName: "single.pdf",
                HostFilePath: @"C:\Host\single.pdf",
                GuestMountPoint: @"C:\Shared\Mapped\abc",
                IsProfileRule: false),
            new PlannedVirtualFileMount(
                ShareId: "vprof-explicit",
                ShareAccessName: "vprof-1234",
                VirtualFileName: "pinned.pdf",
                HostFilePath: @"C:\Host\pinned.pdf",
                GuestMountPoint: $@"{OldDrop}\PinnedRule",
                IsProfileRule: true),
        ];

        var explorerDescriptor = new GuestLaunchDescriptor(
            ExecutablePath: @"C:\Windows\explorer.exe",
            FilePath: null,
            WorkingDirectory: $@"{OldDrop}\workbuddy2api-hub",
            Arguments: $"\"{OldDrop}\\workbuddy2api-hub\"");

        GuestLaunchDescriptor rebasedExplorer = SandboxDeliveryPlanner.RebasePlannedDeliveryAndLaunch(
            OldDrop,
            NewDrop,
            plannedMounts,
            plannedCopies,
            plannedDirCopies,
            plannedVirtualMounts,
            explorerDescriptor);

        Assert.Equal($@"{NewDrop}\workbuddy2api-hub", plannedMounts[0].GuestMountPoint);
        Assert.Same(originalShare, plannedMounts[0].Share);
        Assert.Equal(@"C:\Shared\Docs", plannedMounts[1].GuestMountPoint);
        Assert.Equal($@"{OldDrop}\ExplicitWork", plannedMounts[2].GuestMountPoint);
        Assert.Equal($@"{NewDrop}\a.txt", plannedCopies[0].GuestDestinationPath);
        Assert.Equal(@"C:\Users\admin\Desktop2\sibling.txt", plannedCopies[1].GuestDestinationPath);
        Assert.Equal($@"{OldDrop}\PinnedCopy\explicit.txt", plannedCopies[2].GuestDestinationPath);
        Assert.Equal($@"{NewDrop}\Proj", plannedDirCopies[0].GuestDestinationRoot);
        Assert.Equal($@"{OldDrop}\PinnedDir", plannedDirCopies[1].GuestDestinationRoot);
        Assert.Equal($@"{NewDrop}\Mapped Files", plannedVirtualMounts[0].GuestMountPoint);
        Assert.Equal(@"C:\Shared\Mapped\abc", plannedVirtualMounts[1].GuestMountPoint);
        Assert.Equal($@"{OldDrop}\PinnedRule", plannedVirtualMounts[2].GuestMountPoint);
        Assert.Equal(@"C:\Windows\explorer.exe", rebasedExplorer.ExecutablePath);
        Assert.Equal($@"{NewDrop}\workbuddy2api-hub", rebasedExplorer.WorkingDirectory);
        Assert.Equal($"\"{NewDrop}\\workbuddy2api-hub\"", rebasedExplorer.Arguments);

        var exeDescriptor = new GuestLaunchDescriptor(
            ExecutablePath: $@"{OldDrop}\tool.exe",
            FilePath: null,
            WorkingDirectory: OldDrop,
            Arguments: $"--config \"{OldDrop}\\custom.ini\"");
        GuestLaunchDescriptor rebasedExe = SandboxDeliveryPlanner.RebasePlannedDeliveryAndLaunch(
            OldDrop,
            NewDrop,
            [],
            [],
            [],
            [],
            exeDescriptor);
        Assert.Equal($@"{NewDrop}\tool.exe", rebasedExe.ExecutablePath);
        Assert.Equal(NewDrop, rebasedExe.WorkingDirectory);
        Assert.Equal(exeDescriptor.Arguments, rebasedExe.Arguments);

        // 4. Real loopback GuestControlClient <-> GuestControlServer propagates GuestUserProfilePath
        //    through PingIdentityAsync and TryEnsureGuestAgentUpToDateAsync (and handles null cleanly).
        var listener = new TcpListener(IPAddress.Loopback, 0);
        await using var server = new GuestControlServer(
            listener,
            ensureUserProfileForPathOverride: null,
            resolveGuestUserProfilePathOverride: () => @"C:\Users\admin.DESKTOP-DMN4YNR");
        server.Start();
        int port = Assert.NotNull(server.LocalListenPort);

        var client = new GuestControlClient(
            logger: null,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
                return tcp.GetStream();
            });

        Guid vmGuid = Guid.NewGuid();
        GuestAgentIdentity identity = await client.PingIdentityAsync(vmGuid, ct);
        Assert.True(identity.Ready);
        Assert.Equal(@"C:\Users\admin.DESKTOP-DMN4YNR", identity.GuestUserProfilePath);

        GuestAgentUpgradeResult upgradeResult = await client.TryEnsureGuestAgentUpToDateAsync(
            vmGuid,
            template: null,
            cancellationToken: ct);
        Assert.Equal(@"C:\Users\admin.DESKTOP-DMN4YNR", upgradeResult.GuestUserProfilePath);

        var legacyListener = new TcpListener(IPAddress.Loopback, 0);
        await using var legacyServer = new GuestControlServer(
            legacyListener,
            ensureUserProfileForPathOverride: null,
            resolveGuestUserProfilePathOverride: () => null);
        legacyServer.Start();
        int legacyPort = Assert.NotNull(legacyServer.LocalListenPort);

        var legacyClient = new GuestControlClient(
            logger: null,
            customStreamConnector: async (_, token) =>
            {
                var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, legacyPort, token).ConfigureAwait(false);
                return tcp.GetStream();
            });
        GuestAgentIdentity legacyIdentity = await legacyClient.PingIdentityAsync(Guid.NewGuid(), ct);
        Assert.True(legacyIdentity.Ready);
        Assert.Null(legacyIdentity.GuestUserProfilePath);
    }

    [Fact]
    public void HcsComputeDocumentUsesReadOnlyCachedForNormalBootAndOmitsCachingModeOnSavedStateRestore()
    {
        var hcs = new HcsComputeManager();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var profile = new SandboxProfile(
            Id: "sbx-hcs-cache",
            Name: "HCS Cache Box",
            TemplateId: "tpl-01",
            LifecycleMode: LifecycleMode.Ephemeral,
            ActiveVhdxPath: Path.Combine(TempRoot, "active.vhdx"),
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Default),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0071E3",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);

        string gpuCachePath = Path.Combine(TempRoot, "gpu-lun1.vhdx");
        string normalJson = hcs.BuildComputeSystemDocument(
            profile: profile,
            vhdxPath: profile.ActiveVhdxPath,
            gpuDriverCacheVhdxPath: gpuCachePath);

        using (JsonDocument doc = JsonDocument.Parse(normalJson))
        {
            JsonElement attachments = doc.RootElement
                .GetProperty("VirtualMachine")
                .GetProperty("Devices")
                .GetProperty("Scsi")
                .GetProperty("0")
                .GetProperty("Attachments");

            Assert.Equal(
                HcsComputeManager.ReadOnlyCachedMode,
                attachments.GetProperty("0").GetProperty("CachingMode").GetString());
            Assert.Equal(
                HcsComputeManager.ReadOnlyCachedMode,
                attachments.GetProperty("1").GetProperty("CachingMode").GetString());
        }

        string savedStatePath = Path.Combine(TempRoot, "active.vmrs");
        string restoreJson = hcs.BuildComputeSystemDocument(
            profile: profile with { LifecycleMode = LifecycleMode.Persistent, SavedStateFilePath = savedStatePath },
            vhdxPath: profile.ActiveVhdxPath,
            gpuDriverCacheVhdxPath: null,
            restoreSaveStatePath: savedStatePath);

        using (JsonDocument doc = JsonDocument.Parse(restoreJson))
        {
            JsonElement lun0 = doc.RootElement
                .GetProperty("VirtualMachine")
                .GetProperty("Devices")
                .GetProperty("Scsi")
                .GetProperty("0")
                .GetProperty("Attachments")
                .GetProperty("0");

            Assert.False(lun0.TryGetProperty("CachingMode", out _));
        }
    }
}
