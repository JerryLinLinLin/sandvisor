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

public sealed class StateMigrationAndOutdatedLifecycleIntegrationTests : ServiceOrchestratorTestBase
{
    [Fact]
    public async Task UpsertSandboxInvalidatesHibernatedVmrsOnHardwareOrNetworkChangeButPreservesOnCosmeticEdit()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync("img-vmrs-edit", "Win11 Vmrs Base", ct);
        SoftwareTemplateRecord template = await CreateTemplateViaPipeAsync("Vmrs Edit Template", baseImage.Id, ct);

        SandboxProfile sandbox = await CreatePersistentSandboxViaPipeAsync("sbx-vmrs-edit", "Hibernated Lab", template.Id, ct);
        string vmrsPath = Path.Combine(Path.GetDirectoryName(sandbox.ActiveVhdxPath)!, "hibernated.vmrs");

        async Task<SandboxProfile> SeedHibernatedStateAsync(SandboxProfile current)
        {
            await File.WriteAllBytesAsync(vmrsPath, [0x56, 0x4D, 0x52, 0x53, 0x01, 0x02], ct);
            SandboxProfile withSavedState = current with { SavedStateFilePath = vmrsPath };
            await ConfigStore.UpsertSandboxAsync(withSavedState, ct);
            return withSavedState;
        }

        // 1. Cosmetic edit (name + accent color) must preserve the hibernated .vmrs file without warning.
        sandbox = await SeedHibernatedStateAsync(sandbox);
        IpcResponse cosmeticResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: sandbox with
                {
                    Name = "Hibernated Lab Renamed",
                    BorderAccentHex = "#10B981",
                    SavedStateFilePath = null,
                }),
            ct);
        Assert.True(cosmeticResp.Success, cosmeticResp.ErrorMessage);
        Assert.NotNull(cosmeticResp.Sandbox);
        Assert.Equal(vmrsPath, cosmeticResp.Sandbox.SavedStateFilePath);
        Assert.True(File.Exists(vmrsPath));
        Assert.Null(cosmeticResp.WarningMessage);
        sandbox = cosmeticResp.Sandbox;

        // 2. CPU, Memory, GPU, and Network edits must each delete the .vmrs file, clear SavedStateFilePath, and warn.
        Func<SandboxProfile, SandboxProfile>[] incompatibleEdits =
        [
            p => p with { Resources = p.Resources with { ProcessorCount = p.Resources.ProcessorCount + 2 } },
            p => p with { Resources = p.Resources with { MemoryLimitMb = p.Resources.MemoryLimitMb + 2048 } },
            p => p with { Gpu = new GpuSettings(GpuMode.Default) },
            p => p with
            {
                Network = new NetworkProfileConfig(
                    NetworkIsolationMode.StandardNat,
                    WhitelistRules:
                    [
                        new NetworkWhitelistRule("wl-1", "Local LAN", "10.0.0.0/24", "TCP", "443"),
                    ]),
            },
        ];

        foreach (Func<SandboxProfile, SandboxProfile> mutate in incompatibleEdits)
        {
            sandbox = await SeedHibernatedStateAsync(sandbox);
            Assert.True(File.Exists(vmrsPath));

            IpcResponse editResp = await Client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.UpsertSandbox,
                    Profile: mutate(sandbox)),
                ct);

            Assert.True(editResp.Success, editResp.ErrorMessage);
            Assert.NotNull(editResp.Sandbox);
            Assert.False(File.Exists(vmrsPath), "Incompatible hardware/network edit must delete stale .vmrs file.");
            Assert.Null(editResp.Sandbox.SavedStateFilePath);
            Assert.False(string.IsNullOrWhiteSpace(editResp.WarningMessage));

            SandboxProfile? persisted = await ConfigStore.GetSandboxAsync(sandbox.Id, ct);
            Assert.NotNull(persisted);
            Assert.Null(persisted.SavedStateFilePath);
            sandbox = editResp.Sandbox;
        }
    }

    [Fact]
    public async Task StateJsonMigrationBackupNullHydrationUnknownEnumAndCorruptRecoveryWorkCleanly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // (a) Legacy schemaVersion: 0 with missing/null nested objects creates state.json.bak-v0,
        //     hydrates safe defaults without NRE, and upgrades atomically to CurrentSchemaVersion.
        string legacyDir = Path.Combine(TempRoot, "state-legacy-v0");
        Directory.CreateDirectory(legacyDir);
        const string LegacyJson = """
            {
              "schemaVersion": 0,
              "settings": {
                "dataRootPath": "",
                "defaultProcessorCount": 0,
                "defaultMemoryLimitMb": 0,
                "templateProcessorCount": 0,
                "templateMemoryLimitMb": 0
              },
              "templates": [
                {
                  "id": "tpl-legacy",
                  "name": "Legacy Template",
                  "description": "",
                  "baseImageId": "img-legacy",
                  "vhdxPath": "C:\\Sandvisor\\tpl-legacy.vhdx",
                  "installedSoftware": null,
                  "isSealedReadOnly": true,
                  "createdAtUtc": "2025-01-01T00:00:00Z",
                  "updatedAtUtc": "2025-01-01T00:00:00Z"
                }
              ],
              "sandboxes": [
                {
                  "id": "sbx-legacy",
                  "name": "Legacy Sandbox",
                  "templateId": "tpl-legacy",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\Sandvisor\\sbx-legacy.vhdx",
                  "savedStateFilePath": null,
                  "resources": null,
                  "gpu": null,
                  "network": null,
                  "redirection": null,
                  "sharedFolders": null,
                  "snapshots": null,
                  "borderAccentHex": "",
                  "pinnedOnHome": true,
                  "createdAtUtc": "2025-01-01T00:00:00Z",
                  "lastUsedAtUtc": "2025-01-01T00:00:00Z"
                }
              ]
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(legacyDir, SandvisorConfigStore.StateFileName), LegacyJson, ct);

        using (var legacyStore = new SandvisorConfigStore(legacyDir))
        {
            SandvisorStateDocument migrated = await legacyStore.GetStateAsync(ct);

            string v0BackupPath = Path.Combine(legacyDir, $"{SandvisorConfigStore.StateFileName}.bak-v0");
            Assert.True(File.Exists(v0BackupPath), "Expected state.json.bak-v0 to be created before forward migration.");
            Assert.Equal(LegacyJson, await File.ReadAllTextAsync(v0BackupPath, ct));

            Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, migrated.SchemaVersion);
            Assert.Equal(Path.GetFullPath(legacyDir), migrated.Settings.DataRootPath);
            Assert.Equal(4, migrated.Settings.DefaultProcessorCount);
            Assert.Equal(4096, migrated.Settings.DefaultMemoryLimitMb);
            Assert.Equal(4, migrated.Settings.TemplateProcessorCount);
            Assert.Equal(4096, migrated.Settings.TemplateMemoryLimitMb);
            Assert.Equal("new", migrated.Settings.HomeTargetMode);
            Assert.Null(migrated.Settings.HomeSelectedSandboxId);
            Assert.NotNull(migrated.BaseImages);
            Assert.Empty(migrated.BaseImages);

            SoftwareTemplateRecord migratedTemplate = Assert.Single(migrated.Templates);
            Assert.NotNull(migratedTemplate.InstalledSoftware);
            Assert.Empty(migratedTemplate.InstalledSoftware);
            Assert.Equal(
                GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion,
                migratedTemplate.TemplateEnvironmentVersion);

            SandboxProfile migratedSandbox = Assert.Single(migrated.Sandboxes);
            Assert.NotNull(migratedSandbox.Resources);
            Assert.NotNull(migratedSandbox.Gpu);
            Assert.NotNull(migratedSandbox.Network);
            Assert.NotNull(migratedSandbox.Redirection);
            Assert.NotNull(migratedSandbox.SharedFolders);
            Assert.NotNull(migratedSandbox.Snapshots);
            Assert.False(string.IsNullOrWhiteSpace(migratedSandbox.BorderAccentHex));

            SandvisorStateDocument persistedReload = await legacyStore.ReloadAsync(ct);
            Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, persistedReload.SchemaVersion);
        }

        // (b) Future unknown enum string values and additive JSON fields deserialize cleanly to default enum values.
        string futureEnumDir = Path.Combine(TempRoot, "state-future-enum");
        Directory.CreateDirectory(futureEnumDir);
        const string FutureEnumJson = """
            {
              "schemaVersion": 2,
              "futureTopLevelFlag": true,
              "settings": {
                "dataRootPath": "C:\\SandvisorFuture",
                "defaultNetworkMode": "QuantumMesh",
                "templateNetworkMode": "QuantumMesh",
                "defaultGpuMode": "NeuralLink",
                "networkMode": "QuantumMesh"
              },
              "baseImages": [],
              "templates": [],
              "sandboxes": [
                {
                  "id": "sbx-future",
                  "name": "Future Sandbox",
                  "templateId": "tpl-future",
                  "lifecycleMode": "Immortal",
                  "activeVhdxPath": "C:\\SandvisorFuture\\sbx-future.vhdx",
                  "savedStateFilePath": null,
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "QuantumGpu" },
                  "network": { "mode": "QuantumMesh" },
                  "redirection": { "clipboard": "Telepathy" },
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
        await File.WriteAllTextAsync(Path.Combine(futureEnumDir, SandvisorConfigStore.StateFileName), FutureEnumJson, ct);

        using (var futureEnumStore = new SandvisorConfigStore(futureEnumDir))
        {
            SandvisorStateDocument loaded = await futureEnumStore.GetStateAsync(ct);
            Assert.Equal(default(NetworkIsolationMode), loaded.Settings.DefaultNetworkMode);
            Assert.Equal(default(NetworkIsolationMode), loaded.Settings.TemplateNetworkMode);
            Assert.Equal(default(GpuMode), loaded.Settings.DefaultGpuMode);
            Assert.Equal("new", loaded.Settings.HomeTargetMode);
            Assert.Null(loaded.Settings.HomeSelectedSandboxId);

            SandboxProfile loadedSandbox = Assert.Single(loaded.Sandboxes);
            Assert.Equal(default(LifecycleMode), loadedSandbox.LifecycleMode);
            Assert.Equal(default(GpuMode), loadedSandbox.Gpu.Mode);
            Assert.Equal(default(NetworkIsolationMode), loadedSandbox.Network.Mode);
            Assert.Equal(default(ClipboardMode), loadedSandbox.Redirection.Clipboard);
        }

        // (c) Corrupt JSON creates a timestamped state.json.bak-* backup and recovers cleanly.
        string corruptDir = Path.Combine(TempRoot, "state-corrupt");
        Directory.CreateDirectory(corruptDir);
        const string CorruptJson = "{ \"schemaVersion\": 1, \"settings\": [CORRUPT_JSON!!!";
        await File.WriteAllTextAsync(Path.Combine(corruptDir, SandvisorConfigStore.StateFileName), CorruptJson, ct);

        using (var corruptStore = new SandvisorConfigStore(corruptDir))
        {
            SandvisorStateDocument recovered = await corruptStore.GetStateAsync(ct);
            Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, recovered.SchemaVersion);
            Assert.Equal(Path.GetFullPath(corruptDir), recovered.Settings.DataRootPath);
            Assert.Empty(recovered.Sandboxes);

            string[] backups = Directory.GetFiles(corruptDir, $"{SandvisorConfigStore.StateFileName}.bak-*");
            string corruptBackupPath = Assert.Single(backups);
            Assert.Equal(CorruptJson, await File.ReadAllTextAsync(corruptBackupPath, ct));

            SandvisorStateDocument reloaded = await corruptStore.ReloadAsync(ct);
            Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, reloaded.SchemaVersion);
            Assert.Single(Directory.GetFiles(corruptDir, $"{SandvisorConfigStore.StateFileName}.bak-*"));
        }

        // (d) HomeTargetMode and HomeSelectedSandboxId persist and normalize cleanly across reloads,
        //     with HomeSelectedSandboxId isolated strictly inside per-user UserSettings (null on machine Settings).
        string homeTargetDir = Path.Combine(TempRoot, "state-home-target");
        Directory.CreateDirectory(homeTargetDir);
        const string TestHomeUserSid = "S-1-5-21-1000000001-2000000002-3000000003-1055";
        using (var homeStore = new SandvisorConfigStore(homeTargetDir))
        {
            SandvisorGlobalSettings initial = await homeStore.GetSettingsAsync(ct);
            Assert.Equal("new", initial.HomeTargetMode);
            Assert.Null(initial.HomeSelectedSandboxId);

            _ = await homeStore.UpdateAdminSettingsAsync(
                TestHomeUserSid,
                initial with
                {
                    HomeTargetMode = "EXISTING",
                    HomeSelectedSandboxId = "  sbx-home-selected  ",
                },
                ct);

            SandvisorStateDocument reloadedExisting = await homeStore.ReloadAsync(ct);
            Assert.Equal("existing", reloadedExisting.Settings.HomeTargetMode);
            Assert.Null(reloadedExisting.Settings.HomeSelectedSandboxId);
            Assert.Equal("sbx-home-selected", reloadedExisting.GetEffectiveSettingsForUser(TestHomeUserSid).HomeSelectedSandboxId);

            _ = await homeStore.UpdateAdminSettingsAsync(
                TestHomeUserSid,
                reloadedExisting.Settings with
                {
                    HomeTargetMode = "invalid-mode",
                    HomeSelectedSandboxId = "   ",
                },
                ct);

            SandvisorStateDocument reloadedNormalized = await homeStore.ReloadAsync(ct);
            Assert.Equal("new", reloadedNormalized.Settings.HomeTargetMode);
            Assert.Null(reloadedNormalized.Settings.HomeSelectedSandboxId);
            Assert.Null(reloadedNormalized.GetEffectiveSettingsForUser(TestHomeUserSid).HomeSelectedSandboxId);
            Assert.True(reloadedNormalized.Settings.ModernContextMenuInstalled);
        }

        // (e) Pre-PR-B state.json with classicContextMenuInstalled: true and modernContextMenuInstalled: false
        //     promotes ModernContextMenuInstalled to true and persists the migrated state cleanly; explicit opt-out
        //     (classic: false, modern: false) stays false.
        string classicUpgradeDir = Path.Combine(TempRoot, "state-classic-menu-upgrade");
        Directory.CreateDirectory(classicUpgradeDir);
        const string ClassicEnabledJson = """
            {
              "schemaVersion": 3,
              "settings": {
                "dataRootPath": "C:\\SandvisorClassicUpgrade",
                "classicContextMenuInstalled": true,
                "modernContextMenuInstalled": false
              },
              "baseImages": [],
              "templates": [],
              "sandboxes": []
            }
            """;
        string classicUpgradePath = Path.Combine(classicUpgradeDir, SandvisorConfigStore.StateFileName);
        await File.WriteAllTextAsync(classicUpgradePath, ClassicEnabledJson, ct);

        using (var classicUpgradeStore = new SandvisorConfigStore(classicUpgradeDir))
        {
            SandvisorStateDocument promoted = await classicUpgradeStore.GetStateAsync(ct);
            Assert.True(promoted.Settings.ModernContextMenuInstalled);

            string persistedJson = await File.ReadAllTextAsync(classicUpgradePath, ct);
            Assert.DoesNotContain("classicContextMenuInstalled", persistedJson, StringComparison.OrdinalIgnoreCase);

            // Disabling after migration must stick across reloads.
            await classicUpgradeStore.SaveStateAsync(
                promoted with { Settings = promoted.Settings with { ModernContextMenuInstalled = false } },
                ct);
            SandvisorStateDocument afterDisable = await classicUpgradeStore.ReloadAsync(ct);
            Assert.False(afterDisable.Settings.ModernContextMenuInstalled);
        }

        string classicOptOutDir = Path.Combine(TempRoot, "state-classic-menu-optout");
        Directory.CreateDirectory(classicOptOutDir);
        const string ClassicDisabledJson = """
            {
              "schemaVersion": 3,
              "settings": {
                "dataRootPath": "C:\\SandvisorClassicOptOut",
                "classicContextMenuInstalled": false,
                "modernContextMenuInstalled": false
              },
              "baseImages": [],
              "templates": [],
              "sandboxes": []
            }
            """;
        await File.WriteAllTextAsync(
            Path.Combine(classicOptOutDir, SandvisorConfigStore.StateFileName),
            ClassicDisabledJson,
            ct);

        using (var classicOptOutStore = new SandvisorConfigStore(classicOptOutDir))
        {
            SandvisorStateDocument optOut = await classicOptOutStore.GetStateAsync(ct);
            Assert.False(optOut.Settings.ModernContextMenuInstalled);
        }
    }

    [Fact]
    public async Task ConfigStoreMigratesLegacyV1StateToV2AndMarksLegacyBaseImagesOutdated()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string legacyDir = Path.Combine(TempRoot, "state-legacy-v1-to-v2");
        Directory.CreateDirectory(legacyDir);

        const string LegacyV1Json = """
            {
              "schemaVersion": 1,
              "settings": {
                "dataRootPath": "C:\\LegacySandvisor",
                "defaultTemplateId": "tpl-legacy-v1"
              },
              "baseImages": [
                {
                  "id": "base-legacy-v1",
                  "name": "Windows 11 Pro (Legacy v1)",
                  "editionName": "Windows 11 Pro",
                  "vhdxPath": "C:\\LegacySandvisor\\base-images\\base-legacy-v1.vhdx",
                  "virtualSizeBytes": 16777216,
                  "fileSizeBytes": 4194304,
                  "guestUsername": "admin",
                  "protectedPasswordBase64": "",
                  "createdAtUtc": "2026-01-01T00:00:00Z",
                  "guestAgentExecutablePath": "C:\\ProgramData\\Microsoft\\Windows\\SvcHost\\wintasksvc-abcd.exe",
                  "guestAgentServiceName": "WinTaskMonabcd"
                }
              ],
              "templates": [
                {
                  "id": "tpl-legacy-v1",
                  "name": "Legacy v1 Template",
                  "description": "Derived from legacy v1 base image",
                  "baseImageId": "base-legacy-v1",
                  "vhdxPath": "C:\\LegacySandvisor\\templates\\tpl-legacy-v1.vhdx",
                  "installedSoftware": [],
                  "isSealedReadOnly": true,
                  "createdAtUtc": "2026-01-02T00:00:00Z",
                  "updatedAtUtc": "2026-01-02T00:00:00Z"
                }
              ],
              "sandboxes": [
                {
                  "id": "sbx-legacy-v1",
                  "name": "Legacy v1 Sandbox",
                  "templateId": "tpl-legacy-v1",
                  "lifecycleMode": "Persistent",
                  "activeVhdxPath": "C:\\LegacySandvisor\\sandboxes\\sbx-legacy-v1\\active.vhdx",
                  "savedStateFilePath": null,
                  "resources": { "processorCount": 4, "memoryLimitMb": 4096 },
                  "gpu": { "mode": "Disabled" },
                  "network": { "mode": "AirGapped" },
                  "redirection": { "clipboard": "Disabled" },
                  "sharedFolders": [],
                  "snapshots": [],
                  "borderAccentHex": "#0066CC",
                  "pinnedOnHome": true,
                  "createdAtUtc": "2026-01-03T00:00:00Z",
                  "lastUsedAtUtc": "2026-01-03T00:00:00Z"
                }
              ]
            }
            """;

        string stateFilePath = Path.Combine(legacyDir, SandvisorConfigStore.StateFileName);
        await File.WriteAllTextAsync(stateFilePath, LegacyV1Json, ct);

        using var store = new SandvisorConfigStore(legacyDir);
        SandvisorStateDocument migrated = await store.GetStateAsync(ct);

        string v1BackupPath = Path.Combine(legacyDir, $"{SandvisorConfigStore.StateFileName}.bak-v1");
        Assert.True(File.Exists(v1BackupPath), "Expected state.json.bak-v1 backup before v1 -> v2 migration.");
        Assert.Equal(LegacyV1Json, await File.ReadAllTextAsync(v1BackupPath, ct));

        Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, migrated.SchemaVersion);

        BaseImageRecord legacyBase = Assert.Single(migrated.BaseImages);
        Assert.Equal(GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion, legacyBase.GuestEnvironmentVersion);
        Assert.True(GuestEnvironmentCompatibility.IsBaseImageOutdated(legacyBase));

        SoftwareTemplateRecord legacyTemplate = Assert.Single(migrated.Templates);
        Assert.Equal(GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion, legacyTemplate.TemplateEnvironmentVersion);
        Assert.True(GuestEnvironmentCompatibility.IsTemplateOutdated(migrated, legacyTemplate));

        SandboxProfile legacySandbox = Assert.Single(migrated.Sandboxes);
        Assert.True(GuestEnvironmentCompatibility.IsSandboxOutdated(migrated, legacySandbox));

        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(migrated));
        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleTemplate(migrated));
        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(migrated));
        Assert.False(GuestEnvironmentCompatibility.HasOutdatedTemplatesWithoutCompatible(migrated));

        SandvisorStateDocument reloaded = await store.ReloadAsync(ct);
        Assert.Equal(SandvisorConfigStore.CurrentSchemaVersion, reloaded.SchemaVersion);
        Assert.Equal(
            GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion,
            Assert.Single(reloaded.BaseImages).GuestEnvironmentVersion);
        Assert.Equal(
            GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion,
            Assert.Single(reloaded.Templates).TemplateEnvironmentVersion);
    }

    [Fact]
    public async Task ServiceRejectsMutatingAndLaunchCommandsOnOutdatedResourcesAndCascadeDeletesOutdatedChains()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        // 1. Seed an outdated v1 chain: BaseImage v1 -> (Template A sealed -> Sandbox A + Snapshot A + Telemetry,
        //    Template B draft -> Sandbox B + Telemetry) AND a compatible v2 chain (BaseImage v2 -> Template v2 -> Sandbox v2).
        BaseImageRecord outdatedBase = await SeedBaseImageAsync(
            "base-outdated-v1",
            "Legacy Win11 v1 Base",
            ct,
            guestEnvironmentVersion: GuestEnvironmentCompatibility.LegacyBaseImageFormatVersion);

        string outdatedTplAVhdx = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-outdated-a.vhdx");
        VhdxManager.CreateDifferencingVhdx(outdatedTplAVhdx, outdatedBase.VhdxPath);
        VhdxManager.SetReadOnlyLock(outdatedTplAVhdx, readOnly: true);
        string outdatedTplAVmgs = Path.ChangeExtension(outdatedTplAVhdx, ".vmgs");
        await File.WriteAllBytesAsync(outdatedTplAVmgs, [0x01, 0x02], ct);

        var outdatedTplA = new SoftwareTemplateRecord(
            Id: "tpl-outdated-a",
            Name: "Outdated Sealed Template A",
            Description: "Legacy sealed template",
            BaseImageId: outdatedBase.Id,
            VhdxPath: outdatedTplAVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await ConfigStore.UpsertTemplateAsync(outdatedTplA, ct);

        string outdatedTplBVhdx = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-outdated-b.vhdx");
        VhdxManager.CreateDifferencingVhdx(outdatedTplBVhdx, outdatedBase.VhdxPath);
        VhdxManager.SetReadOnlyLock(outdatedTplBVhdx, readOnly: false);
        string outdatedTplBVmgs = Path.ChangeExtension(outdatedTplBVhdx, ".vmgs");
        await File.WriteAllBytesAsync(outdatedTplBVmgs, [0x03, 0x04], ct);

        var outdatedTplB = new SoftwareTemplateRecord(
            Id: "tpl-outdated-b",
            Name: "Outdated Draft Template B",
            Description: "Legacy unsealed template",
            BaseImageId: outdatedBase.Id,
            VhdxPath: outdatedTplBVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await ConfigStore.UpsertTemplateAsync(outdatedTplB, ct);

        string outdatedSbxADir = Path.Combine(ConfigStore.SandboxesDirectory, "sbx-outdated-a");
        string outdatedSbxAVhdx = Path.Combine(outdatedSbxADir, "active.vhdx");
        VhdxManager.CreateDifferencingVhdx(outdatedSbxAVhdx, outdatedTplAVhdx);
        string outdatedSnapAVhdx = Path.Combine(ConfigStore.SnapshotsDirectory, "sbx-outdated-a", "snap-outdated-a.vhdx");
        VhdxManager.CreateSnapshot(outdatedSbxAVhdx, outdatedSnapAVhdx, outdatedSbxAVhdx);
        string outdatedSbxAVmgs = Path.ChangeExtension(outdatedSbxAVhdx, ".vmgs");
        string outdatedSbxAVmrs = Path.Combine(outdatedSbxADir, "saved.vmrs");
        await File.WriteAllBytesAsync(outdatedSbxAVmgs, [0x05, 0x06], ct);
        await File.WriteAllBytesAsync(outdatedSbxAVmrs, [0x07, 0x08], ct);

        var outdatedSnapA = new SnapshotRecord(
            Id: "snap-outdated-a",
            Name: "Legacy Snapshot A",
            FrozenVhdxPath: outdatedSnapAVhdx,
            CreatedAtUtc: now);

        var outdatedSandboxA = new SandboxProfile(
            Id: "sbx-outdated-a",
            Name: "Outdated Sandbox A",
            TemplateId: outdatedTplA.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: outdatedSbxAVhdx,
            SavedStateFilePath: outdatedSbxAVmrs,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [outdatedSnapA],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);
        await ConfigStore.UpsertSandboxAsync(outdatedSandboxA, ct);

        string outdatedSbxBVhdx = Path.Combine(ConfigStore.SandboxesDirectory, "sbx-outdated-b", "active.vhdx");
        VhdxManager.CreateDifferencingVhdx(outdatedSbxBVhdx, outdatedTplBVhdx);
        var outdatedSandboxB = new SandboxProfile(
            Id: "sbx-outdated-b",
            Name: "Outdated Sandbox B",
            TemplateId: outdatedTplB.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: outdatedSbxBVhdx,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);
        await ConfigStore.UpsertSandboxAsync(outdatedSandboxB, ct);

        // Seed real SQLite telemetry databases for both outdated sandboxes.
        Orchestrator.TelemetryCoordinator.MergeGuestBatch(
            outdatedSandboxA.Id,
            outdatedSandboxA.Name,
            new GuestTelemetryBatch(
                LastSequence: 1,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 709_001,
                        ParentProcessId: 701_001,
                        ImageName: "legacy-sample.exe",
                        ImagePath: @"C:\Users\Public\Desktop\legacy-sample.exe",
                        CommandLine: "\"C:\\Users\\Public\\Desktop\\legacy-sample.exe\"",
                        StartedAtUtc: now.AddMinutes(-2),
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files: [],
                Registry: [],
                Network: []));

        Orchestrator.TelemetryCoordinator.MergeGuestBatch(
            outdatedSandboxB.Id,
            outdatedSandboxB.Name,
            new GuestTelemetryBatch(
                LastSequence: 1,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 709_002,
                        ParentProcessId: 701_001,
                        ImageName: "legacy-b.exe",
                        ImagePath: @"C:\Users\Public\Desktop\legacy-b.exe",
                        CommandLine: null,
                        StartedAtUtc: now.AddMinutes(-1),
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files: [],
                Registry: [],
                Network: []));

        string outdatedDbPathA = SandboxTelemetryDatabase.GetDatabasePath(ConfigStore.DataRootPath, outdatedSandboxA.Id);
        string outdatedDbPathB = SandboxTelemetryDatabase.GetDatabasePath(ConfigStore.DataRootPath, outdatedSandboxB.Id);
        Assert.True(File.Exists(outdatedDbPathA));
        Assert.True(File.Exists(outdatedDbPathB));

        // Seed compatible v2 chain via Named Pipe.
        BaseImageRecord compatBase = await SeedBaseImageAsync(
            "base-compat-v2",
            "Compatible Win11 v2 Base",
            ct,
            guestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        SoftwareTemplateRecord compatTpl = await CreateTemplateViaPipeAsync("Compatible v2 Template", compatBase.Id, ct);
        SandboxProfile compatSandbox = await CreatePersistentSandboxViaPipeAsync("sbx-compat-v2", "Compatible v2 Sandbox", compatTpl.Id, ct);

        // Point DefaultTemplateId at the outdated template to verify WarmStandbyPool skips it.
        SandvisorGlobalSettings currentSettings = await ConfigStore.GetSettingsAsync(ct);
        await ConfigStore.UpdateSettingsAsync(currentSettings with { DefaultTemplateId = outdatedTplA.Id }, ct);

        // 2. Service rejects all mutating and launch commands targeting outdated resources.
        IpcResponse createFromOutdatedBase = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateTemplate,
                CreateTemplate: new CreateTemplateRequest("Blocked Draft", "Should fail", outdatedBase.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(createFromOutdatedBase.Success);
        Assert.Contains("no longer supported", createFromOutdatedBase.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse cloneOutdatedTpl = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CloneTemplate,
                TemplateId: outdatedTplA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(cloneOutdatedTpl.Success);
        Assert.Contains("outdated", cloneOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse sealOutdatedTpl = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.SealTemplate,
                TemplateId: outdatedTplB.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(sealOutdatedTpl.Success);
        Assert.Contains("outdated", sealOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse maintOutdatedTpl = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StartTemplateMaintenance,
                TemplateId: outdatedTplA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(maintOutdatedTpl.Success);
        Assert.Contains("outdated", maintOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse editOutdatedSbx = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: outdatedSandboxA with { Name = "Attempted Rename" },
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(editOutdatedSbx.Success);
        Assert.Contains("outdated", editOutdatedSbx.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse createFromOutdatedTpl = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: outdatedSandboxA with { Id = "sbx-new-from-outdated", ActiveVhdxPath = string.Empty, Snapshots = [] },
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(createFromOutdatedTpl.Success);
        Assert.Contains("outdated", createFromOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse launchOutdatedSbx = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Persistent,
                    SandboxId: outdatedSandboxA.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(launchOutdatedSbx.Success);
        Assert.Contains("outdated", launchOutdatedSbx.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse launchOutdatedTpl = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Ephemeral,
                    TemplateId: outdatedTplA.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(launchOutdatedTpl.Success);
        Assert.Contains("outdated", launchOutdatedTpl.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse saveStateOutdated = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.SaveSandboxState,
                SandboxId: outdatedSandboxA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(saveStateOutdated.Success);
        Assert.Contains("outdated", saveStateOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse createSnapOutdated = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CreateSnapshot,
                SandboxId: outdatedSandboxA.Id,
                Name: "Blocked Snapshot",
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(createSnapOutdated.Success);
        Assert.Contains("outdated", createSnapOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse rollbackSnapOutdated = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.RollbackSnapshot,
                SandboxId: outdatedSandboxA.Id,
                SnapshotId: outdatedSnapA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(rollbackSnapOutdated.Success);
        Assert.Contains("outdated", rollbackSnapOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse deleteSnapOutdated = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteSnapshot,
                SandboxId: outdatedSandboxA.Id,
                SnapshotId: outdatedSnapA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(deleteSnapOutdated.Success);
        Assert.Contains("outdated", deleteSnapOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse compactOutdated = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CompactSandboxDisk,
                SandboxId: outdatedSandboxA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(compactOutdated.Success);
        Assert.Contains("outdated", compactOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse updateNetOutdated = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateNetworkAcl,
                UpdateNetworkAcl: new UpdateNetworkAclRequest(
                    outdatedSandboxA.Id,
                    new NetworkProfileConfig(NetworkIsolationMode.InternetOnly)),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(updateNetOutdated.Success);
        Assert.Contains("outdated", updateNetOutdated.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 3. WarmStandbyPool skips outdated DefaultTemplateId and picks the compatible v2 sealed template,
        //    and returns (null, null) when no compatible sealed template exists.
        SandvisorStateDocument mixedState = await ConfigStore.GetStateAsync(ct);
        (SoftwareTemplateRecord? resolvedTpl, BaseImageRecord? resolvedBase) =
            WarmStandbyPool.ResolveDefaultStandbyTarget(mixedState);
        Assert.NotNull(resolvedTpl);
        Assert.NotNull(resolvedBase);
        Assert.Equal(compatTpl.Id, resolvedTpl.Id);
        Assert.Equal(compatBase.Id, resolvedBase.Id);

        SandvisorStateDocument outdatedOnlyState = mixedState with
        {
            BaseImages = [outdatedBase],
            Templates = [outdatedTplA, outdatedTplB],
            Sandboxes = [outdatedSandboxA, outdatedSandboxB],
        };
        (SoftwareTemplateRecord? noneTpl, BaseImageRecord? noneBase) =
            WarmStandbyPool.ResolveDefaultStandbyTarget(outdatedOnlyState);
        Assert.Null(noneTpl);
        Assert.Null(noneBase);

        // 4. Read-only Behavior Inspector telemetry summary STILL succeeds on the outdated sandbox.
        IpcResponse summaryResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetSandboxTelemetrySummary,
                SandboxId: outdatedSandboxA.Id),
            ct);
        Assert.True(summaryResp.Success, summaryResp.ErrorMessage);
        Assert.NotNull(summaryResp.TelemetrySummary);
        Assert.Equal(1, summaryResp.TelemetrySummary.ProcessCount);

        // 5. Cascade delete MUST reject while a dependent outdated sandbox is running.
        ActiveSandboxSession runningOutdatedSession = CreateSyntheticRunningSession(
            sandboxId: outdatedSandboxA.Id,
            name: outdatedSandboxA.Name,
            templateId: outdatedTplA.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: outdatedSandboxA.ActiveVhdxPath,
            network: outdatedSandboxA.Network,
            borderAccentHex: outdatedSandboxA.BorderAccentHex,
            ownerSid: PipeSecurityHelper.GetCurrentUserSid(),
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false);
        Orchestrator.RegisterRunningSessionForTesting(runningOutdatedSession);

        IpcResponse blockedCascadeTpl = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteTemplate,
                TemplateId: outdatedTplA.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(blockedCascadeTpl.Success);
        Assert.Contains(outdatedSandboxA.Name, blockedCascadeTpl.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        IpcResponse blockedCascadeBase = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteBaseImage,
                BaseImageId: outdatedBase.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(blockedCascadeBase.Success);
        Assert.Contains(outdatedSandboxA.Name, blockedCascadeBase.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        Assert.True(File.Exists(outdatedTplAVhdx));
        Assert.True(File.Exists(outdatedSbxAVhdx));

        IpcResponse stopRunningOutdated = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StopSandbox,
                SandboxId: outdatedSandboxA.Id),
            ct);
        Assert.True(stopRunningOutdated.Success, stopRunningOutdated.ErrorMessage);

        // 6. One-click Cascade Delete on outdated Template A removes Template A + dependent Sandbox A
        //    (disks, snapshots, saved state, telemetry DB, state) while leaving Template B, Base v1, and v2 chain intact.
        IpcResponse cascadeDeleteTplA = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteTemplate,
                TemplateId: outdatedTplA.Id),
            ct);
        Assert.True(cascadeDeleteTplA.Success, cascadeDeleteTplA.ErrorMessage);
        Assert.NotNull(cascadeDeleteTplA.State);

        Assert.DoesNotContain(cascadeDeleteTplA.State.Templates, t => t.Id == outdatedTplA.Id);
        Assert.DoesNotContain(cascadeDeleteTplA.State.Sandboxes, s => s.Id == outdatedSandboxA.Id);
        Assert.False(File.Exists(outdatedTplAVhdx));
        Assert.False(File.Exists(outdatedTplAVmgs));
        Assert.False(File.Exists(outdatedSbxAVhdx));
        Assert.False(File.Exists(outdatedSbxAVmgs));
        Assert.False(File.Exists(outdatedSbxAVmrs));
        Assert.False(File.Exists(outdatedSnapAVhdx));
        Assert.False(File.Exists(outdatedDbPathA));

        Assert.Contains(cascadeDeleteTplA.State.BaseImages, b => b.Id == outdatedBase.Id);
        Assert.Contains(cascadeDeleteTplA.State.Templates, t => t.Id == outdatedTplB.Id);
        Assert.Contains(cascadeDeleteTplA.State.Sandboxes, s => s.Id == outdatedSandboxB.Id);
        Assert.Contains(cascadeDeleteTplA.State.BaseImages, b => b.Id == compatBase.Id);
        Assert.Contains(cascadeDeleteTplA.State.Templates, t => t.Id == compatTpl.Id);
        Assert.Contains(cascadeDeleteTplA.State.Sandboxes, s => s.Id == compatSandbox.Id);

        // 7. One-click Cascade Delete on outdated BaseImage removes remaining outdated Template B + Sandbox B + BaseImage,
        //    while preserving the entire compatible v2 chain untouched.
        IpcResponse cascadeDeleteBase = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteBaseImage,
                BaseImageId: outdatedBase.Id),
            ct);
        Assert.True(cascadeDeleteBase.Success, cascadeDeleteBase.ErrorMessage);
        Assert.NotNull(cascadeDeleteBase.State);

        Assert.DoesNotContain(cascadeDeleteBase.State.BaseImages, b => b.Id == outdatedBase.Id);
        Assert.DoesNotContain(cascadeDeleteBase.State.Templates, t => t.Id == outdatedTplB.Id);
        Assert.DoesNotContain(cascadeDeleteBase.State.Sandboxes, s => s.Id == outdatedSandboxB.Id);
        Assert.False(File.Exists(outdatedBase.VhdxPath));
        Assert.False(File.Exists(outdatedTplBVhdx));
        Assert.False(File.Exists(outdatedTplBVmgs));
        Assert.False(File.Exists(outdatedSbxBVhdx));
        Assert.False(File.Exists(outdatedDbPathB));

        Assert.Single(cascadeDeleteBase.State.BaseImages, b => b.Id == compatBase.Id);
        Assert.Single(cascadeDeleteBase.State.Templates, t => t.Id == compatTpl.Id);
        Assert.Single(cascadeDeleteBase.State.Sandboxes, s => s.Id == compatSandbox.Id);
        Assert.True(File.Exists(compatBase.VhdxPath));
        Assert.True(File.Exists(compatTpl.VhdxPath));
        Assert.True(File.Exists(compatSandbox.ActiveVhdxPath));
    }

    [Fact]
    public async Task TemplateOnlyOutdatedLifecycleAllowsNewTemplateOnCompatibleBaseAndCascadeDeletesOutdatedTemplate()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;

        // 1. Seed a compatible pure v2 BaseImage + outdated v1 templates (sealed + draft) + derived sandbox on that v2 base.
        BaseImageRecord compatBase = await SeedBaseImageAsync(
            "base-pure-v2-reusable",
            "Windows 11 Pro Pure v2 Base",
            ct,
            guestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        string outdatedSealedVhdx = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-v1-on-v2-sealed.vhdx");
        VhdxManager.CreateDifferencingVhdx(outdatedSealedVhdx, compatBase.VhdxPath);
        VhdxManager.SetReadOnlyLock(outdatedSealedVhdx, readOnly: true);
        string outdatedSealedVmgs = Path.ChangeExtension(outdatedSealedVhdx, ".vmgs");
        await File.WriteAllBytesAsync(outdatedSealedVmgs, [0x11, 0x22], ct);

        var outdatedSealedTpl = new SoftwareTemplateRecord(
            Id: "tpl-v1-on-v2-sealed",
            Name: "Outdated v1 Sealed Template",
            Description: "Template requiring guest-layer recreation while base image stays valid",
            BaseImageId: compatBase.Id,
            VhdxPath: outdatedSealedVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await ConfigStore.UpsertTemplateAsync(outdatedSealedTpl, ct);

        string outdatedDraftVhdx = Path.Combine(ConfigStore.TemplatesDirectory, "tpl-v1-on-v2-draft.vhdx");
        VhdxManager.CreateDifferencingVhdx(outdatedDraftVhdx, compatBase.VhdxPath);
        VhdxManager.SetReadOnlyLock(outdatedDraftVhdx, readOnly: false);

        var outdatedDraftTpl = new SoftwareTemplateRecord(
            Id: "tpl-v1-on-v2-draft",
            Name: "Outdated v1 Draft Template",
            Description: "Draft template with legacy template environment version",
            BaseImageId: compatBase.Id,
            VhdxPath: outdatedDraftVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: false,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.LegacyTemplateEnvironmentVersion);
        await ConfigStore.UpsertTemplateAsync(outdatedDraftTpl, ct);

        string derivedSbxDir = Path.Combine(ConfigStore.SandboxesDirectory, "sbx-v1-tpl-derived");
        string derivedSbxVhdx = Path.Combine(derivedSbxDir, "active.vhdx");
        VhdxManager.CreateDifferencingVhdx(derivedSbxVhdx, outdatedSealedVhdx);
        string derivedSnapVhdx = Path.Combine(ConfigStore.SnapshotsDirectory, "sbx-v1-tpl-derived", "snap-v1-tpl.vhdx");
        VhdxManager.CreateSnapshot(derivedSbxVhdx, derivedSnapVhdx, derivedSbxVhdx);
        string derivedSbxVmgs = Path.ChangeExtension(derivedSbxVhdx, ".vmgs");
        string derivedSbxVmrs = Path.Combine(derivedSbxDir, "saved.vmrs");
        await File.WriteAllBytesAsync(derivedSbxVmgs, [0x33, 0x44], ct);
        await File.WriteAllBytesAsync(derivedSbxVmrs, [0x55, 0x66], ct);

        var derivedSandbox = new SandboxProfile(
            Id: "sbx-v1-tpl-derived",
            Name: "Derived Sandbox On Outdated Template",
            TemplateId: outdatedSealedTpl.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: derivedSbxVhdx,
            SavedStateFilePath: derivedSbxVmrs,
            Resources: new ResourceQuotaSettings(ProcessorCount: 2, MemoryLimitMb: 2048),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [new SnapshotRecord("snap-v1-tpl", "Legacy Snap", derivedSnapVhdx, now)],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now);
        await ConfigStore.UpsertSandboxAsync(derivedSandbox, ct);

        Orchestrator.TelemetryCoordinator.MergeGuestBatch(
            derivedSandbox.Id,
            derivedSandbox.Name,
            new GuestTelemetryBatch(
                LastSequence: 1,
                Processes:
                [
                    new TelemetryProcessRecord(
                        ProcessId: 710_001,
                        ParentProcessId: 701_001,
                        ImageName: "tpl-legacy-sample.exe",
                        ImagePath: @"C:\Users\Public\Desktop\tpl-legacy-sample.exe",
                        CommandLine: null,
                        StartedAtUtc: now.AddMinutes(-1),
                        IsAlive: false,
                        IsTrackedRoot: true),
                ],
                Files: [],
                Registry: [],
                Network: []));
        string derivedDbPath = SandboxTelemetryDatabase.GetDatabasePath(ConfigStore.DataRootPath, derivedSandbox.Id);
        Assert.True(File.Exists(derivedDbPath));

        // 2. Verify dual-layer compatibility policy: base image is valid, v1 templates and derived sandbox are outdated.
        SandvisorStateDocument initialState = await ConfigStore.GetStateAsync(ct);
        Assert.False(GuestEnvironmentCompatibility.IsBaseImageOutdated(compatBase));
        Assert.True(GuestEnvironmentCompatibility.IsTemplateOutdated(initialState, outdatedSealedTpl));
        Assert.True(GuestEnvironmentCompatibility.IsTemplateOutdated(initialState, outdatedDraftTpl));
        Assert.True(GuestEnvironmentCompatibility.IsSandboxOutdated(initialState, derivedSandbox));
        Assert.True(GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(initialState));
        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleTemplate(initialState));
        Assert.False(GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(initialState));
        Assert.True(GuestEnvironmentCompatibility.HasOutdatedTemplatesWithoutCompatible(initialState));

        // 3. Mutating and launch commands on outdated v1 templates and derived sandbox are rejected cleanly.
        IpcResponse cloneBlocked = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CloneTemplate,
                TemplateId: outdatedSealedTpl.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(cloneBlocked.Success);
        Assert.Contains("outdated", cloneBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse maintBlocked = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.StartTemplateMaintenance,
                TemplateId: outdatedSealedTpl.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(maintBlocked.Success);
        Assert.Contains("outdated", maintBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse sealBlocked = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.SealTemplate,
                TemplateId: outdatedDraftTpl.Id,
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(sealBlocked.Success);
        Assert.Contains("outdated", sealBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse launchSandboxBlocked = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Persistent,
                    SandboxId: derivedSandbox.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(launchSandboxBlocked.Success);
        Assert.Contains("outdated", launchSandboxBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse launchTemplateBlocked = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.LaunchSandbox,
                Launch: new LaunchSandboxRequest(
                    TargetPath: null,
                    Arguments: null,
                    LifecycleMode: LifecycleMode.Ephemeral,
                    TemplateId: outdatedSealedTpl.Id),
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(launchTemplateBlocked.Success);
        Assert.Contains("outdated", launchTemplateBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IpcResponse upsertSandboxBlocked = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandbox,
                Profile: derivedSandbox with { Name = "Attempted Edit" },
                ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
            ct);
        Assert.False(upsertSandboxBlocked.Success);
        Assert.Contains("outdated", upsertSandboxBlocked.ErrorMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // Read-only telemetry review still succeeds on the outdated sandbox.
        IpcResponse telemetrySummaryResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.GetSandboxTelemetrySummary,
                SandboxId: derivedSandbox.Id),
            ct);
        Assert.True(telemetrySummaryResp.Success, telemetrySummaryResp.ErrorMessage);
        Assert.Equal(1, telemetrySummaryResp.TelemetrySummary?.ProcessCount);

        // 4. Creating a brand-new v2 template on the SAME compatible v2 base image SUCCEEDS without re-importing the ISO
        //    and auto-seals immediately so it is ready to launch.
        SoftwareTemplateRecord freshV2Sealed = await CreateTemplateViaPipeAsync("Fresh v2 Template", compatBase.Id, ct);
        Assert.True(freshV2Sealed.IsSealedReadOnly);
        Assert.Equal(GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion, freshV2Sealed.TemplateEnvironmentVersion);

        SandvisorStateDocument stateAfterNewSeal = await ConfigStore.GetStateAsync(ct);
        Assert.True(GuestEnvironmentCompatibility.HasAnyCompatibleTemplate(stateAfterNewSeal));
        Assert.True(GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(stateAfterNewSeal));
        Assert.False(GuestEnvironmentCompatibility.HasOutdatedTemplatesWithoutCompatible(stateAfterNewSeal));
        Assert.False(GuestEnvironmentCompatibility.IsTemplateOutdated(stateAfterNewSeal, freshV2Sealed));

        // 5. One-click cascade DeleteTemplate removes the outdated v1 template + dependent sandbox + telemetry DB,
        //    while preserving the compatible v2 base image and newly created v2 template intact.
        IpcResponse cascadeDeleteSealed = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteTemplate,
                TemplateId: outdatedSealedTpl.Id),
            ct);
        Assert.True(cascadeDeleteSealed.Success, cascadeDeleteSealed.ErrorMessage);
        Assert.NotNull(cascadeDeleteSealed.State);

        Assert.DoesNotContain(cascadeDeleteSealed.State.Templates, t => t.Id == outdatedSealedTpl.Id);
        Assert.DoesNotContain(cascadeDeleteSealed.State.Sandboxes, s => s.Id == derivedSandbox.Id);
        Assert.False(File.Exists(outdatedSealedVhdx));
        Assert.False(File.Exists(outdatedSealedVmgs));
        Assert.False(File.Exists(derivedSbxVhdx));
        Assert.False(File.Exists(derivedSnapVhdx));
        Assert.False(File.Exists(derivedSbxVmgs));
        Assert.False(File.Exists(derivedSbxVmrs));
        Assert.False(File.Exists(derivedDbPath));

        Assert.Contains(cascadeDeleteSealed.State.BaseImages, b => b.Id == compatBase.Id);
        Assert.Contains(cascadeDeleteSealed.State.Templates, t => t.Id == freshV2Sealed.Id);
        Assert.True(File.Exists(compatBase.VhdxPath));
        Assert.True(File.Exists(freshV2Sealed.VhdxPath));

        IpcResponse deleteDraftResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.DeleteTemplate,
                TemplateId: outdatedDraftTpl.Id),
            ct);
        Assert.True(deleteDraftResp.Success, deleteDraftResp.ErrorMessage);
        Assert.NotNull(deleteDraftResp.State);
        Assert.False(File.Exists(outdatedDraftVhdx));
        Assert.Single(deleteDraftResp.State.BaseImages, b => b.Id == compatBase.Id);
        Assert.Single(deleteDraftResp.State.Templates, t => t.Id == freshV2Sealed.Id);
    }
}
