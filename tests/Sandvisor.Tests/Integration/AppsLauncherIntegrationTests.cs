using System.Buffers.Binary;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Software;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class AppsLauncherIntegrationTests : ServiceOrchestratorTestBase
{
    private const string UserASid = "S-1-5-21-1000000000-1000000000-1000000000-1001";
    private const string UserBSid = "S-1-5-21-1000000000-1000000000-1000000000-1002";

    [Fact]
    public async Task AppsConfigStorePersistsUpsertDeleteAndCascadesOnTemplateAndSandboxDeletion()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string storePath = Path.Combine(TempRoot, "config-store-test");
        Directory.CreateDirectory(storePath);

        using var store = new SandvisorConfigStore(storePath);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        // 1. Seed a legacy v5 state.json without an "apps" property to verify zero-data-loss migration.
        var baseImage = new BaseImageRecord(
            Id: "base-app-test",
            Name: "Win11 Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: Path.Combine(storePath, "base.vhdx"),
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 12L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var template = new SoftwareTemplateRecord(
            Id: "tpl-apps-1",
            Name: "Browser Template",
            Description: "Sealed template with Chrome",
            BaseImageId: baseImage.Id,
            VhdxPath: Path.Combine(storePath, "tpl-apps-1.vhdx"),
            InstalledSoftware: ["Google Chrome"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        var persistentSandbox = new SandboxProfile(
            Id: "sbx-chrome-persist",
            Name: "Chrome Persistent",
            TemplateId: template.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: Path.Combine(storePath, "sbx-chrome.vhdx"),
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(),
            Gpu: new GpuSettings(GpuMode.Disabled),
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            Redirection: new DeviceRedirectionSettings(),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: "#0066CC",
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now,
            OwnerSid: UserASid);

        await store.SaveStateAsync(
            new SandvisorStateDocument(
                SchemaVersion: 5,
                Settings: new SandvisorGlobalSettings(storePath),
                BaseImages: [baseImage],
                Templates: [template],
                Sandboxes: [persistentSandbox],
                Apps: null),
            ct);

        SandvisorStateDocument migrated = await store.ReloadAsync(ct);
        Assert.NotNull(migrated.Apps);
        Assert.Empty(migrated.Apps);

        // 2. Upsert a persisted app entry bound to the persistent sandbox.
        var chromeApp = new SandboxAppEntry(
            Id: "app-chrome-main",
            OwnerSid: UserASid,
            DisplayName: "Google Chrome",
            TemplateId: template.Id,
            AppKey: "google.chrome",
            WingetId: "Google.Chrome",
            IconKey: "google.chrome",
            NeedsLightBackdrop: false,
            LaunchTarget: new GuestAppLaunchTarget(
                GuestAppLaunchKind.Shortcut,
                @"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Google Chrome.lnk",
                Arguments: "--profile-directory=Default"),
            LaunchMode: AppLaunchModePreference.Persistent,
            BoundPersistentSandboxId: persistentSandbox.Id,
            ReclickMode: AppReclickPreference.FocusExisting,
            Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
            EnableBehaviorMonitoring: false);

        await store.UpsertAppAsync(chromeApp, ct);

        // Verify disk persistence via a brand-new SandvisorConfigStore instance.
        using var reloadedStore = new SandvisorConfigStore(storePath);
        SandvisorStateDocument reloaded = await reloadedStore.GetStateAsync(ct);
        SandboxAppEntry loadedApp = Assert.Single(reloaded.Apps!);
        Assert.Equal("app-chrome-main", loadedApp.Id);
        Assert.Equal(AppLaunchModePreference.Persistent, loadedApp.LaunchMode);
        Assert.Equal(persistentSandbox.Id, loadedApp.BoundPersistentSandboxId);
        Assert.Equal(AppReclickPreference.FocusExisting, loadedApp.ReclickMode);
        Assert.False(loadedApp.EnableBehaviorMonitoring);
        Assert.Equal(GuestAppLaunchKind.Shortcut, loadedApp.LaunchTarget?.Kind);

        // 3. Deleting the bound persistent sandbox clears stale binding and resets LaunchMode to Ask.
        await reloadedStore.DeleteSandboxAsync(persistentSandbox.Id, ct);
        SandvisorStateDocument afterSandboxDelete = await reloadedStore.GetStateAsync(ct);
        SandboxAppEntry unboundApp = Assert.Single(afterSandboxDelete.Apps!);
        Assert.Null(unboundApp.BoundPersistentSandboxId);
        Assert.Equal(AppLaunchModePreference.Ask, unboundApp.LaunchMode);

        // 4. Deleting the owning template cascades and removes all apps from that template.
        await reloadedStore.DeleteTemplateAsync(template.Id, ct);
        SandvisorStateDocument afterTemplateDelete = await reloadedStore.GetStateAsync(ct);
        Assert.Empty(afterTemplateDelete.Apps!);
    }

    [Fact]
    public async Task AppsIpcBoundaryEnforcesPerUserSidIsolationAndRejectsCrossUserMutation()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var baseImage = new BaseImageRecord(
            Id: "base-iso-test",
            Name: "Win11 Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: Path.Combine(DataRoot, "base.vhdx"),
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 12L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var sealedTemplate = new SoftwareTemplateRecord(
            Id: "tpl-shared-sealed",
            Name: "Shared Sealed",
            Description: "Sealed",
            BaseImageId: baseImage.Id,
            VhdxPath: Path.Combine(DataRoot, "tpl-shared.vhdx"),
            InstalledSoftware: ["7-Zip"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);

        await ConfigStore.UpsertBaseImageAsync(baseImage, ct);
        await ConfigStore.UpsertTemplateAsync(sealedTemplate, ct);

        var callerA = new CallerIdentityInfo(ProcessId: 1001, Sid: UserASid, IsElevatedAdmin: false);
        var callerB = new CallerIdentityInfo(ProcessId: 1002, Sid: UserBSid, IsElevatedAdmin: false);

        var appForA = new SandboxAppEntry(
            Id: "app-usera-7zip",
            OwnerSid: string.Empty,
            DisplayName: "7-Zip File Manager",
            TemplateId: sealedTemplate.Id,
            AppKey: "7zip.7zip",
            WingetId: "7zip.7zip",
            LaunchMode: AppLaunchModePreference.Ephemeral,
            EnableBehaviorMonitoring: false);

        // User A creates app -> succeeds, OwnerSid stamped to User A.
        IpcResponse upsertA = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.UpsertSandboxApp, AppEntry: appForA),
            callerA,
            ct);
        Assert.True(upsertA.Success, upsertA.ErrorMessage);
        Assert.Equal(UserASid, upsertA.AppEntry?.OwnerSid);

        // User A sees the app in GetStatus; User B does NOT.
        IpcResponse statusA = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            callerA,
            ct);
        Assert.True(statusA.Success);
        Assert.Contains(statusA.State!.Apps!, a => a.Id == "app-usera-7zip");

        IpcResponse statusB = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            callerB,
            ct);
        Assert.True(statusB.Success);
        Assert.DoesNotContain(statusB.State!.Apps!, a => a.Id == "app-usera-7zip");

        // User B attempting to overwrite or delete User A's app -> AccessDenied.
        IpcResponse hijackAttempt = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.UpsertSandboxApp, AppEntry: appForA with { DisplayName = "Hijacked" }),
            callerB,
            ct);
        Assert.False(hijackAttempt.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, hijackAttempt.ErrorCode);

        IpcResponse deleteAttempt = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.DeleteSandboxApp, AppId: "app-usera-7zip"),
            callerB,
            ct);
        Assert.False(deleteAttempt.Success);
        Assert.Equal(IpcErrorCodes.AccessDenied, deleteAttempt.ErrorCode);

        // Rejects unknown template IDs.
        IpcResponse badTemplateResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandboxApp,
                AppEntry: appForA with { Id = "app-bad-tpl", TemplateId = "tpl-does-not-exist" }),
            callerA,
            ct);
        Assert.False(badTemplateResp.Success);
        Assert.Equal(IpcErrorCodes.NotFound, badTemplateResp.ErrorCode);

        // Rejects outdated templates (Tier B upgrade lockout parity).
        var outdatedTpl = new SoftwareTemplateRecord(
            Id: "tpl-outdated-app",
            Name: "Old Template",
            Description: "Outdated",
            BaseImageId: "base-iso",
            VhdxPath: Path.Combine(DataRoot, "tpl-outdated.vhdx"),
            InstalledSoftware: ["7-Zip"],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TemplateEnvironmentVersion: 0);
        await ConfigStore.UpsertTemplateAsync(outdatedTpl, ct);
        IpcResponse outdatedResp = await Orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpsertSandboxApp,
                AppEntry: appForA with { Id = "app-outdated-tpl", TemplateId = outdatedTpl.Id }),
            callerA,
            ct);
        Assert.False(outdatedResp.Success);
        Assert.Equal(IpcErrorCodes.PreconditionFailed, outdatedResp.ErrorCode);

        // User A deletes own app -> succeeds.
        IpcResponse deleteOwn = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.DeleteSandboxApp, AppId: "app-usera-7zip"),
            callerA,
            ct);
        Assert.True(deleteOwn.Success, deleteOwn.ErrorMessage);
        IpcResponse statusAfterDelete = await Orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            callerA,
            ct);
        Assert.True(statusAfterDelete.Success);
        Assert.DoesNotContain(statusAfterDelete.State!.Apps!, a => a.Id == "app-usera-7zip");
    }

    [Fact]
    public void ShellShortcutWriterAndManifestStoreRoundTripCollisionSafeAndUninstallCleanup()
    {
        string shortcutsRoot = Path.Combine(TempRoot, "shortcuts-root");
        string desktopDir = Path.Combine(TempRoot, "Desktop");
        string programsDir = Path.Combine(TempRoot, "StartMenuPrograms");
        Directory.CreateDirectory(desktopDir);
        Directory.CreateDirectory(programsDir);

        string fakeAppExe = Path.Combine(TempRoot, "Sandvisor.App.exe");
        File.WriteAllText(fakeAppExe, "stub");
        string fakeHostChromeExe = Path.Combine(TempRoot, "chrome.exe");
        File.WriteAllText(fakeHostChromeExe, "stub");

        // Pre-existing host shortcut on Desktop belonging to real host Chrome.
        string hostChromeLnk = Path.Combine(desktopDir, "Google Chrome.lnk");
        ShellShortcutWriter.CreateShortcut(
            shortcutPath: hostChromeLnk,
            targetPath: fakeHostChromeExe,
            arguments: "--new-window",
            workingDirectory: TempRoot,
            description: "Host Chrome");

        // Collision-safe resolver must NOT overwrite host Chrome.lnk; it must append "(Sandvisor)".
        string resolved = AppShortcutManifestStore.ResolveCollisionSafeShortcutPath(
            desktopDir,
            "Google Chrome",
            "app-chrome-1",
            fakeAppExe);
        Assert.Equal(Path.Combine(desktopDir, "Google Chrome (Sandvisor).lnk"), resolved);

        // Write Sandvisor app shortcut and verify COM IShellLinkW readback preserves target, args, workdir, icon.
        string fakeIconPath = Path.Combine(AppShortcutManifestStore.GetIconsDirectory(shortcutsRoot), "app-chrome-1.ico");
        Directory.CreateDirectory(Path.GetDirectoryName(fakeIconPath)!);
        byte[] samplePng = CreateMinimalValidPng(32, 32);
        byte[] icoBytes = PngIcoEncoder.Encode([new PngIcoFrame(32, samplePng), new PngIcoFrame(16, CreateMinimalValidPng(16, 16))]);
        Assert.Equal(0, BinaryPrimitives.ReadUInt16LittleEndian(icoBytes.AsSpan(0, 2)));
        Assert.Equal(1, BinaryPrimitives.ReadUInt16LittleEndian(icoBytes.AsSpan(2, 2)));
        Assert.Equal(2, BinaryPrimitives.ReadUInt16LittleEndian(icoBytes.AsSpan(4, 2)));
        File.WriteAllBytes(fakeIconPath, icoBytes);

        ShellShortcutWriter.CreateShortcut(
            shortcutPath: resolved,
            targetPath: fakeAppExe,
            arguments: $"{AppShortcutManifestStore.LaunchAppFlag} app-chrome-1",
            workingDirectory: TempRoot,
            description: "Google Chrome (Sandvisor)",
            iconLocation: fakeIconPath,
            iconIndex: 0);

        Assert.True(ShellShortcutWriter.TryReadShortcut(resolved, out ShellShortcutInfo? readBack));
        Assert.NotNull(readBack);
        Assert.Equal(fakeAppExe, readBack!.TargetPath, ignoreCase: true);
        Assert.Equal($"{AppShortcutManifestStore.LaunchAppFlag} app-chrome-1", readBack.Arguments);
        Assert.Equal(fakeIconPath, readBack.IconLocation, ignoreCase: true);

        // Re-resolving for the SAME appId reuses its own existing Sandvisor shortcut instead of creating "(Sandvisor) (2)".
        string resolvedAgain = AppShortcutManifestStore.ResolveCollisionSafeShortcutPath(
            desktopDir,
            "Google Chrome",
            "app-chrome-1",
            fakeAppExe);
        Assert.Equal(resolved, resolvedAgain);

        // Save manifest & simulate uninstall cleanup: Sandvisor shortcut + .ico removed, host Chrome.lnk untouched!
        string startMenuDir = AppShortcutManifestStore.GetStartMenuAppsDirectory(programsDir);
        Directory.CreateDirectory(startMenuDir);
        string startMenuLnk = Path.Combine(startMenuDir, "Google Chrome.lnk");
        ShellShortcutWriter.CreateShortcut(startMenuLnk, fakeAppExe, "--launch-app app-chrome-1", TempRoot);

        // Tampered manifest entry pointing to an unrelated out-of-scope file MUST NOT be deleted!
        string unrelatedHostFile = Path.Combine(TempRoot, "important-host-file.txt");
        File.WriteAllText(unrelatedHostFile, "do-not-delete");

        AppShortcutManifestStore.SaveManifest(
            new AppShortcutManifestDocument(
                AppShortcutManifestStore.CurrentManifestVersion,
                [
                    new AppShortcutManifestEntry(
                        AppId: "app-chrome-1",
                        DisplayName: "Google Chrome",
                        DesktopShortcutPath: resolved,
                        StartMenuShortcutPath: startMenuLnk,
                        IconFilePath: fakeIconPath,
                        UpdatedAtUtc: DateTimeOffset.UtcNow),
                    new AppShortcutManifestEntry(
                        AppId: "app-tampered",
                        DisplayName: "Tampered",
                        DesktopShortcutPath: unrelatedHostFile,
                        StartMenuShortcutPath: unrelatedHostFile,
                        IconFilePath: unrelatedHostFile,
                        UpdatedAtUtc: DateTimeOffset.UtcNow),
                ]),
            shortcutsRoot);

        // Verify exact argument ownership (substring 'app-chrome' must NOT claim 'app-chrome-1').
        Assert.True(AppShortcutManifestStore.IsOwnedBySandvisorAppShortcut(resolved, "app-chrome-1", fakeAppExe));
        Assert.False(AppShortcutManifestStore.IsOwnedBySandvisorAppShortcut(resolved, "app-chrome", fakeAppExe));

        // Verify reserved DOS device names & trailing spaces are sanitized safely.
        Assert.Equal("_CON", AppShortcutManifestStore.SanitizeShortcutFileName("CON"));
        Assert.Equal("_NUL.App", AppShortcutManifestStore.SanitizeShortcutFileName("NUL.App"));
        Assert.Equal("App", AppShortcutManifestStore.SanitizeShortcutFileName("App . "));

        // Verify non-ASCII manual apps get distinct canonical keys and untrusted launch targets are rejected.
        string keyWechat = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(null, "微信");
        string keyDing = GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(null, "钉钉");
        Assert.NotEqual(keyWechat, keyDing);
        Assert.False(GuestAppLaunchTargetValidator.TrySanitize(
            new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"\\attacker\share\evil.exe"),
            out _,
            out _));
        Assert.False(GuestAppLaunchTargetValidator.TrySanitize(
            new GuestAppLaunchTarget(GuestAppLaunchKind.AppxAumid, "ms-msdt:/id"),
            out _,
            out _));
        // Valid drive root WorkingDirectory (C:\) must be accepted.
        Assert.True(GuestAppLaunchTargetValidator.TrySanitize(
            new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Tools\app.exe", WorkingDirectory: @"C:\"),
            out GuestAppLaunchTarget? sanitizedDriveRoot,
            out _));
        Assert.Equal(@"C:\", sanitizedDriveRoot!.WorkingDirectory);

        // Verify redirected Desktop (e.g. OneDrive Known Folder Move) cleanup via extraDesktopDirectories.
        string oneDriveDesktop = Path.Combine(TempRoot, "OneDrive", "Desktop");
        Directory.CreateDirectory(oneDriveDesktop);
        string redirectedLnk = Path.Combine(oneDriveDesktop, "Firefox.lnk");
        ShellShortcutWriter.CreateShortcut(redirectedLnk, fakeAppExe, "--launch-app app-ff-1", TempRoot);
        AppShortcutManifestDocument manifestWithRedirected = AppShortcutManifestStore.LoadManifest(shortcutsRoot);
        AppShortcutManifestStore.SaveManifest(
            manifestWithRedirected with
            {
                Entries =
                [
                    .. manifestWithRedirected.Entries,
                    new AppShortcutManifestEntry(
                        AppId: "app-ff-1",
                        DisplayName: "Firefox",
                        DesktopShortcutPath: redirectedLnk,
                        StartMenuShortcutPath: null,
                        IconFilePath: null,
                        UpdatedAtUtc: DateTimeOffset.UtcNow),
                ],
            },
            shortcutsRoot);

        AppShortcutManifestStore.RemoveAllTrackedAppShortcuts(
            shortcutsRoot,
            programsDir,
            desktopDir,
            extraDesktopDirectories: [oneDriveDesktop]);
        Assert.False(File.Exists(resolved));
        Assert.False(File.Exists(redirectedLnk));
        Assert.False(File.Exists(startMenuLnk));
        Assert.False(File.Exists(fakeIconPath));
        Assert.True(File.Exists(hostChromeLnk));
        Assert.True(File.Exists(unrelatedHostFile));
    }

    [Fact]
    public void GuestAppLaunchResolverScansRealStartMenuShortcutsFiltersNoiseAndMatchesSoftware()
    {
        string startMenuDir = Path.Combine(TempRoot, "GuestStartMenu");
        string appsDir = Path.Combine(TempRoot, "GuestPrograms");
        string excludedDir = Path.Combine(TempRoot, "ExcludedAgent");
        Directory.CreateDirectory(startMenuDir);
        Directory.CreateDirectory(Path.Combine(appsDir, "Google", "Chrome", "Application"));
        Directory.CreateDirectory(excludedDir);

        string chromeExe = Path.Combine(appsDir, "Google", "Chrome", "Application", "chrome.exe");
        string uninsExe = Path.Combine(appsDir, "Google", "Chrome", "Application", "unins000.exe");
        string readmeTxt = Path.Combine(appsDir, "Google", "Chrome", "readme.txt");
        string agentExe = Path.Combine(excludedDir, "helper.exe");
        File.WriteAllText(chromeExe, "exe");
        File.WriteAllText(uninsExe, "exe");
        File.WriteAllText(readmeTxt, "txt");
        File.WriteAllText(agentExe, "exe");

        string chromeLnk = Path.Combine(startMenuDir, "Google Chrome.lnk");
        // Use unexpanded %USERPROFILE% WorkingDirectory (common on Windows Start Menu shortcuts) to verify
        // Shortcut LaunchTarget clears WorkingDirectory so host validation never drops the target.
        ShellShortcutWriter.CreateShortcut(chromeLnk, chromeExe, "--profile-directory=Default", "%USERPROFILE%");
        ShellShortcutWriter.CreateShortcut(Path.Combine(startMenuDir, "Uninstall Google Chrome.lnk"), uninsExe, null, Path.GetDirectoryName(uninsExe));
        ShellShortcutWriter.CreateShortcut(Path.Combine(startMenuDir, "Google Chrome Readme.lnk"), readmeTxt, null, Path.GetDirectoryName(readmeTxt));
        ShellShortcutWriter.CreateShortcut(Path.Combine(startMenuDir, "Background Helper.lnk"), agentExe, null, excludedDir);

        IReadOnlyList<DiscoveredStartApp> discovered = GuestAppLaunchResolver.DiscoverStartMenuShortcutsFromDirectories(
            [startMenuDir],
            profileRoot: TempRoot,
            excludedPrefixes: [excludedDir]);

        DiscoveredStartApp onlyApp = Assert.Single(discovered);
        Assert.Equal("Google Chrome", onlyApp.DisplayName);
        Assert.Equal(GuestAppLaunchKind.Shortcut, onlyApp.LaunchTarget.Kind);
        Assert.Equal(chromeLnk, onlyApp.LaunchTarget.Target, ignoreCase: true);
        // Shortcut LaunchTarget must keep Arguments & WorkingDirectory null so GuestProcessStarter resolves from .lnk
        // without arg doubling or host validation rejecting unexpanded env vars.
        Assert.Null(onlyApp.LaunchTarget.Arguments);
        Assert.Null(onlyApp.LaunchTarget.WorkingDirectory);
        Assert.True(GuestAppLaunchTargetValidator.TrySanitize(onlyApp.LaunchTarget, out _, out _));

        DiscoveredStartApp? matched = GuestAppLaunchResolver.MatchDiscoveredApp(
            displayName: "Google Chrome",
            wingetId: "Google.Chrome",
            installLocation: Path.GetDirectoryName(chromeExe),
            displayIconPath: $"{chromeExe},0",
            profileRoot: TempRoot,
            discovered: discovered);

        Assert.NotNull(matched);
        Assert.Equal(chromeLnk, matched!.LaunchTarget.Target, ignoreCase: true);

        // Background updater entries (e.g., "Google Chrome Update") must NEVER fuzzy-match the parent app's .lnk.
        DiscoveredStartApp? updaterMatch = GuestAppLaunchResolver.MatchDiscoveredApp(
            displayName: "Google Chrome Update",
            wingetId: null,
            installLocation: null,
            displayIconPath: null,
            profileRoot: TempRoot,
            discovered: discovered);
        Assert.Null(updaterMatch);
    }

    [Fact]
    public async Task CliAppListReturnsAutoDiscoveredAndPersistedAppsOverRealNamedPipe()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var baseImage = new BaseImageRecord(
            Id: "base-cli-app",
            Name: "Win11 Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: Path.Combine(DataRoot, "base-cli.vhdx"),
            VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
            FileSizeBytes: 12L * 1024 * 1024 * 1024,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: string.Empty,
            CreatedAtUtc: now,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        var template = new SoftwareTemplateRecord(
            Id: "tpl-cli-apps",
            Name: "Daily Apps",
            Description: "Daily apps",
            BaseImageId: baseImage.Id,
            VhdxPath: Path.Combine(DataRoot, "tpl-cli-apps.vhdx"),
            InstalledSoftware: ["Notepad++", "Git"],
            IsSealedReadOnly: true,
            CreatedAtUtc: now,
            UpdatedAtUtc: now,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            SoftwareInventory:
            [
                new TemplateSoftwareEntry(
                    DisplayName: "Notepad++",
                    WingetId: "Notepad++.Notepad++",
                    Category: "dev",
                    LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, @"C:\Program Files\Notepad++\notepad++.exe"),
                    IsLaunchableGuiApp: true),
                new TemplateSoftwareEntry(
                    DisplayName: "Windows Notepad",
                    Category: "builtin",
                    IsLaunchableGuiApp: false),
            ]);

        await ConfigStore.UpsertBaseImageAsync(baseImage, ct);
        await ConfigStore.UpsertTemplateAsync(template, ct);

        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        int exitCode = await Sandvisor.Cli.Program.RunAsync(["app", "list", "--json"], PipeName, stdout, stderr);

        Assert.Equal(0, exitCode);
        using JsonDocument doc = JsonDocument.Parse(stdout.ToString());
        Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
        JsonElement apps = doc.RootElement.GetProperty("data").GetProperty("apps");
        Assert.Equal(1, apps.GetArrayLength());
        Assert.Equal("Notepad++", apps[0].GetProperty("displayName").GetString());
        Assert.False(apps[0].GetProperty("enableBehaviorMonitoring").GetBoolean());
    }

    private static byte[] CreateMinimalValidPng(int width, int height)
    {
        // Valid 8-byte PNG signature + IHDR chunk header for PngIcoEncoder structural verification.
        byte[] bytes = new byte[33];
        byte[] sig = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        sig.CopyTo(bytes, 0);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(8, 4), 13);
        "IHDR"u8.CopyTo(bytes.AsSpan(12, 4));
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(16, 4), width);
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(20, 4), height);
        return bytes;
    }
}
