using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Skills;
using Sandvisor.Core.Updates;
using Sandvisor.Core.Versioning;
using Sandvisor.Service.Orchestration;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class AutoUpdateIntegrationTests : IDisposable
{
    private readonly string _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;

    private static readonly string[] s_setupUpdateTestArgs =
    [
        "--update",
        "--wait-pid", "4242",
        "--dir", @"C:\Program Files\Sandvisor",
        "--lang", "zh-CN",
        "--theme", "dark",
        "--relaunch-ui",
    ];

    [Fact]
    public void SemVer2StrictPrecedenceAndLenientParsingFollowsSemVer200()
    {
        Assert.True(SemVer2.TryParseStrict("1.3.0-rc.1", out SemVer2 rc1));
        Assert.True(SemVer2.TryParseStrict("v1.3.0-rc.2", out SemVer2 rc2));
        Assert.True(SemVer2.TryParseStrict("1.3.0-rc.10", out SemVer2 rc10));
        Assert.True(SemVer2.TryParseStrict("1.3.0", out SemVer2 stable));
        Assert.True(SemVer2.TryParseStrict("1.3.0-Alpha", out SemVer2 upperAlpha));
        Assert.True(SemVer2.TryParseStrict("1.3.0-alpha", out SemVer2 lowerAlpha));

        Assert.True(rc1 < rc2);
        Assert.True(rc2 < rc10);
        Assert.True(rc10 < stable);
        Assert.True(rc1.IsPrerelease);
        Assert.False(stable.IsPrerelease);
        // SemVer 2.0.0 §11.4.2 ASCII ordinal precedence ('A' = 65 < 'a' = 97).
        Assert.True(upperAlpha < lowerAlpha);

        Assert.False(SemVer2.TryParseStrict("01.2.3", out _));
        Assert.False(SemVer2.TryParseStrict("1.2", out _));
        Assert.False(SemVer2.TryParseStrict("1.2.3-rc.01", out _));

        // Lenient parser accepts legacy 4-part registry DisplayVersion strings.
        Assert.True(SemVer2.TryParseLenient("1.2.3.0", out SemVer2 lenient));
        Assert.Equal("1.2.3", lenient.NormalizedString);
    }

    [Fact]
    public async Task UpdateCoordinatorEndToEndLoopbackChannelsPromotionETagSkipMeteredAndSecurityGuards()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-upd-test-{Guid.NewGuid():N}");
        string localCache = Path.Combine(tempRoot, "local-cache");
        string stagingRoot = Path.Combine(tempRoot, "staging-root");
        string dataRoot = Path.Combine(tempRoot, "data-root");
        Directory.CreateDirectory(dataRoot);

        byte[] payloadV130 = Encoding.UTF8.GetBytes("FAKE-SANDVISOR-SETUP-1.3.0-PAYLOAD");
        string shaV130 = Convert.ToHexStringLower(SHA256.HashData(payloadV130));
        byte[] payloadV140Rc1 = Encoding.UTF8.GetBytes("FAKE-SANDVISOR-SETUP-1.4.0-RC1-PAYLOAD");
        string shaV140Rc1 = Convert.ToHexStringLower(SHA256.HashData(payloadV140Rc1));

        await using var server = new LoopbackUpdateHttpServer();
        server.SetChannelManifest("stable", new UpdateManifest(
            SchemaVersion: 1,
            Channel: "stable",
            Version: "1.2.3",
            PublishedAtUtc: DateTimeOffset.UtcNow,
            MinWindowsBuild: 22000,
            MinimumSupportedBaseImageFormatVersion: 2,
            MinimumSupportedTemplateEnvironmentVersion: 2,
            Asset: new UpdateAssetInfo("Sandvisor-Setup-1.2.3-win-x64.exe", 12, new string('a', 64))), "\"etag-stable-123\"");
        server.SetChannelManifest("prerelease", new UpdateManifest(
            SchemaVersion: 1,
            Channel: "prerelease",
            Version: "1.4.0-rc.1",
            PublishedAtUtc: DateTimeOffset.UtcNow,
            MinWindowsBuild: 22000,
            MinimumSupportedBaseImageFormatVersion: 2,
            MinimumSupportedTemplateEnvironmentVersion: 2,
            Asset: new UpdateAssetInfo("Sandvisor-Setup-1.4.0-rc.1-win-x64.exe", payloadV140Rc1.Length, shaV140Rc1)), "\"etag-pre-140rc1\"");
        server.SetAsset("/releases/download/v1.3.0/Sandvisor-Setup-1.3.0-win-x64.exe", payloadV130);
        server.SetAsset("/releases/download/v1.4.0-rc.1/Sandvisor-Setup-1.4.0-rc.1-win-x64.exe", payloadV140Rc1);

        bool serviceConnected = true;
        bool isMetered = false;
        int osBuild = 26100;
        using var stager = new UpdateStagingCoordinator(
            dataRoot: dataRoot,
            stagingRoot: stagingRoot,
            serviceExecutablePath: string.Empty,
            currentServiceVersion: "1.3.0-rc.1",
            allowUnsignedDevOverride: true);

        CallerIdentityInfo caller = new(
            ProcessId: Environment.ProcessId,
            Sid: PipeSecurityHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false,
            SessionId: 1,
            ProcessCreationTimeUtcTicks: DateTimeOffset.UtcNow.UtcTicks,
            ProcessImagePath: Environment.ProcessPath);

        var feedClient = new UpdateFeedClient(
            feedBaseUrl: $"{server.BaseUrl}/updates/",
            downloadBaseUrl: $"{server.BaseUrl}/releases/download/",
            allowInsecureLoopbackForTesting: true);

        UpdateApplyLaunchStatus nextLaunchStatus = UpdateApplyLaunchStatus.UserCancelled;
        string? launchedPath = null;
        string? launchedArgs = null;

        using var coordinator = new UpdateCoordinator(
            currentVersion: "1.3.0-rc.1",
            stagePackageAsync: async (req, ct) =>
            {
                IpcResponse resp = await stager.HandleStageVerifiedUpdatePackageAsync("req-1", req, caller, ct);
                return new UpdateStageOutcome(resp.Success, resp.StagedUpdateInstallerPath, resp.ErrorMessage);
            },
            isServiceConnected: () => serviceConnected,
            localCacheDirectory: localCache,
            isSupportedInstallOverride: true,
            feedClient: feedClient,
            isMeteredNetwork: () => isMetered,
            currentWindowsBuild: () => osBuild,
            freeDiskBytesProvider: _ => 4L * 1024 * 1024 * 1024,
            elevatedLauncher: (path, args) =>
            {
                launchedPath = path;
                launchedArgs = args;
                return new UpdateApplyLaunchResult(nextLaunchStatus);
            },
            enableAutoScheduling: false,
            expectedStagingRoot: stagingRoot);

        try
        {
            // 1. Default channel on a pre-release build (1.3.0-rc.1) is Prerelease.
            Assert.Equal(UpdateChannel.Prerelease, coordinator.CurrentSnapshot.Channel);

            // 2. Metered network pauses automatic background pre-download -> lands in Available.
            isMetered = true;
            UpdateStateSnapshot snap = await coordinator.CheckForUpdatesAsync(isManual: false, cancellationToken: ct);
            Assert.Equal(UpdatePhase.Available, snap.Phase);
            Assert.Equal("1.4.0-rc.1", snap.TargetVersion);
            Assert.True(snap.TargetIsPrerelease);
            Assert.True(snap.PausedForMeteredNetwork);

            // 3. Skip version suppresses background check; manual check clears skip and surfaces update again.
            snap = await coordinator.SkipCurrentUpdateAsync(ct);
            Assert.Equal(UpdatePhase.UpToDate, snap.Phase);
            snap = await coordinator.CheckForUpdatesAsync(isManual: false, cancellationToken: ct);
            Assert.Equal(UpdatePhase.UpToDate, snap.Phase);
            snap = await coordinator.CheckForUpdatesAsync(isManual: true, cancellationToken: ct);
            Assert.Equal(UpdatePhase.Available, snap.Phase);

            // 4. Unmetered download + Service verified staging -> ReadyToRestart inside sibling stagingRoot.
            isMetered = false;
            snap = await coordinator.DownloadCurrentUpdateAsync(isBackground: false, ct);
            Assert.Equal(UpdatePhase.ReadyToRestart, snap.Phase);
            Assert.NotNull(snap.StagedInstallerPath);
            Assert.StartsWith(stagingRoot, snap.StagedInstallerPath, StringComparison.OrdinalIgnoreCase);
            Assert.True(File.Exists(snap.StagedInstallerPath));

            // 5. UAC Cancel preserves ReadyToRestart cleanly without losing staged package.
            nextLaunchStatus = UpdateApplyLaunchStatus.UserCancelled;
            UpdateApplyLaunchResult cancelRes = await coordinator.TryLaunchStagedUpdateAsync(1234, "zh-CN", "dark", relaunchUi: true, ct);
            Assert.Equal(UpdateApplyLaunchStatus.UserCancelled, cancelRes.Status);
            Assert.Equal(UpdatePhase.ReadyToRestart, coordinator.CurrentSnapshot.Phase);
            Assert.Equal(snap.StagedInstallerPath, launchedPath);
            Assert.Contains("--update", launchedArgs, StringComparison.Ordinal);
            Assert.Contains("--relaunch-ui", launchedArgs, StringComparison.Ordinal);

            // 6. Switch Prerelease -> Stable when current (1.3.0-rc.1) > latest Stable (1.2.3): never downgrades!
            snap = await coordinator.UpdatePreferencesAsync(channel: UpdateChannel.Stable, cancellationToken: ct);
            Assert.Equal(UpdateChannel.Stable, snap.Channel);
            Assert.Equal(UpdatePhase.ChannelAheadOfStable, snap.Phase);
            Assert.Equal("1.2.3", snap.StableChannelLatestVersion);

            // 7. Stable 1.3.0 ships -> Stable user on 1.3.0-rc.1 upgrades cleanly; ETag 304 on repeat background check.
            server.SetChannelManifest("stable", new UpdateManifest(
                SchemaVersion: 1,
                Channel: "stable",
                Version: "1.3.0",
                PublishedAtUtc: DateTimeOffset.UtcNow,
                MinWindowsBuild: 22000,
                MinimumSupportedBaseImageFormatVersion: 2,
                MinimumSupportedTemplateEnvironmentVersion: 2,
                Asset: new UpdateAssetInfo("Sandvisor-Setup-1.3.0-win-x64.exe", payloadV130.Length, shaV130)), "\"etag-stable-130\"");

            snap = await coordinator.CheckForUpdatesAsync(isManual: false, cancellationToken: ct);
            Assert.Equal(UpdatePhase.ReadyToRestart, snap.Phase);
            Assert.Equal("1.3.0", snap.TargetVersion);
            Assert.False(snap.TargetIsPrerelease);

            int before304 = server.NotModifiedCount;
            snap = await coordinator.CheckForUpdatesAsync(isManual: false, cancellationToken: ct);
            Assert.Equal(UpdatePhase.ReadyToRestart, snap.Phase);
            Assert.Equal(before304 + 1, server.NotModifiedCount);

            // 8. Tampered stable feed attempting to inject a pre-release version is rejected cleanly.
            server.SetChannelManifest("stable", new UpdateManifest(
                SchemaVersion: 1,
                Channel: "stable",
                Version: "1.5.0-rc.1",
                PublishedAtUtc: DateTimeOffset.UtcNow,
                MinWindowsBuild: 22000,
                MinimumSupportedBaseImageFormatVersion: 2,
                MinimumSupportedTemplateEnvironmentVersion: 2,
                Asset: new UpdateAssetInfo("Sandvisor-Setup-1.5.0-rc.1-win-x64.exe", 10, new string('b', 64))), "\"etag-bad-pre\"");

            snap = await coordinator.CheckForUpdatesAsync(isManual: true, cancellationToken: ct);
            Assert.Equal(UpdatePhase.Error, snap.Phase);

            // 9. MinWindowsBuild gate blocks incompatible updates without downloading.
            server.SetChannelManifest("stable", new UpdateManifest(
                SchemaVersion: 1,
                Channel: "stable",
                Version: "2.0.0",
                PublishedAtUtc: DateTimeOffset.UtcNow,
                MinWindowsBuild: 30000,
                MinimumSupportedBaseImageFormatVersion: 2,
                MinimumSupportedTemplateEnvironmentVersion: 2,
                Asset: new UpdateAssetInfo("Sandvisor-Setup-2.0.0-win-x64.exe", 10, new string('c', 64))), "\"etag-win30k\"");

            snap = await coordinator.CheckForUpdatesAsync(isManual: true, cancellationToken: ct);
            Assert.Equal(UpdatePhase.UpToDate, snap.Phase);
            Assert.True(snap.BlockedByMinWindowsBuild);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task UpdateCoordinatorPreservesPrereleaseChannelAcrossStableUpgradeAndRespectsExplicitChoices()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-upd-chan-test-{Guid.NewGuid():N}");

        await using var server = new LoopbackUpdateHttpServer();
        server.SetChannelManifest("stable", new UpdateManifest(
            SchemaVersion: 1,
            Channel: "stable",
            Version: "1.3.0",
            PublishedAtUtc: DateTimeOffset.UtcNow,
            MinWindowsBuild: 22000,
            MinimumSupportedBaseImageFormatVersion: 2,
            MinimumSupportedTemplateEnvironmentVersion: 2,
            Asset: new UpdateAssetInfo("Sandvisor-Setup-1.3.0-win-x64.exe", 64, new string('a', 64))), "\"etag-stable-130\"");
        server.SetChannelManifest("prerelease", new UpdateManifest(
            SchemaVersion: 1,
            Channel: "prerelease",
            Version: "1.4.0-rc.1",
            PublishedAtUtc: DateTimeOffset.UtcNow,
            MinWindowsBuild: 22000,
            MinimumSupportedBaseImageFormatVersion: 2,
            MinimumSupportedTemplateEnvironmentVersion: 2,
            Asset: new UpdateAssetInfo("Sandvisor-Setup-1.4.0-rc.1-win-x64.exe", 64, new string('b', 64))), "\"etag-pre-140rc1\"");

        var feedClient = new UpdateFeedClient(
            feedBaseUrl: $"{server.BaseUrl}/updates/",
            downloadBaseUrl: $"{server.BaseUrl}/releases/download/",
            allowInsecureLoopbackForTesting: true);

        static UpdaterLocalState ReadPersistedState(string cacheDir)
        {
            string statePath = Path.Combine(cacheDir, "updater-state.json");
            Assert.True(File.Exists(statePath));
            UpdaterLocalState? parsed = JsonSerializer.Deserialize(
                File.ReadAllBytes(statePath),
                SandvisorUpdateJsonContext.Default.UpdaterLocalState);
            Assert.NotNull(parsed);
            return parsed;
        }

        UpdateCoordinator CreateCoordinator(string version, string cacheDir, bool isSupported = true) => new(
            currentVersion: version,
            stagePackageAsync: (_, _) => Task.FromResult(new UpdateStageOutcome(false, ErrorMessage: "Not used.")),
            isServiceConnected: () => true,
            localCacheDirectory: cacheDir,
            isSupportedInstallOverride: isSupported,
            feedClient: feedClient,
            isMeteredNetwork: () => true,
            currentWindowsBuild: () => 26100,
            freeDiskBytesProvider: _ => 4L * 1024 * 1024 * 1024,
            enableAutoScheduling: false,
            expectedStagingRoot: Path.Combine(tempRoot, "staging"));

        try
        {
            // 1. Fresh pre-release install persists Prerelease automatically; upgrading to Stable 1.3.0 stays on
            //    Prerelease and later discovers 1.4.0-rc.1 from prerelease.json.
            string freshPreCache = Path.Combine(tempRoot, "fresh-pre");
            using (UpdateCoordinator rc1 = CreateCoordinator("1.3.0-rc.1", freshPreCache))
            {
                Assert.Equal(UpdateChannel.Prerelease, rc1.CurrentSnapshot.Channel);
                Assert.Equal(UpdateChannel.Prerelease, ReadPersistedState(freshPreCache).Channel);
            }

            using (UpdateCoordinator stable130 = CreateCoordinator("1.3.0", freshPreCache))
            {
                Assert.Equal(UpdateChannel.Prerelease, stable130.CurrentSnapshot.Channel);
                Assert.Equal("1.3.0-rc.1", stable130.CurrentSnapshot.JustUpdatedFromVersion);
                Assert.Equal(UpdateChannel.Prerelease, ReadPersistedState(freshPreCache).Channel);

                UpdateStateSnapshot snap = await stable130.CheckForUpdatesAsync(isManual: true, cancellationToken: ct);
                Assert.Equal(UpdatePhase.Available, snap.Phase);
                Assert.Equal("1.4.0-rc.1", snap.TargetVersion);
                Assert.True(snap.TargetIsPrerelease);
            }

            // 2. Legacy unpatched pre-release state on disk (Channel == null, LastRunningVersion == "1.3.0-rc.1")
            //    upgrading directly to patched Stable 1.3.0 preserves and persists Prerelease.
            string legacyPreCache = Path.Combine(tempRoot, "legacy-pre");
            Directory.CreateDirectory(legacyPreCache);
            byte[] legacyJson = JsonSerializer.SerializeToUtf8Bytes(
                new UpdaterLocalState(Channel: null, LastRunningVersion: "1.3.0-rc.1"),
                SandvisorUpdateJsonContext.Default.UpdaterLocalState);
            File.WriteAllBytes(Path.Combine(legacyPreCache, "updater-state.json"), legacyJson);

            using (UpdateCoordinator migrated130 = CreateCoordinator("1.3.0", legacyPreCache))
            {
                Assert.Equal(UpdateChannel.Prerelease, migrated130.CurrentSnapshot.Channel);
                Assert.Equal("1.3.0-rc.1", migrated130.CurrentSnapshot.JustUpdatedFromVersion);
                Assert.Equal(UpdateChannel.Prerelease, ReadPersistedState(legacyPreCache).Channel);
            }

            using (UpdateCoordinator nextBoot130 = CreateCoordinator("1.3.0", legacyPreCache))
            {
                Assert.Equal(UpdateChannel.Prerelease, nextBoot130.CurrentSnapshot.Channel);
            }

            // 2b. Legacy staged-only state (Channel == null, StagedChannel == Prerelease, StagedVersion == "1.3.0")
            //     must preserve Prerelease BEFORE ClearStagedFields wipes StagedVersion/StagedChannel.
            string legacyStagedCache = Path.Combine(tempRoot, "legacy-staged-pre");
            Directory.CreateDirectory(legacyStagedCache);
            byte[] legacyStagedJson = JsonSerializer.SerializeToUtf8Bytes(
                new UpdaterLocalState(
                    Channel: null,
                    LastRunningVersion: null,
                    StagedVersion: "1.3.0",
                    StagedChannel: UpdateChannel.Prerelease),
                SandvisorUpdateJsonContext.Default.UpdaterLocalState);
            File.WriteAllBytes(Path.Combine(legacyStagedCache, "updater-state.json"), legacyStagedJson);

            using (UpdateCoordinator stagedMigrated130 = CreateCoordinator("1.3.0", legacyStagedCache))
            {
                Assert.Equal(UpdateChannel.Prerelease, stagedMigrated130.CurrentSnapshot.Channel);
                UpdaterLocalState persisted = ReadPersistedState(legacyStagedCache);
                Assert.Equal(UpdateChannel.Prerelease, persisted.Channel);
                Assert.Null(persisted.StagedVersion);
                Assert.Null(persisted.StagedChannel);
            }

            // 2c. Legacy unpatched pre-release state reverting to an older Stable build (1.2.3 < 1.3.0-rc.1)
            //     does not lock Prerelease.
            string legacyDowngradeCache = Path.Combine(tempRoot, "legacy-downgrade");
            Directory.CreateDirectory(legacyDowngradeCache);
            File.WriteAllBytes(Path.Combine(legacyDowngradeCache, "updater-state.json"), legacyJson);

            using (UpdateCoordinator reverted123 = CreateCoordinator("1.2.3", legacyDowngradeCache))
            {
                Assert.Equal(UpdateChannel.Stable, reverted123.CurrentSnapshot.Channel);
                Assert.Null(ReadPersistedState(legacyDowngradeCache).Channel);
            }

            // 3. Explicit user opt-out (Prerelease -> Stable) is respected across the upgrade to Stable 1.3.0.
            string optOutCache = Path.Combine(tempRoot, "explicit-opt-out");
            using (UpdateCoordinator rc1 = CreateCoordinator("1.3.0-rc.1", optOutCache))
            {
                UpdateStateSnapshot switched = await rc1.UpdatePreferencesAsync(channel: UpdateChannel.Stable, cancellationToken: ct);
                Assert.Equal(UpdateChannel.Stable, switched.Channel);
                Assert.Equal(UpdateChannel.Stable, ReadPersistedState(optOutCache).Channel);
            }

            using (UpdateCoordinator stable130 = CreateCoordinator("1.3.0", optOutCache))
            {
                Assert.Equal(UpdateChannel.Stable, stable130.CurrentSnapshot.Channel);
                UpdateStateSnapshot snap = await stable130.CheckForUpdatesAsync(isManual: true, cancellationToken: ct);
                Assert.Equal(UpdatePhase.UpToDate, snap.Phase);
            }

            // 4. Fresh Stable install leaves Channel unset even when toggling AutoDownload, so manually installing
            //    a pre-release build later enters and persists Prerelease (and unsupported dev runs never clobber it).
            string stableToPreCache = Path.Combine(tempRoot, "stable-to-pre");
            using (UpdateCoordinator stable123 = CreateCoordinator("1.2.3", stableToPreCache))
            {
                Assert.Equal(UpdateChannel.Stable, stable123.CurrentSnapshot.Channel);
                Assert.Null(ReadPersistedState(stableToPreCache).Channel);

                UpdateStateSnapshot toggled = await stable123.UpdatePreferencesAsync(autoDownloadEnabled: false, cancellationToken: ct);
                Assert.Equal(UpdateChannel.Stable, toggled.Channel);
                Assert.False(toggled.AutoDownloadEnabled);
                Assert.Null(ReadPersistedState(stableToPreCache).Channel);
            }

            // An unsupported dev/portable pre-release run must not mutate the installed stable state file
            // (neither on startup nor via UpdatePreferencesAsync).
            using (UpdateCoordinator devPre = CreateCoordinator("1.4.0-rc.1", stableToPreCache, isSupported: false))
            {
                Assert.Equal(UpdatePhase.DisabledUnsupported, devPre.CurrentSnapshot.Phase);
                UpdateStateSnapshot ignoredPref = await devPre.UpdatePreferencesAsync(
                    channel: UpdateChannel.Prerelease,
                    autoCheckEnabled: false,
                    cancellationToken: ct);
                Assert.Equal(UpdatePhase.DisabledUnsupported, ignoredPref.Phase);
                UpdaterLocalState unchanged = ReadPersistedState(stableToPreCache);
                Assert.Null(unchanged.Channel);
                Assert.True(unchanged.AutoCheckEnabled);
                Assert.Equal("1.2.3", unchanged.LastRunningVersion);
            }

            using (UpdateCoordinator manualRc1 = CreateCoordinator("1.3.0-rc.1", stableToPreCache))
            {
                Assert.Equal(UpdateChannel.Prerelease, manualRc1.CurrentSnapshot.Channel);
                Assert.Equal(UpdateChannel.Prerelease, ReadPersistedState(stableToPreCache).Channel);
            }

            using (UpdateCoordinator graduated130 = CreateCoordinator("1.3.0", stableToPreCache))
            {
                Assert.Equal(UpdateChannel.Prerelease, graduated130.CurrentSnapshot.Channel);
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void AuthenticodeVerifierVerifyUpdatePackageOnRealSignedPeKeepsHandleOpenAndChecksIdentity()
    {
        string dotnetExe = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "dotnet",
            "dotnet.exe");
        if (!File.Exists(dotnetExe))
        {
            return;
        }

        string sha;
        using (FileStream fs = File.OpenRead(dotnetExe))
        {
            sha = Convert.ToHexStringLower(SHA256.HashData(fs));
        }

        // Using dotnet.exe as both reference and candidate exercises the full signed WinVerifyTrust +
        // WTHelperProvDataFromStateData + RFC 3161 timestamp + publisher match path with zero ObjectDisposedException,
        // then rejects cleanly at PE ProductName/OriginalFilename check because dotnet.exe is not Sandvisor Setup.
        UpdatePackageVerificationResult result = AuthenticodeVerifier.VerifyUpdatePackageFile(
            stagedFilePath: dotnetExe,
            referenceSignedBinaryPath: dotnetExe,
            expectedSha256: sha,
            expectedVersion: "99.0.0",
            currentInstalledVersion: "1.0.0",
            requestedChannel: UpdateChannel.Stable,
            checkOnlineRevocation: false,
            allowUnsignedDevOverride: false);

        Assert.False(result.IsValid);
        Assert.Equal("UnexpectedProduct", result.FailureCode);
    }

    [Fact]
    public void SetupOptionsAndToastActionParsingHandleUpdateModeFlags()
    {
        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string setupDll = Path.Combine(repoRoot, "src", "Sandvisor.Setup", "bin", "Release", "net10.0-windows", "Sandvisor.Setup.dll");
        if (!File.Exists(setupDll))
        {
            setupDll = Path.Combine(repoRoot, "src", "Sandvisor.Setup", "bin", "Debug", "net10.0-windows", "Sandvisor.Setup.dll");
        }

        Assert.True(File.Exists(setupDll), $"Expected built Sandvisor.Setup.dll at '{setupDll}'.");
        Assembly setupAsm = Assembly.LoadFrom(setupDll);
        Type setupOptionsType = setupAsm.GetType("Sandvisor.Setup.Engine.SetupOptions", throwOnError: true)!;
        MethodInfo parseMethod = setupOptionsType.GetMethod("Parse", BindingFlags.Public | BindingFlags.Static)!;

        object parsed = parseMethod.Invoke(null, [s_setupUpdateTestArgs])!;

        Assert.True((bool)setupOptionsType.GetProperty("Update")!.GetValue(parsed)!);
        Assert.Equal(4242, (int)setupOptionsType.GetProperty("WaitForPid")!.GetValue(parsed)!);
        Assert.True((bool)setupOptionsType.GetProperty("RelaunchUi")!.GetValue(parsed)!);
        Assert.False((bool)setupOptionsType.GetProperty("RelaunchTray")!.GetValue(parsed)!);
        Assert.Equal("zh-CN", (string?)setupOptionsType.GetProperty("InitialLanguage")!.GetValue(parsed));
        Assert.Equal("dark", (string?)setupOptionsType.GetProperty("InitialTheme")!.GetValue(parsed));

        ToastActivationPayload updatePayload = ToastXmlBuilder.ParseActivationArguments(
            ToastXmlBuilder.BuildOpenUpdatesArguments());
        Assert.Equal(ToastXmlBuilder.ActionOpenUpdates, updatePayload.Action);
        Assert.Null(updatePayload.SandboxId);

        ToastActivationPayload sandboxPayload = ToastXmlBuilder.ParseActivationArguments(
            ToastXmlBuilder.BuildLaunchArguments("sb-42"));
        Assert.Equal(ToastXmlBuilder.ActionOpenSandbox, sandboxPayload.Action);
        Assert.Equal("sb-42", sandboxPayload.SandboxId);
    }

    [AvaloniaFact]
    public async Task AvaloniaUiTopBarTriggerPriorityPopoverSettingsAndSafetyModalRenderAndBehaveCorrectly()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        SandvisorLocalizer.SetLanguage(SandvisorLocalizer.SimplifiedChineseLanguageCode);
        string? screenshotDir = Environment.GetEnvironmentVariable("SANDVISOR_CAPTURE_SCREENSHOTS");

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var seed = new SandvisorStateDocument(
            SchemaVersion: 3,
            Settings: new SandvisorGlobalSettings(
                DataRootPath: SandvisorConstants.DefaultDataRoot,
                UiLanguage: "zh-CN",
                UiTheme: "light",
                OnboardingCompleted: true,
                EnableSidebarMica: false),
            BaseImages:
            [
                new BaseImageRecord(
                    Id: "img-win11",
                    Name: "Windows 11 Pro",
                    EditionName: "Windows 11 Pro",
                    VhdxPath: @"C:\ProgramData\Sandvisor\base-images\img-win11.vhdx",
                    VirtualSizeBytes: 64L * 1024 * 1024 * 1024,
                    FileSizeBytes: 16L * 1024 * 1024 * 1024,
                    GuestUsername: "admin",
                    ProtectedPasswordBase64: "enc",
                    CreatedAtUtc: now,
                    GuestEnvironmentVersion: 2),
            ],
            Templates:
            [
                new SoftwareTemplateRecord(
                    Id: "tpl-default",
                    Name: "默认模板",
                    Description: "Default template",
                    BaseImageId: "img-win11",
                    VhdxPath: @"C:\ProgramData\Sandvisor\templates\tpl-default.vhdx",
                    InstalledSoftware: [],
                    IsSealedReadOnly: true,
                    CreatedAtUtc: now,
                    UpdatedAtUtc: now,
                    TemplateEnvironmentVersion: 2),
            ],
            Sandboxes:
            [
                new SandboxProfile(
                    Id: "sb-dev",
                    Name: "Dev Workspace",
                    TemplateId: "tpl-default",
                    LifecycleMode: LifecycleMode.Persistent,
                    ActiveVhdxPath: @"C:\ProgramData\Sandvisor\sandboxes\sb-dev.vhdx",
                    SavedStateFilePath: null,
                    Resources: new ResourceQuotaSettings(),
                    Gpu: new GpuSettings(GpuMode.Default),
                    Network: new NetworkProfileConfig(NetworkIsolationMode.InternetOnly),
                    Redirection: new DeviceRedirectionSettings(),
                    SharedFolders: [],
                    Snapshots: [],
                    BorderAccentHex: "#0066CC",
                    PinnedOnHome: true,
                    CreatedAtUtc: now,
                    LastUsedAtUtc: now),
            ]);

        var running = new List<RunningSandboxInfo>
        {
            new(
                SandboxId: "sb-dev",
                ComputeSystemId: "hcs-dev",
                Name: "Dev Workspace",
                LifecycleMode: LifecycleMode.Persistent,
                State: SandboxInstanceState.Running,
                ActiveWindowCount: 2,
                ActiveProcessCount: 4,
                LocalRdpTunnelPort: 3399,
                BorderAccentHex: "#0066CC",
                GuestUsername: "admin",
                ProtectedPasswordBase64: "enc",
                StartedAtUtc: now),
        };

        var backend = new FakeUpdateBackendClient(seed, running);
        using var rail = new FakeUpdateRailController();
        using var fakeUpdater = new FakeUpdateClientService(new UpdateStateSnapshot(
            Phase: UpdatePhase.UpToDate,
            Channel: UpdateChannel.Stable,
            AutoCheckEnabled: true,
            AutoDownloadEnabled: true,
            CurrentVersion: "1.3.0",
            LastCheckedUtc: DateTimeOffset.UtcNow));

        string isolatedSkillProfile = Path.Combine(Path.GetTempPath(), $"SandvisorUpdateUiSkills_{Guid.NewGuid():N}");
        Directory.CreateDirectory(isolatedSkillProfile);
        var isolatedSkillEnv = new AgentSkillEnvironment(
            userProfileDirectory: isolatedSkillProfile,
            getEnvironmentVariable: static _ => null,
            skillVersion: "1.3.0");

        using var viewModel = new MainViewModel(
            backend,
            rail,
            updateService: fakeUpdater,
            ownsUpdateService: false,
            agentSkillEnvironmentFactory: () => isolatedSkillEnv);
        var window = new MainWindow(viewModel, ownsViewModel: false, enableBackgroundPolling: false);
        window.Show();
        try
        {
            await viewModel.RefreshStateAsync(ct);
            PumpUi(window);

            // 1. UpToDate: Activity icon + green dot, no update card in popover.
            Assert.True(viewModel.IsTopBarStatusIconOnly);
            Assert.True(viewModel.IsTopBarStatusIconDotOn);
            Assert.False(viewModel.IsTopBarStatusIconDotBlue);
            Assert.False(viewModel.IsTopBarStatusUpdateReadyIcon);
            Assert.False(viewModel.HasStatusPopoverUpdateCard);

            // 2. Available (Prerelease, metered pause): Activity icon + Apple Pro Blue dot.
            fakeUpdater.Push(new UpdateStateSnapshot(
                Phase: UpdatePhase.Available,
                Channel: UpdateChannel.Prerelease,
                AutoCheckEnabled: true,
                AutoDownloadEnabled: true,
                CurrentVersion: "1.3.0",
                TargetVersion: "1.4.0-rc.1",
                TargetIsPrerelease: true,
                FileSizeBytes: 40_475_034,
                PausedForMeteredNetwork: true));
            PumpUi(window);

            Assert.True(viewModel.IsTopBarStatusIconOnly);
            Assert.True(viewModel.IsTopBarStatusIconDotBlue);
            Assert.False(viewModel.IsTopBarStatusUpdateReadyIcon);
            Assert.True(viewModel.HasStatusPopoverUpdateCard);
            Assert.True(viewModel.IsPopoverUpdateAvailable);

            viewModel.IsStatusPopoverOpen = true;
            PumpUi(window);
            CaptureFrameIfRequested(window, screenshotDir, "real-ui-01-available-light.png");

            // 3. Manual Downloading -> P4 Busy Pill.
            fakeUpdater.Push(new UpdateStateSnapshot(
                Phase: UpdatePhase.Downloading,
                Channel: UpdateChannel.Stable,
                AutoCheckEnabled: true,
                AutoDownloadEnabled: true,
                CurrentVersion: "1.3.0",
                TargetVersion: "1.4.0",
                FileSizeBytes: 40_265_318,
                DownloadedBytes: 25_769_803,
                ProgressPercent: 64,
                IsBackgroundDownload: false));
            PumpUi(window);

            Assert.True(viewModel.IsTopBarStatusBusyPill);
            Assert.False(viewModel.IsTopBarStatusIconOnly);
            Assert.False(viewModel.IsTopBarStatusUpdateReadyIcon);
            CaptureFrameIfRequested(window, screenshotDir, "real-ui-02-downloading-light.png");

            // 4. ReadyToRestart -> P5 CircleArrowUp icon transform (Light & Dark).
            fakeUpdater.Push(new UpdateStateSnapshot(
                Phase: UpdatePhase.ReadyToRestart,
                Channel: UpdateChannel.Stable,
                AutoCheckEnabled: true,
                AutoDownloadEnabled: true,
                CurrentVersion: "1.3.0",
                TargetVersion: "1.4.0",
                FileSizeBytes: 40_265_318,
                DownloadedBytes: 40_265_318,
                ProgressPercent: 100,
                StagedInstallerPath: @"C:\ProgramData\SandvisorUpdates\1.4.0\Sandvisor-Setup-1.4.0-win-x64.exe",
                StagedSha256: new string('d', 64)));
            PumpUi(window);

            Assert.True(viewModel.IsTopBarStatusUpdateReadyIcon);
            Assert.False(viewModel.IsTopBarStatusIconOnly);
            Assert.False(viewModel.IsTopBarStatusBusyPill);
            Assert.True(viewModel.IsPopoverUpdateReady);
            CaptureFrameIfRequested(window, screenshotDir, "real-ui-03-ready-light.png");

            // Dark mode with Tier B warning.
            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            fakeUpdater.Push(new UpdateStateSnapshot(
                Phase: UpdatePhase.ReadyToRestart,
                Channel: UpdateChannel.Prerelease,
                AutoCheckEnabled: true,
                AutoDownloadEnabled: true,
                CurrentVersion: "1.3.0",
                TargetVersion: "2.0.0-rc.1",
                TargetIsPrerelease: true,
                FileSizeBytes: 42_000_000,
                DownloadedBytes: 42_000_000,
                ProgressPercent: 100,
                MinimumSupportedTemplateEnvironmentVersion: 3,
                StagedInstallerPath: @"C:\ProgramData\SandvisorUpdates\2.0.0-rc.1\Sandvisor-Setup-2.0.0-rc.1-win-x64.exe",
                StagedSha256: new string('e', 64)));
            PumpUi(window);

            Assert.True(viewModel.HasUpdateTierBImpact);
            Assert.True(viewModel.ShowPopoverTierBWarning);
            CaptureFrameIfRequested(window, screenshotDir, "real-ui-04-ready-tierb-dark.png");

            // 5. Clicking Restart to Update with running sandboxes triggers Safety Gate B confirmation modal.
            await viewModel.RequestRestartToUpdateCommand.ExecuteAsync(null);
            PumpUi(window);
            Assert.True(viewModel.HasActiveDialog);
            Assert.Contains("Dev Workspace", viewModel.ActiveDialog!.Message, StringComparison.Ordinal);
            CaptureFrameIfRequested(window, screenshotDir, "real-ui-05-confirm-modal-dark.png");
            viewModel.ActiveDialog.ExecuteCancelCommand.Execute(null);
            PumpUi(window);

            // 6. Settings -> Updates section (Light & Dark themes scrolled to Updates + About, plus sticky search filter).
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            fakeUpdater.Push(new UpdateStateSnapshot(
                Phase: UpdatePhase.ReadyToRestart,
                Channel: UpdateChannel.Stable,
                AutoCheckEnabled: true,
                AutoDownloadEnabled: true,
                CurrentVersion: "1.3.0",
                TargetVersion: "1.4.0",
                FileSizeBytes: 40_265_318,
                DownloadedBytes: 40_265_318,
                ProgressPercent: 100,
                StagedInstallerPath: @"C:\ProgramData\SandvisorUpdates\1.4.0\Sandvisor-Setup-1.4.0-win-x64.exe",
                StagedSha256: new string('d', 64)));
            viewModel.NavigateSettingsCommand.Execute(null);
            PumpUi(window);

            ScrollViewer? settingsScroll = window.GetVisualDescendants()
                .OfType<ScrollViewer>()
                .FirstOrDefault(static sv => string.Equals(sv.Name, "SettingsScrollViewer", StringComparison.Ordinal));
            Assert.NotNull(settingsScroll);
            settingsScroll.Offset = new Avalonia.Vector(0, 10000);
            PumpUi(window);

            Assert.True(viewModel.Settings.IsUpdateChannelStable);
            Assert.True(viewModel.Settings.IsSettingsUpdateReady);
            CaptureFrameIfRequested(window, screenshotDir, "real-ui-06-settings-updates-light.png");

            viewModel.Settings.SetThemeDarkCommand.Execute(null);
            PumpUi(window);
            settingsScroll.Offset = new Avalonia.Vector(0, 10000);
            PumpUi(window);
            CaptureFrameIfRequested(window, screenshotDir, "real-ui-07-settings-updates-dark.png");

            // Settings sticky search indexes Software Updates (cross-language + single-row channel query).
            viewModel.Settings.SetThemeLightCommand.Execute(null);
            viewModel.Settings.SearchQuery = "更新";
            PumpUi(window);
            Assert.True(viewModel.Settings.Search.ShowSectionUpdates);
            Assert.True(viewModel.Settings.Search.IsUpdatesFirstVisible);
            Assert.False(viewModel.Settings.Search.ShowSectionGeneral);
            Assert.False(viewModel.Settings.Search.ShowSectionAbout);
            Assert.Equal(4, viewModel.Settings.Search.MatchCount);
            CaptureFrameIfRequested(window, screenshotDir, "real-ui-08-settings-search-updates-light.png");

            viewModel.Settings.SearchQuery = "prerelease";
            PumpUi(window);
            Assert.True(viewModel.Settings.Search.ShowSectionUpdates);
            Assert.True(viewModel.Settings.Search.ShowUpdateChannel);
            Assert.False(viewModel.Settings.Search.ShowUpdateAutoCheck);
            Assert.Equal(1, viewModel.Settings.Search.MatchCount);

            viewModel.Settings.ClearSearchCommand.Execute(null);
            PumpUi(window);
            Assert.Equal(34, viewModel.Settings.Search.MatchCount);

            // 7. P1 Service Offline strictly beats P4 Manual Download & P5 ReadyToRestart.
            backend.IsServiceConnected = false;
            await viewModel.RefreshStateAsync(ct);
            PumpUi(window);
            Assert.True(viewModel.IsTopBarStatusOfflinePill);
            Assert.False(viewModel.IsTopBarStatusUpdateReadyIcon);
            Assert.False(viewModel.IsTopBarStatusBusyPill);
        }
        finally
        {
            window.AllowExit = true;
            window.Close();
            try
            {
                if (Directory.Exists(isolatedSkillProfile))
                {
                    Directory.Delete(isolatedSkillProfile, recursive: true);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }

    [Fact]
    public async Task TrayBridgeUpdateClientApplyUpdateCompletesForegroundHandoffOverRealPipe()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string sid = PipeSecurityHelper.GetCurrentUserSid();
        string pipeName = $"SandvisorUpdateBridgeFg_{Guid.NewGuid():N}";
        TrayBridgeRequest? receivedRequest = null;

        using var bridgeServer = new TrayHostBridgeServer(
            pipeName,
            new SecurityIdentifier(sid),
            (request, _) =>
            {
                receivedRequest = request;
                return Task.FromResult(new TrayBridgeResponse(
                    RequestId: request.RequestId,
                    Success: true,
                    UpdateApplyStatus: (int)UpdateApplyLaunchStatus.Launched));
            },
            expectedClientPidProvider: () => Environment.ProcessId,
            enforceAuthenticodeGate: false);

        using var bridgeClient = new TrayHostBridgeClient(pipeName);
        Assert.True(bridgeClient.TryConnect(startReceiving: true));
        using var updateClient = new TrayBridgeUpdateClientService(bridgeClient, "1.3.0");

        UpdateApplyLaunchResult result = await updateClient.ApplyStagedUpdateAndRestartAsync("zh-CN", "dark", ct);

        Assert.Equal(UpdateApplyLaunchStatus.Launched, result.Status);
        Assert.NotNull(receivedRequest);
        Assert.Equal(TrayBridgeCommands.ApplyUpdateAndShutdown, receivedRequest.Command);
        Assert.Equal("zh-CN", receivedRequest.UiLanguage);
        Assert.Equal("dark", receivedRequest.UiTheme);

        // Disconnected/disposed bridge clients must return false cleanly without throwing ObjectDisposedException.
        bridgeClient.Dispose();
        Assert.False(bridgeClient.TryAllowSetForegroundWindowForServer());
    }

    public void Dispose()
    {
        SandvisorLocalizer.SetLanguage(_originalLanguage);
    }

    private static void PumpUi(Window window)
    {
        Dispatcher.UIThread.RunJobs();
        window.UpdateLayout();
        Dispatcher.UIThread.RunJobs();
    }

    private static void CaptureFrameIfRequested(Window window, string? outputDir, string fileName)
    {
        if (string.IsNullOrWhiteSpace(outputDir))
        {
            return;
        }

        Directory.CreateDirectory(outputDir);
        Thread.Sleep(180);
        AvaloniaHeadlessPlatform.ForceRenderTimerTick(2);
        PumpUi(window);
        using WriteableBitmap? frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        frame.Save(Path.Combine(outputDir, fileName), PngBitmapEncoderOptions.Default);
    }

    [Fact]
    public async Task CheckForUpdatesWithSkipAutoDownloadStopsAtAvailableWithoutToastOrErrorPollution()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string tempRoot = Path.Combine(Path.GetTempPath(), $"sandvisor-upd-skipdl-test-{Guid.NewGuid():N}");
        string localCache = Path.Combine(tempRoot, "local-cache");
        string stagingRoot = Path.Combine(tempRoot, "staging-root");
        string dataRoot = Path.Combine(tempRoot, "data-root");
        Directory.CreateDirectory(dataRoot);

        await using var server = new LoopbackUpdateHttpServer();
        byte[] payload = Encoding.UTF8.GetBytes("FAKE-SANDVISOR-SETUP-1.6.0-PAYLOAD");
        string sha = Convert.ToHexStringLower(SHA256.HashData(payload));
        server.SetAsset("/releases/download/v1.6.0/Sandvisor-Setup-1.6.0-win-x64.exe", payload);
        server.SetChannelManifest("stable", new UpdateManifest(
            SchemaVersion: 1,
            Channel: "stable",
            Version: "1.6.0",
            PublishedAtUtc: DateTimeOffset.UtcNow,
            MinWindowsBuild: 22000,
            MinimumSupportedBaseImageFormatVersion: 2,
            MinimumSupportedTemplateEnvironmentVersion: 2,
            Asset: new UpdateAssetInfo("Sandvisor-Setup-1.6.0-win-x64.exe", payload.Length, sha)), "\"etag-stable-160\"");

        var feedClient = new UpdateFeedClient(
            feedBaseUrl: $"{server.BaseUrl}/updates/",
            downloadBaseUrl: $"{server.BaseUrl}/releases/download/",
            allowInsecureLoopbackForTesting: true);

        int stageCalls = 0;
        int backgroundNotificationCount = 0;
        using var stager = new UpdateStagingCoordinator(
            dataRoot: dataRoot,
            stagingRoot: stagingRoot,
            serviceExecutablePath: string.Empty,
            currentServiceVersion: "1.5.0",
            allowUnsignedDevOverride: true);

        CallerIdentityInfo caller = new(
            ProcessId: Environment.ProcessId,
            Sid: PipeSecurityHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false,
            SessionId: 1,
            ProcessCreationTimeUtcTicks: DateTimeOffset.UtcNow.UtcTicks,
            ProcessImagePath: Environment.ProcessPath);

        using var coordinator = new UpdateCoordinator(
            currentVersion: "1.5.0",
            stagePackageAsync: async (req, token) =>
            {
                Interlocked.Increment(ref stageCalls);
                IpcResponse resp = await stager.HandleStageVerifiedUpdatePackageAsync("req-skipdl", req, caller, token);
                return new UpdateStageOutcome(resp.Success, resp.StagedUpdateInstallerPath, resp.ErrorMessage);
            },
            isServiceConnected: () => true,
            localCacheDirectory: localCache,
            isSupportedInstallOverride: true,
            feedClient: feedClient,
            isMeteredNetwork: () => false,
            currentWindowsBuild: () => 26100,
            freeDiskBytesProvider: _ => 4L * 1024 * 1024 * 1024,
            enableAutoScheduling: false,
            expectedStagingRoot: stagingRoot);

        coordinator.BackgroundUpdateNotifiable += _ => Interlocked.Increment(ref backgroundNotificationCount);

        try
        {
            Assert.True(coordinator.CurrentSnapshot.AutoDownloadEnabled);

            // 1. OOBE pre-check (isManual: false, skipAutoDownload: true) stops cleanly at Available
            //    without starting auto-download or firing a duplicate native toast.
            UpdateStateSnapshot snap = await coordinator.CheckForUpdatesAsync(
                isManual: false,
                skipAutoDownload: true,
                cancellationToken: ct);
            Assert.Equal(UpdatePhase.Available, snap.Phase);
            Assert.Equal("1.6.0", snap.TargetVersion);
            Assert.False(snap.PausedForMeteredNetwork);
            Assert.False(snap.PausedForLowDiskSpace);
            Assert.False(snap.PausedForServiceOffline);
            Assert.Equal(0, Volatile.Read(ref stageCalls));
            Assert.Equal(0, Volatile.Read(ref backgroundNotificationCount));

            // 2. Explicit user download afterward succeeds and stages normally.
            UpdateStateSnapshot ready = await coordinator.DownloadCurrentUpdateAsync(isBackground: false, ct);
            Assert.Equal(UpdatePhase.ReadyToRestart, ready.Phase);
            Assert.Equal(1, Volatile.Read(ref stageCalls));

            // 3. Offline/unreachable feed during silent OOBE check does not pollute state with UpdatePhase.Error.
            var unreachableFeed = new UpdateFeedClient(
                feedBaseUrl: "http://127.0.0.1:1/updates/",
                downloadBaseUrl: "http://127.0.0.1:1/releases/download/",
                allowInsecureLoopbackForTesting: true);
            using var offlineCoordinator = new UpdateCoordinator(
                currentVersion: "1.5.0",
                stagePackageAsync: (_, _) => Task.FromResult(new UpdateStageOutcome(false, ErrorMessage: "unused")),
                isServiceConnected: () => true,
                localCacheDirectory: Path.Combine(tempRoot, "offline-cache"),
                isSupportedInstallOverride: true,
                feedClient: unreachableFeed,
                enableAutoScheduling: false,
                expectedStagingRoot: stagingRoot);

            UpdateStateSnapshot offlineSnap = await offlineCoordinator.CheckForUpdatesAsync(
                isManual: false,
                skipAutoDownload: true,
                cancellationToken: ct);
            Assert.Equal(UpdatePhase.Idle, offlineSnap.Phase);

            // 4. Explicit user Retry (isManual: true, skipAutoDownload: true) surfaces UpdatePhase.Error when offline.
            UpdateStateSnapshot manualOfflineSnap = await offlineCoordinator.CheckForUpdatesAsync(
                isManual: true,
                skipAutoDownload: true,
                cancellationToken: ct);
            Assert.Equal(UpdatePhase.Error, manualOfflineSnap.Phase);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public async Task Round3AuthenticodeVerifierEnforcesRootThumbprintPinningAndOfflinePhase1BeforeOnlineRevocation()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorR3Auth_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);

        try
        {
            // 1. R3-06: IsMatchingPublisher accepts exact leaf thumbprint OR matching Subject + IssuerOrg + non-empty RootSha256Thumbprint,
            //    and REJECTS different leaf cert with missing or mismatched RootSha256Thumbprint.
            const string LeafA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
            const string LeafB = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
            const string RootCertum = "1111111111111111111111111111111111111111111111111111111111111111";
            const string RootRogue = "2222222222222222222222222222222222222222222222222222222222222222";

            var refSigner = new SignerIdentity(
                Sha256Thumbprint: LeafA,
                NormalizedSubject: "CN=Open Source Developer, O=Open Source Developer, C=US",
                IssuerOrganization: "Certum",
                RootSha256Thumbprint: RootCertum);

            // Same leaf thumbprint matches directly.
            Assert.True(AuthenticodeVerifier.IsMatchingPublisher(refSigner, refSigner));

            // Annual leaf cert renewal under the SAME Root CA thumbprint + Subject + IssuerOrg matches.
            var renewedSameRoot = refSigner with { Sha256Thumbprint = LeafB };
            Assert.True(AuthenticodeVerifier.IsMatchingPublisher(refSigner, renewedSameRoot));

            // Different Root CA thumbprint with identical Subject + IssuerOrg MUST be rejected.
            var forgedOtherRoot = refSigner with { Sha256Thumbprint = LeafB, RootSha256Thumbprint = RootRogue };
            Assert.False(AuthenticodeVerifier.IsMatchingPublisher(refSigner, forgedOtherRoot));

            // Missing RootSha256Thumbprint on either side MUST fail closed for fallback matching.
            var missingCandidateRoot = refSigner with { Sha256Thumbprint = LeafB, RootSha256Thumbprint = null };
            Assert.False(AuthenticodeVerifier.IsMatchingPublisher(refSigner, missingCandidateRoot));
            var missingRefRoot = refSigner with { RootSha256Thumbprint = null };
            Assert.False(AuthenticodeVerifier.IsMatchingPublisher(missingRefRoot, renewedSameRoot));

            // Real Windows signed PE extracts a non-empty 64-hex RootSha256Thumbprint from its verified trust chain.
            string realSignedPe = Sandvisor.Tests.Helpers.PeTestHelper.ResolveEmbeddedSignedWindowsPePath();
            SignerIdentity? realIdentity = AuthenticodeVerifier.TryGetVerifiedSignerIdentity(realSignedPe);
            Assert.NotNull(realIdentity);
            Assert.False(string.IsNullOrWhiteSpace(realIdentity.RootSha256Thumbprint));
            Assert.Equal(64, realIdentity.RootSha256Thumbprint!.Length);

            // 2. R3-07c: VerifyUpdatePackageFile executes Phase 1 offline verification (trust + publisher + PE identity)
            //    and rejects unsigned or mismatched binaries immediately without needing online revocation.
            string unsignedCopy = Path.Combine(tempRoot, "Sandvisor-Setup-9.9.9-win-x64.exe");
            byte[] strippedBytes = PeAuthenticodeStripper.StripToBytes(await File.ReadAllBytesAsync(realSignedPe, ct));
            await File.WriteAllBytesAsync(unsignedCopy, strippedBytes, ct);
            string unsignedSha = Convert.ToHexStringLower(SHA256.HashData(strippedBytes));

            UpdatePackageVerificationResult unsignedResult = AuthenticodeVerifier.VerifyUpdatePackageFile(
                stagedFilePath: unsignedCopy,
                referenceSignedBinaryPath: realSignedPe,
                expectedSha256: unsignedSha,
                expectedVersion: "9.9.9",
                currentInstalledVersion: "1.5.0",
                requestedChannel: UpdateChannel.Stable,
                checkOnlineRevocation: true,
                allowUnsignedDevOverride: false);
            Assert.False(unsignedResult.IsValid);
            Assert.Equal("InvalidSignature", unsignedResult.FailureCode);

            // A validly signed non-Sandvisor Windows binary (matching realSignedPe publisher) must fail on
            // PE identity check in Phase 1 (before any Phase 2 online revocation call).
            string wrongPeCopy = Path.Combine(tempRoot, "wrong-pe-9.9.9.exe");
            File.Copy(realSignedPe, wrongPeCopy, overwrite: true);
            string wrongPeSha = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(wrongPeCopy, ct)));

            UpdatePackageVerificationResult wrongPeResult = AuthenticodeVerifier.VerifyUpdatePackageFile(
                stagedFilePath: wrongPeCopy,
                referenceSignedBinaryPath: realSignedPe,
                expectedSha256: wrongPeSha,
                expectedVersion: "9.9.9",
                currentInstalledVersion: "1.5.0",
                requestedChannel: UpdateChannel.Stable,
                checkOnlineRevocation: true,
                allowUnsignedDevOverride: false);
            Assert.False(wrongPeResult.IsValid);
            Assert.Equal("UnexpectedProduct", wrongPeResult.FailureCode);
        }
        finally
        {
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

    private sealed class LoopbackUpdateHttpServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;
        private readonly Dictionary<string, (string Json, string ETag)> _manifests = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, byte[]> _assets = new(StringComparer.OrdinalIgnoreCase);
        private int _notModifiedCount;

        public LoopbackUpdateHttpServer()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            BaseUrl = $"http://127.0.0.1:{port}";
            _acceptLoop = Task.Run(AcceptLoopAsync);
        }

        public string BaseUrl { get; }

        public int NotModifiedCount => Volatile.Read(ref _notModifiedCount);

        public void SetChannelManifest(string channel, UpdateManifest manifest, string etag)
        {
            string json = JsonSerializer.Serialize(manifest, SandvisorUpdateJsonContext.Default.UpdateManifest);
            lock (_manifests)
            {
                _manifests[$"/updates/{channel}.json"] = (json, etag);
            }
        }

        public void SetAsset(string path, byte[] bytes)
        {
            lock (_assets)
            {
                _assets[path] = bytes;
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync();
            _listener.Stop();
            try
            {
                await _acceptLoop;
            }
            catch (OperationCanceledException)
            {
            }

            _cts.Dispose();
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException)
                {
                    break;
                }

                _ = Task.Run(() => HandleClientAsync(client));
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            await using (NetworkStream stream = client.GetStream())
            using (var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true))
            {
                string? requestLine = await reader.ReadLineAsync(_cts.Token);
                if (string.IsNullOrWhiteSpace(requestLine))
                {
                    return;
                }

                string[] tokens = requestLine.Split(' ');
                string path = tokens.Length >= 2 ? tokens[1] : "/";
                string? ifNoneMatch = null;
                while (true)
                {
                    string? header = await reader.ReadLineAsync(_cts.Token);
                    if (string.IsNullOrEmpty(header))
                    {
                        break;
                    }

                    if (header.StartsWith("If-None-Match:", StringComparison.OrdinalIgnoreCase))
                    {
                        ifNoneMatch = header["If-None-Match:".Length..].Trim();
                    }
                }

                (string Json, string ETag) manifestEntry;
                bool isManifest;
                lock (_manifests)
                {
                    isManifest = _manifests.TryGetValue(path, out manifestEntry);
                }

                if (isManifest)
                {
                    if (!string.IsNullOrEmpty(ifNoneMatch) && string.Equals(ifNoneMatch, manifestEntry.ETag, StringComparison.Ordinal))
                    {
                        Interlocked.Increment(ref _notModifiedCount);
                        byte[] resp304 = Encoding.ASCII.GetBytes($"HTTP/1.1 304 Not Modified\r\nETag: {manifestEntry.ETag}\r\nConnection: close\r\n\r\n");
                        await stream.WriteAsync(resp304, _cts.Token);
                        return;
                    }

                    byte[] body = Encoding.UTF8.GetBytes(manifestEntry.Json);
                    byte[] headers = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {manifestEntry.ETag}\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(headers, _cts.Token);
                    await stream.WriteAsync(body, _cts.Token);
                    return;
                }

                byte[]? assetBytes;
                lock (_assets)
                {
                    _ = _assets.TryGetValue(path, out assetBytes);
                }

                if (assetBytes is not null)
                {
                    byte[] headers = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {assetBytes.Length}\r\nConnection: close\r\n\r\n");
                    await stream.WriteAsync(headers, _cts.Token);
                    await stream.WriteAsync(assetBytes, _cts.Token);
                    return;
                }

                byte[] resp404 = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(resp404, _cts.Token);
            }
        }
    }

    private sealed class FakeUpdateClientService : IUpdateClientService
    {
        private UpdateStateSnapshot _snapshot;

        public event Action<UpdateStateSnapshot>? StateChanged;

        public FakeUpdateClientService(UpdateStateSnapshot initial) => _snapshot = initial;

        public UpdateStateSnapshot CurrentSnapshot => _snapshot;

        public void Push(UpdateStateSnapshot next)
        {
            _snapshot = next;
            StateChanged?.Invoke(next);
        }

        public Task<UpdateStateSnapshot> RefreshStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult(_snapshot);
        public Task<UpdateStateSnapshot> CheckForUpdatesAsync(bool isManual = true, bool skipAutoDownload = false, CancellationToken cancellationToken = default) => Task.FromResult(_snapshot);
        public Task<UpdateStateSnapshot> DownloadUpdateAsync(CancellationToken cancellationToken = default) => Task.FromResult(_snapshot);
        public Task CancelDownloadAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<UpdateStateSnapshot> SkipUpdateAsync(CancellationToken cancellationToken = default) => Task.FromResult(_snapshot);

        public Task<UpdateStateSnapshot> UpdatePreferencesAsync(
            UpdateChannel? channel = null,
            bool? autoCheckEnabled = null,
            bool? autoDownloadEnabled = null,
            CancellationToken cancellationToken = default)
        {
            _snapshot = _snapshot with
            {
                Channel = channel ?? _snapshot.Channel,
                AutoCheckEnabled = autoCheckEnabled ?? _snapshot.AutoCheckEnabled,
                AutoDownloadEnabled = autoDownloadEnabled ?? _snapshot.AutoDownloadEnabled,
            };
            StateChanged?.Invoke(_snapshot);
            return Task.FromResult(_snapshot);
        }

        public Task<UpdateApplyLaunchResult> ApplyStagedUpdateAndRestartAsync(
            string? language,
            string? theme,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(new UpdateApplyLaunchResult(UpdateApplyLaunchStatus.UserCancelled));

        public void ClearJustUpdatedFlag() { }
        public void Dispose() { }
    }

    private sealed class FakeUpdateBackendClient(SandvisorStateDocument state, IReadOnlyList<RunningSandboxInfo> running)
        : ISandvisorBackendClient
    {
        private bool _connected = true;

        public event Action<bool>? ConnectionStateChanged;

        public bool IsServiceConnected
        {
            get => _connected;
            set
            {
                if (_connected != value)
                {
                    _connected = value;
                    ConnectionStateChanged?.Invoke(value);
                }
            }
        }

        public Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken = default)
        {
            if (!_connected)
            {
                return Task.FromResult(new IpcResponse(request.RequestId, false, "Service offline"));
            }

            if (request.Command == IpcCommands.GetStatus)
            {
                return Task.FromResult(new IpcResponse(
                    RequestId: request.RequestId,
                    Success: true,
                    State: state,
                    RunningSandboxes: running,
                    StandbyStatus: new WarmStandbyStatus(true, true, "tpl-default", "默认模板", "standby-1", 512)));
            }

            return Task.FromResult(new IpcResponse(request.RequestId, true, State: state));
        }

        public Task<IReadOnlyList<HostVpnAdapterInfo>> EnumerateHostVpnAdaptersAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<HostVpnAdapterInfo>>([]);

        public Task<bool> RequestAdminSessionAsync(CancellationToken cancellationToken = default) => Task.FromResult(false);

        public Task RevokeAdminSessionAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class FakeUpdateRailController : IRailSessionController
    {
#pragma warning disable CS0067
        public event Action<string, int>? WindowCountChanged;
        public event Action<string, string>? SessionError;
        public event Action<string, int, int>? SessionDisconnected;
#pragma warning restore CS0067

        public Task ConnectAndLaunchAsync(
            RunningSandboxInfo sandbox,
            DeviceRedirectionSettings redirection,
            string? guestExecutablePath,
            string? guestFilePath,
            string? guestWorkingDirectory,
            string? arguments,
            CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task DisconnectSandboxAsync(string sandboxId) => Task.CompletedTask;
        public void UpdateBorderColor(string sandboxId, string accentColorHex, string? sandboxLabel = null) { }
        public int GetTrackedWindowCount(string sandboxId) => 0;
        public Task ReconcileRunningSandboxesAsync(IReadOnlySet<string> activeSandboxIds, bool includeMaintenance = false) => Task.CompletedTask;
        public void SetDebugLoggingEnabled(bool enabled) { }
        public void Dispose() { }
    }
}
