using System.Diagnostics;
using System.Globalization;
using System.Security;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Manages WinGet readiness, elevated user-context package installation/upgrade/uninstall,
/// and dual-source installed-software + native PE icon scanning inside the guest VM.
/// </summary>
internal sealed partial class GuestSoftwareManager
{
    private const string DesktopAppInstallerFamilyName = "Microsoft.DesktopAppInstaller_8wekyb3d8bbwe";
    private const string UninstallSubKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string WinGetSettingsJson = "{\"$schema\":\"https://aka.ms/winget-settings.schema.json\",\"network\":{\"downloader\":\"wininet\"},\"telemetry\":{\"disable\":true}}";
    private const int MaxInventoryEntries = 256;
    private const int MaxIconExtractCount = 64;
    private const int SoftwareIconSize = 96;
    private const int MaxDiagnosticTailChars = 4096;

    private static readonly string[] s_ignoredPublisherTokens =
    [
        "WinFsp",
    ];

    private static readonly string[] s_ignoredNamePrefixes =
    [
        "Microsoft Edge Update",
        "Microsoft Edge WebView2",
        "Google Update",
        "Mozilla Maintenance Service",
        "Microsoft Update Health Tools",
        "Update for Windows",
        "WinFsp",
        "Microsoft .Net Native ",
        "Microsoft Visual C++ 2015 UWP",
        "Microsoft.UI.Xaml.",
        "WindowsAppRuntime.",
        "Microsoft.WindowsAppRuntime.",
        "Microsoft.VCLibs.",
    ];

    private static readonly string[] s_ignoredExactDisplayNames =
    [
        "App Installer",
    ];

    private static readonly string[] s_ignoredWingetIds =
    [
        "WinFsp.WinFsp",
        "Microsoft.AppInstaller",
        "Microsoft.EdgeWebView2Runtime",
        "Microsoft.Services.Store.Engagement",
    ];

    private static readonly string[] s_ignoredWingetIdPrefixes =
    [
        "Microsoft.VCLibs.",
        "Microsoft.UI.Xaml.",
        "Microsoft.WindowsAppRuntime.",
        "Microsoft.DotNet.Native.",
        "Microsoft.NET.Native.",
        "Microsoft.DirectX.",
    ];

    // Windows 11 inbox preinstalled apps shown under the collapsible "Windows built-in apps"
    // disclosure rather than the user-installed list (note Microsoft.WindowsTerminal is
    // intentionally excluded here because it is a curated Store app users manage/update directly).
    private static readonly string[] s_builtInWingetIds =
    [
        "Microsoft.Edge",
        "Microsoft.Teams",
        "Microsoft.Outlook",
        "Microsoft.365Copilot",
        "Microsoft.WindowsNotepad",
        "Microsoft.Paint",
        "Microsoft.WindowsCalculator",
        "Microsoft.WindowsCamera",
        "Microsoft.ScreenSketch",
        "Microsoft.WindowsAlarms",
        "Microsoft.WindowsSoundRecorder",
        "Microsoft.WindowsFeedbackHub",
        "Microsoft.GetHelp",
        "Microsoft.Getstarted",
        "Microsoft.YourPhone",
        "Microsoft.Todos",
        "Microsoft.BingNews",
        "Microsoft.BingWeather",
        "Microsoft.ZuneMusic",
        "Microsoft.ZuneVideo",
        "Microsoft.GamingApp",
        "Microsoft.Clipchamp",
        "Microsoft.Whiteboard",
        "Microsoft.PowerAutomateDesktop",
        "Microsoft.People",
        "Microsoft.WindowsStore",
        "Microsoft.QuickAssist",
    ];

    private static readonly string[] s_builtInWingetIdPrefixes =
    [
        "Microsoft.Xbox",
    ];

    private static readonly string[] s_builtInDisplayNames =
    [
        "Microsoft Edge",
        "Windows Notepad",
        "Paint",
        "Microsoft Teams",
        "Outlook for Windows",
        "Microsoft 365 Copilot",
    ];

    private readonly GuestCommandExecutor _commandExecutor;
    private readonly Func<bool> _isGuestServiceRuntime;
    private readonly ILogger? _logger;

    public GuestSoftwareManager(
        GuestCommandExecutor commandExecutor,
        Func<bool> isGuestServiceRuntime,
        ILogger? logger = null)
    {
        _commandExecutor = commandExecutor;
        _isGuestServiceRuntime = isGuestServiceRuntime;
        _logger = logger;
    }

    public async Task<GuestWinGetReadyResult> EnsureWinGetReadyAsync(
        GuestWinGetBootstrapRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        string profileRoot = _commandExecutor.ResolveUserProfileForSoftware(
            request.GuestUsername,
            request.GuestPassword);

        // Legacy baseline-v3 templates booted with DoSvc cached as Disabled in SCM, which causes
        // AppXDeploymentServer StagePackageAsync(https://...) to fail with 0x80070422 on all MSIX
        // installs/upgrades. Restore Start=3 and signal a one-time maintenance VM reboot if needed.
        bool requiresRebootForServices = _isGuestServiceRuntime()
            && GuestBackgroundHardening.EnsureDeliveryOptimizationEnabledForAppX();

        // Configure WinGet downloader = wininet so non-MSIX downloads also stay reliable.
        WriteWinGetWinInetSettingsBestEffort(profileRoot);

        string? wingetExe = ResolveWingetExecutablePath(profileRoot);
        if (wingetExe is not null)
        {
            (bool ok, string? version) = await ProbeWingetAsync(
                wingetExe,
                request.GuestUsername,
                request.GuestPassword,
                cancellationToken).ConfigureAwait(false);
            if (ok)
            {
                return new GuestWinGetReadyResult(
                    IsReady: true,
                    WingetExecutablePath: wingetExe,
                    WingetVersion: version,
                    BootstrappedNow: false,
                    RequiresRebootForServices: requiresRebootForServices);
            }
        }

        bool bootstrapped = false;
        var diag = new StringBuilder();

        // Step 1: Fast local AppX re-registration of inbox DesktopAppInstaller.
        cancellationToken.ThrowIfCancellationRequested();
        GuestCommandExecutor.BufferedExecResult regResult = await _commandExecutor.RunBufferedAsync(
            commandArgs:
            [
                "Add-AppxPackage -RegisterByFamilyName -MainPackage " + DesktopAppInstallerFamilyName,
            ],
            guestUsername: request.GuestUsername,
            guestPassword: request.GuestPassword,
            elevated: true,
            shell: ExecShellModes.PowerShell,
            timeoutSeconds: Math.Clamp(request.TimeoutSeconds, 30, 300),
            preferInteractiveSession: true,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        AppendDiag(diag, "RegisterByFamilyName", regResult);
        cancellationToken.ThrowIfCancellationRequested();

        WriteWinGetWinInetSettingsBestEffort(profileRoot);
        wingetExe = ResolveWingetExecutablePath(profileRoot);
        if (wingetExe is not null)
        {
            (bool ok, string? version) = await ProbeWingetAsync(
                wingetExe,
                request.GuestUsername,
                request.GuestPassword,
                cancellationToken).ConfigureAwait(false);
            if (ok)
            {
                return new GuestWinGetReadyResult(
                    IsReady: true,
                    WingetExecutablePath: wingetExe,
                    WingetVersion: version,
                    BootstrappedNow: true,
                    RequiresRebootForServices: requiresRebootForServices);
            }
        }

        // Step 2: Install host-verified staged offline AppX/MSIX packages (VCLibs, UI.Xaml, DesktopAppInstaller).
        if (request.StagedPackageGuestPaths is { Count: > 0 } stagedPaths)
        {
            for (int i = 0; i < stagedPaths.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string pkgPath = stagedPaths[i]?.Trim() ?? string.Empty;
                if (string.IsNullOrWhiteSpace(pkgPath)
                    || !WingetIdValidator.IsSafeBootstrapFileName(Path.GetFileName(pkgPath))
                    || !File.Exists(pkgPath))
                {
                    continue;
                }

                string[] appxEnv = [$"SV_APPX_PATH={pkgPath}"];
                GuestCommandExecutor.BufferedExecResult addRes = await _commandExecutor.RunBufferedAsync(
                    commandArgs:
                    [
                        "Add-AppxPackage -LiteralPath $env:SV_APPX_PATH -ForceApplicationShutdown",
                    ],
                    guestUsername: request.GuestUsername,
                    guestPassword: request.GuestPassword,
                    elevated: true,
                    shell: ExecShellModes.PowerShell,
                    timeoutSeconds: Math.Clamp(request.TimeoutSeconds, 60, 300),
                    environmentVariables: appxEnv,
                    preferInteractiveSession: true,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                AppendDiag(diag, Path.GetFileName(pkgPath), addRes);
                bootstrapped = true;
            }

            cancellationToken.ThrowIfCancellationRequested();
            WriteWinGetWinInetSettingsBestEffort(profileRoot);
            wingetExe = ResolveWingetExecutablePath(profileRoot);
            if (wingetExe is not null)
            {
                (bool ok, string? version) = await ProbeWingetAsync(
                    wingetExe,
                    request.GuestUsername,
                    request.GuestPassword,
                    cancellationToken).ConfigureAwait(false);
                if (ok)
                {
                    return new GuestWinGetReadyResult(
                        IsReady: true,
                        WingetExecutablePath: wingetExe,
                        WingetVersion: version,
                        BootstrappedNow: bootstrapped,
                        RequiresRebootForServices: requiresRebootForServices);
                }
            }
        }

        return new GuestWinGetReadyResult(
            IsReady: false,
            WingetExecutablePath: wingetExe,
            BootstrappedNow: bootstrapped,
            DiagnosticMessage: TruncateTail(diag.ToString(), MaxDiagnosticTailChars),
            RequiresRebootForServices: requiresRebootForServices);
    }

    public async Task<GuestSoftwareOpResult> RunWinGetPackageOpAsync(
        GuestSoftwareOpRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (!WingetIdValidator.TryNormalize(request.WingetId, out string wingetId))
        {
            return new GuestSoftwareOpResult(
                WingetId: request.WingetId ?? string.Empty,
                Kind: request.Kind,
                Succeeded: false,
                ExitCode: -1,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                DiagnosticTail: $"Invalid WinGet package ID '{request.WingetId}'.");
        }

        string profileRoot = _commandExecutor.ResolveUserProfileForSoftware(
            request.GuestUsername,
            request.GuestPassword);
        WriteWinGetWinInetSettingsBestEffort(profileRoot);

        string? wingetExe = !string.IsNullOrWhiteSpace(request.WingetExecutablePath)
            && File.Exists(request.WingetExecutablePath)
            ? request.WingetExecutablePath
            : ResolveWingetExecutablePath(profileRoot);

        if (string.IsNullOrWhiteSpace(wingetExe))
        {
            return new GuestSoftwareOpResult(
                WingetId: wingetId,
                Kind: request.Kind,
                Succeeded: false,
                ExitCode: -1,
                ErrorCode: IpcErrorCodes.PreconditionFailed,
                DiagnosticTail: "winget.exe was not found in the guest user session.");
        }

        string verb = request.Kind switch
        {
            TemplateSoftwareOperationKind.Upgrade => "upgrade",
            TemplateSoftwareOperationKind.Uninstall => "uninstall",
            _ => "install",
        };

        List<string> args =
        [
            wingetExe,
            verb,
            "--id",
            wingetId,
            "-e",
            "--source",
            "winget",
            "--silent",
            "--disable-interactivity",
            "--accept-source-agreements",
        ];

        if (request.Kind is TemplateSoftwareOperationKind.Install or TemplateSoftwareOperationKind.Upgrade)
        {
            args.Add("--accept-package-agreements");
        }

        var sw = Stopwatch.StartNew();
        GuestCommandExecutor.BufferedExecResult exec = await _commandExecutor.RunBufferedAsync(
            commandArgs: args,
            guestUsername: request.GuestUsername,
            guestPassword: request.GuestPassword,
            elevated: true,
            shell: null,
            timeoutSeconds: Math.Clamp(request.TimeoutSeconds, 60, 1800),
            maxOutputKb: 512,
            preferInteractiveSession: true,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        sw.Stop();

        string combinedOutput = SanitizeConsoleOutput(exec.Stdout, exec.Stderr);
        if (exec.Canceled)
        {
            return new GuestSoftwareOpResult(
                WingetId: wingetId,
                Kind: request.Kind,
                Succeeded: false,
                ExitCode: exec.ExitCode,
                ErrorCode: IpcErrorCodes.OperationCanceled,
                DiagnosticTail: combinedOutput,
                DurationMs: sw.ElapsedMilliseconds);
        }

        if (exec.TimedOut)
        {
            return new GuestSoftwareOpResult(
                WingetId: wingetId,
                Kind: request.Kind,
                Succeeded: false,
                ExitCode: exec.ExitCode,
                ErrorCode: IpcErrorCodes.Timeout,
                DiagnosticTail: combinedOutput,
                DurationMs: sw.ElapsedMilliseconds);
        }

        bool succeeded = WingetExitCodes.IsSuccessForOperation(
            exec.ExitCode,
            request.Kind,
            out bool alreadyUpToDate,
            out bool requiresReboot);

        string? installedVersion = null;
        if (succeeded && request.Kind != TemplateSoftwareOperationKind.Uninstall)
        {
            installedVersion = await TryQuerySingleWingetInstalledVersionAsync(
                wingetExe,
                wingetId,
                request.GuestUsername,
                request.GuestPassword,
                cancellationToken).ConfigureAwait(false);
        }

        return new GuestSoftwareOpResult(
            WingetId: wingetId,
            Kind: request.Kind,
            Succeeded: succeeded,
            ExitCode: exec.ExitCode,
            AlreadyUpToDate: alreadyUpToDate,
            RequiresReboot: requiresReboot,
            InstalledVersion: installedVersion,
            ErrorCode: succeeded ? null : $"0x{unchecked((uint)exec.ExitCode):X8}",
            DiagnosticTail: combinedOutput,
            DurationMs: sw.ElapsedMilliseconds);
    }

    public async Task<GuestInstalledSoftwareScanResult> ScanInstalledSoftwareAsync(
        GuestSoftwareScanRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        string effectiveUsername = string.IsNullOrWhiteSpace(request.GuestUsername)
            ? SandvisorConstants.DefaultGuestUsername
            : request.GuestUsername.Trim();

        string profileRoot = _commandExecutor.ResolveUserProfileForSoftware(
            effectiveUsername,
            request.GuestPassword);

        // Best-effort winget list mapping (gives canonical WingetId + Version for Store & matched manual apps).
        Dictionary<string, (string WingetId, string? Version)> wingetByName = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string?> wingetById = new(StringComparer.OrdinalIgnoreCase);
        string? wingetExe = !string.IsNullOrWhiteSpace(request.WingetExecutablePath)
            && File.Exists(request.WingetExecutablePath)
            ? request.WingetExecutablePath
            : ResolveWingetExecutablePath(profileRoot);

        if (wingetExe is not null && !string.IsNullOrEmpty(request.GuestPassword))
        {
            await PopulateWingetListMapBestEffortAsync(
                wingetExe,
                effectiveUsername,
                request.GuestPassword,
                wingetByName,
                wingetById,
                cancellationToken).ConfigureAwait(false);
        }

        var skipIconIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (request.SkipIconWingetIds is not null)
        {
            for (int i = 0; i < request.SkipIconWingetIds.Count; i++)
            {
                if (!string.IsNullOrWhiteSpace(request.SkipIconWingetIds[i]))
                {
                    skipIconIds.Add(request.SkipIconWingetIds[i].Trim());
                }
            }
        }

        List<RawUninstallRecord> rawRecords = ScanUninstallRegistryHives(
            effectiveUsername,
            profileRoot,
            request.ExcludedGuestPrefixes);

        IReadOnlyList<DiscoveredStartApp> startApps = await GuestAppLaunchResolver
            .DiscoverStartAppsAsync(
                _commandExecutor,
                effectiveUsername,
                request.GuestPassword,
                profileRoot,
                request.ExcludedGuestPrefixes,
                cancellationToken)
            .ConfigureAwait(false);

        return BuildInventoryScanResult(
            rawRecords,
            wingetByName,
            skipIconIds,
            profileRoot,
            request.ExcludedGuestPrefixes,
            request.MaxIcons,
            startApps,
            cancellationToken);
    }

    public async Task<ResolveGuestAppLaunchResult> ResolveAppLaunchTargetAsync(
        ResolveGuestAppLaunchRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        string effectiveUsername = string.IsNullOrWhiteSpace(request.GuestUsername)
            ? SandvisorConstants.DefaultGuestUsername
            : request.GuestUsername.Trim();

        string profileRoot = _commandExecutor.ResolveUserProfileForSoftware(
            effectiveUsername,
            request.GuestPassword);

        ResolveGuestAppLaunchResult result = await GuestAppLaunchResolver
            .ResolveSingleAppAsync(
                _commandExecutor,
                request with { GuestUsername = effectiveUsername },
                profileRoot,
                cancellationToken)
            .ConfigureAwait(false);

        if (result.Found)
        {
            return result;
        }

        // Fallback: scan uninstall hives for a matching DisplayIcon / InstallLocation executable.
        List<RawUninstallRecord> rawRecords = ScanUninstallRegistryHives(
            effectiveUsername,
            profileRoot,
            request.ExcludedGuestPrefixes);

        string normWanted = GuestAppLaunchResolver.NormalizeAppToken(request.DisplayName);
        string? wingetSeg = null;
        if (!string.IsNullOrWhiteSpace(request.WingetId))
        {
            int dot = request.WingetId.LastIndexOf('.');
            wingetSeg = GuestAppLaunchResolver.NormalizeAppToken(dot >= 0 ? request.WingetId[(dot + 1)..] : request.WingetId);
        }

        for (int i = 0; i < rawRecords.Count; i++)
        {
            RawUninstallRecord rec = rawRecords[i];
            string normRec = GuestAppLaunchResolver.NormalizeAppToken(rec.DisplayName);
            bool nameMatches = (!string.IsNullOrEmpty(normWanted)
                    && (string.Equals(normRec, normWanted, StringComparison.Ordinal)
                        || normRec.Contains(normWanted, StringComparison.Ordinal)
                        || normWanted.Contains(normRec, StringComparison.Ordinal)))
                || (!string.IsNullOrEmpty(wingetSeg) && wingetSeg.Length >= 3
                    && normRec.Contains(wingetSeg, StringComparison.Ordinal));

            if (!nameMatches)
            {
                continue;
            }

            if (TryResolveIconSource(rec.DisplayIcon, rec.InstallLocation, profileRoot, out string? exePath, out _)
                && !string.IsNullOrWhiteSpace(exePath)
                && exePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                && !GuestAppLaunchResolver.IsIgnoredExecutablePath(exePath)
                && File.Exists(exePath))
            {
                return new ResolveGuestAppLaunchResult(
                    Found: true,
                    LaunchTarget: new GuestAppLaunchTarget(
                        Kind: GuestAppLaunchKind.Executable,
                        Target: exePath));
            }
        }

        return result;
    }

    internal static GuestInstalledSoftwareScanResult BuildInventoryScanResult(
        IReadOnlyList<RawUninstallRecord> rawRecords,
        IReadOnlyDictionary<string, (string WingetId, string? Version)> wingetByName,
        IReadOnlySet<string> skipIconIds,
        string profileRoot,
        IReadOnlyList<string>? excludedGuestPrefixes,
        int requestedMaxIcons,
        IReadOnlyList<DiscoveredStartApp>? discoveredStartApps = null,
        CancellationToken cancellationToken = default)
    {
        int maxIcons = Math.Clamp(requestedMaxIcons, 0, MaxIconExtractCount);
        var entries = new List<TemplateSoftwareEntry>();
        var icons = new List<TemplateSoftwareIconEntry>();
        var builtIns = new List<string>();
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenIconKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < rawRecords.Count && entries.Count < MaxInventoryEntries; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            RawUninstallRecord rec = rawRecords[i];

            string? matchedWingetId = null;
            string? canonicalVersion = WingetVersionComparer.NormalizeDisplayVersion(rec.DisplayVersion);
            if (wingetByName.TryGetValue(rec.DisplayName, out (string WingetId, string? Version) matched))
            {
                matchedWingetId = matched.WingetId;
                if (!string.IsNullOrWhiteSpace(matched.Version))
                {
                    canonicalVersion = matched.Version;
                }
            }

            if (IsIgnoredInfrastructurePackage(
                rec.DisplayName,
                matchedWingetId,
                rec.Publisher,
                rec.DisplayIcon,
                rec.InstallLocation,
                profileRoot,
                excludedGuestPrefixes))
            {
                continue;
            }

            if (!seenNames.Add(rec.DisplayName))
            {
                continue;
            }

            bool isBuiltIn = IsBuiltInWindowsApp(rec.DisplayName, matchedWingetId);
            if (isBuiltIn && !builtIns.Contains(rec.DisplayName, StringComparer.OrdinalIgnoreCase))
            {
                builtIns.Add(rec.DisplayName);
            }

            bool isStoreManaged = !string.IsNullOrWhiteSpace(matchedWingetId);
            string? iconKey = isBuiltIn
                ? null
                : isStoreManaged
                    ? WingetIdValidator.SanitizeIconKey(matchedWingetId)
                    : WingetIdValidator.SanitizeIconKey($"manual-{rec.DisplayName}");

            DiscoveredStartApp? matchedStartApp = discoveredStartApps is { Count: > 0 }
                ? GuestAppLaunchResolver.MatchDiscoveredApp(
                    rec.DisplayName,
                    matchedWingetId,
                    rec.InstallLocation,
                    rec.DisplayIcon,
                    profileRoot,
                    discoveredStartApps)
                : null;

            bool needsLightBackdrop = false;
            bool skipIcon = isBuiltIn || (isStoreManaged && skipIconIds.Contains(matchedWingetId!));
            if (!skipIcon
                && icons.Count < maxIcons
                && !string.IsNullOrEmpty(iconKey)
                && seenIconKeys.Add(iconKey))
            {
                bool hasIconSource = TryResolveIconSource(rec.DisplayIcon, rec.InstallLocation, profileRoot, out string? iconPath, out int iconIdx);
                if (!hasIconSource && matchedStartApp is not null && !string.IsNullOrWhiteSpace(matchedStartApp.IconSourcePath) && File.Exists(matchedStartApp.IconSourcePath))
                {
                    iconPath = matchedStartApp.IconSourcePath;
                    iconIdx = matchedStartApp.IconIndex;
                    hasIconSource = true;
                }

                if (hasIconSource && !string.IsNullOrWhiteSpace(iconPath))
                {
                    string? pngBase64 = ProcessIconExtractor.TryExtractSoftwareIconPngBase64(
                        iconPath,
                        iconIdx,
                        SoftwareIconSize,
                        out needsLightBackdrop);
                    if (!string.IsNullOrEmpty(pngBase64))
                    {
                        icons.Add(new TemplateSoftwareIconEntry(iconKey, pngBase64, needsLightBackdrop));
                    }
                    else
                    {
                        iconKey = null;
                    }
                }
                else
                {
                    iconKey = null;
                }
            }

            GuestAppLaunchTarget? resolvedLaunchTarget = matchedStartApp?.LaunchTarget;
            if (resolvedLaunchTarget is null
                && !isBuiltIn
                && TryResolveIconSource(rec.DisplayIcon, rec.InstallLocation, profileRoot, out string? fallbackExe, out _)
                && !string.IsNullOrWhiteSpace(fallbackExe)
                && fallbackExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                && !GuestAppLaunchResolver.IsIgnoredExecutablePath(fallbackExe))
            {
                resolvedLaunchTarget = new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, fallbackExe);
            }

            entries.Add(new TemplateSoftwareEntry(
                DisplayName: TruncateString(rec.DisplayName, 128),
                WingetId: matchedWingetId,
                Version: string.IsNullOrWhiteSpace(canonicalVersion) ? null : TruncateString(canonicalVersion, 64),
                Publisher: string.IsNullOrWhiteSpace(rec.Publisher) ? null : TruncateString(rec.Publisher, 128),
                Category: isBuiltIn ? "builtin" : null,
                Source: isStoreManaged ? TemplateSoftwareSource.Store : TemplateSoftwareSource.Manual,
                IconKey: iconKey,
                NeedsLightBackdrop: needsLightBackdrop,
                EstimatedSizeBytes: rec.EstimatedSizeKb > 0 ? rec.EstimatedSizeKb * 1024L : null,
                InstalledAtUtc: DateTimeOffset.UtcNow,
                LaunchTarget: isBuiltIn ? null : resolvedLaunchTarget,
                IsLaunchableGuiApp: !isBuiltIn && matchedStartApp is not null));
        }

        // Also include any WinGet-recognized packages not matched by display name (e.g., MSIX/portable WinGet apps),
        // applying the exact same infrastructure/runtime filters and built-in categorization as the registry pass.
        foreach (KeyValuePair<string, (string WingetId, string? Version)> kvp in wingetByName)
        {
            if (entries.Count >= MaxInventoryEntries)
            {
                break;
            }

            if (IsIgnoredInfrastructurePackage(
                kvp.Key,
                kvp.Value.WingetId,
                publisher: null,
                displayIcon: null,
                installLocation: null,
                profileRoot,
                excludedGuestPrefixes))
            {
                continue;
            }

            if (entries.Any(e => string.Equals(e.WingetId, kvp.Value.WingetId, StringComparison.OrdinalIgnoreCase))
                || seenNames.Contains(kvp.Key))
            {
                continue;
            }

            bool isBuiltIn = IsBuiltInWindowsApp(kvp.Key, kvp.Value.WingetId);
            if (isBuiltIn && !builtIns.Contains(kvp.Key, StringComparer.OrdinalIgnoreCase))
            {
                builtIns.Add(kvp.Key);
            }

            DiscoveredStartApp? matchedWingetStartApp = !isBuiltIn && discoveredStartApps is { Count: > 0 }
                ? GuestAppLaunchResolver.MatchDiscoveredApp(
                    kvp.Key,
                    kvp.Value.WingetId,
                    installLocation: null,
                    displayIconPath: null,
                    profileRoot,
                    discoveredStartApps)
                : null;

            seenNames.Add(kvp.Key);
            entries.Add(new TemplateSoftwareEntry(
                DisplayName: TruncateString(kvp.Key, 128),
                WingetId: kvp.Value.WingetId,
                Version: kvp.Value.Version,
                Publisher: null,
                Category: isBuiltIn ? "builtin" : null,
                Source: TemplateSoftwareSource.Store,
                IconKey: isBuiltIn ? null : WingetIdValidator.SanitizeIconKey(kvp.Value.WingetId),
                NeedsLightBackdrop: false,
                EstimatedSizeBytes: null,
                InstalledAtUtc: DateTimeOffset.UtcNow,
                LaunchTarget: matchedWingetStartApp?.LaunchTarget,
                IsLaunchableGuiApp: matchedWingetStartApp is not null));
        }

        entries.Sort(static (a, b) => string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase));
        return new GuestInstalledSoftwareScanResult(entries, icons, builtIns);
    }

    internal static bool TryParseDisplayIcon(
        string? rawDisplayIcon,
        string profileRoot,
        out string? resolvedPath,
        out int iconIndex)
    {
        resolvedPath = null;
        iconIndex = 0;

        if (string.IsNullOrWhiteSpace(rawDisplayIcon))
        {
            return false;
        }

        string expanded = ExpandGuestEnvironmentVariables(rawDisplayIcon.Trim(), profileRoot);
        int lastComma = expanded.LastIndexOf(',');
        string pathPart = expanded;
        if (lastComma > 0)
        {
            string indexCandidate = expanded[(lastComma + 1)..].Trim().Trim('"');
            if (int.TryParse(indexCandidate, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedIdx))
            {
                iconIndex = parsedIdx;
                pathPart = expanded[..lastComma];
            }
        }

        pathPart = pathPart.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(pathPart))
        {
            return false;
        }

        resolvedPath = pathPart;
        return true;
    }

    internal static string ExpandGuestEnvironmentVariables(string input, string profileRoot)
    {
        if (string.IsNullOrEmpty(input) || !input.Contains('%', StringComparison.Ordinal))
        {
            return input;
        }

        string localAppData = Path.Combine(profileRoot, "AppData", "Local");
        string appData = Path.Combine(profileRoot, "AppData", "Roaming");

        string result = input
            .Replace("%LOCALAPPDATA%", localAppData, StringComparison.OrdinalIgnoreCase)
            .Replace("%APPDATA%", appData, StringComparison.OrdinalIgnoreCase)
            .Replace("%USERPROFILE%", profileRoot, StringComparison.OrdinalIgnoreCase);

        return Environment.ExpandEnvironmentVariables(result);
    }

    internal sealed record RawUninstallRecord(
        string DisplayName,
        string? DisplayVersion,
        string? Publisher,
        string? DisplayIcon,
        string? InstallLocation,
        long EstimatedSizeKb);

    private List<RawUninstallRecord> ScanUninstallRegistryHives(
        string guestUsername,
        string profileRoot,
        IReadOnlyList<string>? excludedPrefixes)
    {
        var results = new List<RawUninstallRecord>();
        if (!OperatingSystem.IsWindows())
        {
            return results;
        }

        ReadUninstallHive(RegistryHive.LocalMachine, RegistryView.Registry64, UninstallSubKeyPath, profileRoot, excludedPrefixes, results);
        ReadUninstallHive(RegistryHive.LocalMachine, RegistryView.Registry32, UninstallSubKeyPath, profileRoot, excludedPrefixes, results);

        if (GuestProfileInitializer.TryLookupLocalUserSid(guestUsername, out string? sid, out _)
            && !string.IsNullOrWhiteSpace(sid))
        {
            ReadUninstallHive(RegistryHive.Users, RegistryView.Registry64, $@"{sid}\{UninstallSubKeyPath}", profileRoot, excludedPrefixes, results);
        }
        else if (!_isGuestServiceRuntime())
        {
            ReadUninstallHive(RegistryHive.CurrentUser, RegistryView.Registry64, UninstallSubKeyPath, profileRoot, excludedPrefixes, results);
        }

        return results;
    }

    private static void ReadUninstallHive(
        RegistryHive hive,
        RegistryView view,
        string subKeyPath,
        string profileRoot,
        IReadOnlyList<string>? excludedPrefixes,
        List<RawUninstallRecord> target)
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
            using RegistryKey? uninstallRoot = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (uninstallRoot is null)
            {
                return;
            }

            string[] subNames = uninstallRoot.GetSubKeyNames();
            for (int i = 0; i < subNames.Length; i++)
            {
                try
                {
                    using RegistryKey? appKey = uninstallRoot.OpenSubKey(subNames[i], writable: false);
                    if (appKey is null)
                    {
                        continue;
                    }

                    if (appKey.GetValue("SystemComponent") is int sysComp && sysComp == 1)
                    {
                        continue;
                    }

                    if (appKey.GetValue("ParentKeyName") is string parent && !string.IsNullOrWhiteSpace(parent))
                    {
                        continue;
                    }

                    string? displayName = appKey.GetValue("DisplayName") as string;
                    if (string.IsNullOrWhiteSpace(displayName))
                    {
                        continue;
                    }

                    displayName = displayName.Trim();
                    string? publisher = (appKey.GetValue("Publisher") as string)?.Trim();
                    string? displayIcon = (appKey.GetValue("DisplayIcon") as string)?.Trim();
                    string? installLocation = (appKey.GetValue("InstallLocation") as string)?.Trim();

                    if (IsIgnoredInfrastructurePackage(
                        displayName,
                        wingetId: null,
                        publisher,
                        displayIcon,
                        installLocation,
                        profileRoot,
                        excludedPrefixes))
                    {
                        continue;
                    }

                    string? version = (appKey.GetValue("DisplayVersion") as string)?.Trim();
                    long sizeKb = appKey.GetValue("EstimatedSize") switch
                    {
                        int intVal when intVal > 0 => intVal,
                        long longVal when longVal > 0 => longVal,
                        _ => 0,
                    };

                    target.Add(new RawUninstallRecord(displayName, version, publisher, displayIcon, installLocation, sizeKb));
                }
                catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
                {
                    // Skip unreadable subkeys cleanly.
                }
            }
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            // Hive may be unavailable in non-privileged test host.
        }
    }

    internal static bool IsIgnoredInfrastructurePackage(
        string displayName,
        string? wingetId,
        string? publisher,
        string? displayIcon,
        string? installLocation,
        string profileRoot,
        IReadOnlyList<string>? excludedPrefixes)
    {
        if (!string.IsNullOrWhiteSpace(wingetId))
        {
            string trimmedId = wingetId.Trim();
            for (int i = 0; i < s_ignoredWingetIds.Length; i++)
            {
                if (trimmedId.Equals(s_ignoredWingetIds[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            for (int i = 0; i < s_ignoredWingetIdPrefixes.Length; i++)
            {
                if (trimmedId.StartsWith(s_ignoredWingetIdPrefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        for (int i = 0; i < s_ignoredExactDisplayNames.Length; i++)
        {
            if (displayName.Equals(s_ignoredExactDisplayNames[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        for (int i = 0; i < s_ignoredNamePrefixes.Length; i++)
        {
            if (displayName.StartsWith(s_ignoredNamePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (!string.IsNullOrWhiteSpace(publisher))
        {
            for (int i = 0; i < s_ignoredPublisherTokens.Length; i++)
            {
                if (publisher.Contains(s_ignoredPublisherTokens[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        if (excludedPrefixes is { Count: > 0 })
        {
            string expandedIcon = string.IsNullOrWhiteSpace(displayIcon)
                ? string.Empty
                : ExpandGuestEnvironmentVariables(displayIcon, profileRoot);
            string expandedLoc = string.IsNullOrWhiteSpace(installLocation)
                ? string.Empty
                : ExpandGuestEnvironmentVariables(installLocation, profileRoot);

            for (int i = 0; i < excludedPrefixes.Count; i++)
            {
                string prefix = excludedPrefixes[i];
                if (string.IsNullOrWhiteSpace(prefix))
                {
                    continue;
                }

                if ((!string.IsNullOrEmpty(expandedIcon) && expandedIcon.Contains(prefix, StringComparison.OrdinalIgnoreCase))
                    || (!string.IsNullOrEmpty(expandedLoc) && expandedLoc.Contains(prefix, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    internal static bool IsBuiltInWindowsApp(string displayName, string? wingetId)
    {
        if (!string.IsNullOrWhiteSpace(wingetId))
        {
            string trimmedId = wingetId.Trim();
            for (int i = 0; i < s_builtInWingetIds.Length; i++)
            {
                if (trimmedId.Equals(s_builtInWingetIds[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            for (int i = 0; i < s_builtInWingetIdPrefixes.Length; i++)
            {
                if (trimmedId.StartsWith(s_builtInWingetIdPrefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        for (int i = 0; i < s_builtInDisplayNames.Length; i++)
        {
            if (displayName.Equals(s_builtInDisplayNames[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryResolveIconSource(
        string? rawDisplayIcon,
        string? rawInstallLocation,
        string profileRoot,
        out string? iconPath,
        out int iconIndex)
    {
        if (TryParseDisplayIcon(rawDisplayIcon, profileRoot, out string? parsedPath, out int parsedIdx)
            && !string.IsNullOrWhiteSpace(parsedPath)
            && File.Exists(parsedPath))
        {
            iconPath = parsedPath;
            iconIndex = parsedIdx;
            return true;
        }

        if (!string.IsNullOrWhiteSpace(rawInstallLocation))
        {
            string expandedDir = ExpandGuestEnvironmentVariables(rawInstallLocation.Trim().Trim('"'), profileRoot);
            if (Directory.Exists(expandedDir))
            {
                try
                {
                    foreach (string exe in Directory.EnumerateFiles(expandedDir, "*.exe", SearchOption.TopDirectoryOnly))
                    {
                        string fileName = Path.GetFileName(exe);
                        if (fileName.StartsWith("unins", StringComparison.OrdinalIgnoreCase)
                            || fileName.Contains("setup", StringComparison.OrdinalIgnoreCase)
                            || fileName.Contains("update", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        iconPath = exe;
                        iconIndex = 0;
                        return true;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }

        iconPath = null;
        iconIndex = 0;
        return false;
    }

    private async Task<(bool Ok, string? Version)> ProbeWingetAsync(
        string wingetExe,
        string username,
        string password,
        CancellationToken cancellationToken)
    {
        try
        {
            GuestCommandExecutor.BufferedExecResult res = await _commandExecutor.RunBufferedAsync(
                commandArgs: [wingetExe, "--version"],
                guestUsername: username,
                guestPassword: password,
                elevated: true,
                shell: null,
                timeoutSeconds: 20,
                maxOutputKb: 64,
                preferInteractiveSession: true,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (res.ExitCode == 0 && !res.TimedOut && !res.Canceled)
            {
                string ver = res.Stdout.Trim();
                return (true, string.IsNullOrWhiteSpace(ver) ? null : ver);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (_logger is not null && _logger.IsEnabled(LogLevel.Debug))
            {
                _logger.LogDebug(ex, "WinGet probe failed for '{WingetExe}'.", wingetExe);
            }
        }

        return (false, null);
    }

    private async Task<string?> TryQuerySingleWingetInstalledVersionAsync(
        string wingetExe,
        string wingetId,
        string username,
        string password,
        CancellationToken cancellationToken)
    {
        try
        {
            GuestCommandExecutor.BufferedExecResult res = await _commandExecutor.RunBufferedAsync(
                commandArgs:
                [
                    wingetExe,
                    "list",
                    "--id",
                    wingetId,
                    "-e",
                    "--source",
                    "winget",
                    "--accept-source-agreements",
                    "--disable-interactivity",
                ],
                guestUsername: username,
                guestPassword: password,
                elevated: true,
                shell: null,
                timeoutSeconds: 30,
                maxOutputKb: 128,
                preferInteractiveSession: true,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (res.ExitCode != 0)
            {
                return null;
            }

            Dictionary<string, (string WingetId, string? Version)> map = new(StringComparer.OrdinalIgnoreCase);
            ParseWingetListOutput(res.Stdout, map);
            foreach ((string id, string? ver) in map.Values)
            {
                if (string.Equals(id, wingetId, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(ver))
                {
                    return ver;
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }

        return null;
    }

    private async Task PopulateWingetListMapBestEffortAsync(
        string wingetExe,
        string username,
        string password,
        Dictionary<string, (string WingetId, string? Version)> byName,
        Dictionary<string, string?> byId,
        CancellationToken cancellationToken)
    {
        try
        {
            GuestCommandExecutor.BufferedExecResult res = await _commandExecutor.RunBufferedAsync(
                commandArgs:
                [
                    wingetExe,
                    "list",
                    "--source",
                    "winget",
                    "--accept-source-agreements",
                    "--disable-interactivity",
                ],
                guestUsername: username,
                guestPassword: password,
                elevated: true,
                shell: null,
                timeoutSeconds: 45,
                maxOutputKb: 512,
                preferInteractiveSession: true,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.Stdout))
            {
                return;
            }

            ParseWingetListOutput(res.Stdout, byName);
            foreach ((string id, string? ver) in byName.Values)
            {
                byId[id] = ver;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }
    }

    internal static void ParseWingetListOutput(
        string stdout,
        Dictionary<string, (string WingetId, string? Version)> byName)
    {
        if (string.IsNullOrWhiteSpace(stdout))
        {
            return;
        }

        string[] lines = stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        bool afterSeparator = false;
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (line.Length < 6)
            {
                continue;
            }

            if (line.StartsWith("----", StringComparison.Ordinal))
            {
                afterSeparator = true;
                continue;
            }

            if (!afterSeparator)
            {
                continue;
            }

            // Tokenize with character positions so single-space column boundaries (standard for single-package
            // `winget list --id <id>` and widest-ID rows) and multi-word/dotted display names parse accurately.
            List<(int Start, int Length)> tokens = TokenizeWithPositions(line);
            if (tokens.Count < 3)
            {
                continue;
            }

            // Trim optional trailing source column (e.g., "winget", "msstore").
            int endExclusive = tokens.Count;
            string lastToken = line.Substring(tokens[endExclusive - 1].Start, tokens[endExclusive - 1].Length);
            if (string.Equals(lastToken, "winget", StringComparison.OrdinalIgnoreCase)
                || string.Equals(lastToken, "msstore", StringComparison.OrdinalIgnoreCase))
            {
                endExclusive--;
            }

            if (endExclusive < 3)
            {
                continue;
            }

            // Walk right-to-left skipping trailing version/available tokens (`2.56.1`, `Unknown`, `< 1.0`, `1.2.3-rc1`)
            // to find the exact WinGet Package ID token (always precedes Version and contains non-numeric letters).
            int idTokenIdx = -1;
            string normalizedId = string.Empty;
            for (int t = endExclusive - 2; t >= 1; t--)
            {
                string candidate = line.Substring(tokens[t].Start, tokens[t].Length);
                if (LooksLikeVersionOrComparatorToken(candidate))
                {
                    continue;
                }

                if (WingetIdValidator.TryNormalize(candidate, out string parsedId))
                {
                    idTokenIdx = t;
                    normalizedId = parsedId;
                    break;
                }
            }

            if (idTokenIdx < 1 || idTokenIdx + 1 >= endExclusive)
            {
                continue;
            }

            string name = line[..tokens[idTokenIdx].Start].Trim();
            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            string verCandidate = line.Substring(tokens[idTokenIdx + 1].Start, tokens[idTokenIdx + 1].Length);
            if (string.Equals(verCandidate, "<", StringComparison.Ordinal) && idTokenIdx + 2 < endExclusive)
            {
                string nextPart = line.Substring(tokens[idTokenIdx + 2].Start, tokens[idTokenIdx + 2].Length);
                verCandidate = "< " + nextPart;
            }

            string normalizedVer = WingetVersionComparer.NormalizeDisplayVersion(verCandidate);
            byName[name] = (normalizedId, string.IsNullOrWhiteSpace(normalizedVer) ? null : normalizedVer);
        }
    }

    private static List<(int Start, int Length)> TokenizeWithPositions(string line)
    {
        var result = new List<(int Start, int Length)>(8);
        int i = 0;
        while (i < line.Length)
        {
            while (i < line.Length && char.IsWhiteSpace(line[i]))
            {
                i++;
            }

            if (i >= line.Length)
            {
                break;
            }

            int start = i;
            while (i < line.Length && !char.IsWhiteSpace(line[i]))
            {
                i++;
            }

            result.Add((start, i - start));
        }

        return result;
    }

    private static bool LooksLikeVersionOrComparatorToken(string token)
    {
        if (string.IsNullOrEmpty(token))
        {
            return true;
        }

        if (token is "<" or ">" or "Unknown" or "unknown" or "N/A")
        {
            return true;
        }

        // Pure numeric/dotted/prerelease version tokens (e.g. `2.56.1`, `1.2.3-rc.1`, `v1.0.0`, `2024.12.1`)
        // must not be mistaken for a WinGet Publisher.Package ID. Note `7zip.7zip` has letters in segment 0!
        int firstDot = token.IndexOf('.');
        if (firstDot <= 0)
        {
            return true;
        }

        ReadOnlySpan<char> firstSeg = token.AsSpan(0, firstDot);
        if (firstSeg.Length > 1 && (firstSeg[0] == 'v' || firstSeg[0] == 'V'))
        {
            firstSeg = firstSeg[1..];
        }

        bool firstSegAllDigits = firstSeg.Length > 0;
        for (int i = 0; i < firstSeg.Length; i++)
        {
            if (!char.IsAsciiDigit(firstSeg[i]))
            {
                firstSegAllDigits = false;
                break;
            }
        }

        return firstSegAllDigits;
    }

    private static string? ResolveWingetExecutablePath(string profileRoot)
    {
        // Primary: user AppExecLink path.
        if (!string.IsNullOrWhiteSpace(profileRoot))
        {
            string userAlias = Path.Combine(profileRoot, "AppData", "Local", "Microsoft", "WindowsApps", "winget.exe");
            if (File.Exists(userAlias))
            {
                return userAlias;
            }
        }

        // Session 0 fallback: direct WindowsApps DesktopAppInstaller package directory.
        string programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            string windowsApps = Path.Combine(programFiles, "WindowsApps");
            if (Directory.Exists(windowsApps))
            {
                try
                {
                    string? best = null;
                    foreach (string dir in Directory.EnumerateDirectories(windowsApps, "Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe"))
                    {
                        string candidate = Path.Combine(dir, "winget.exe");
                        if (File.Exists(candidate)
                            && (best is null || string.CompareOrdinal(dir, Path.GetDirectoryName(best)) > 0))
                        {
                            best = candidate;
                        }
                    }

                    if (best is not null)
                    {
                        return best;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }

        return null;
    }

    private static void WriteWinGetWinInetSettingsBestEffort(string profileRoot)
    {
        if (string.IsNullOrWhiteSpace(profileRoot))
        {
            return;
        }

        try
        {
            string settingsDir = Path.Combine(
                profileRoot,
                "AppData",
                "Local",
                "Packages",
                DesktopAppInstallerFamilyName,
                "LocalState");
            Directory.CreateDirectory(settingsDir);
            string settingsPath = Path.Combine(settingsDir, "settings.json");
            File.WriteAllText(settingsPath, WinGetSettingsJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best effort; winget still attempts default execution.
        }
    }

    private static string SanitizeConsoleOutput(string stdout, string stderr)
    {
        var sb = new StringBuilder();
        AppendCleanLines(sb, stdout);
        AppendCleanLines(sb, stderr);
        return TruncateTail(sb.ToString().Trim(), MaxDiagnosticTailChars);
    }

    private static void AppendCleanLines(StringBuilder sb, string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return;
        }

        string[] parts = raw.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            string clean = AnsiEscapeRegex().Replace(parts[i], string.Empty).Trim();
            if (clean.Length <= 2 && (clean is "-" or "\\" or "|" or "/"))
            {
                continue;
            }

            if (clean.Length > 0)
            {
                sb.AppendLine(clean);
            }
        }
    }

    private static void AppendDiag(StringBuilder sb, string label, GuestCommandExecutor.BufferedExecResult res)
    {
        sb.Append('[').Append(label).Append("] exit=").Append(res.ExitCode);
        if (!string.IsNullOrWhiteSpace(res.Stderr))
        {
            sb.Append(' ').Append(res.Stderr.Trim());
        }
        else if (!string.IsNullOrWhiteSpace(res.Stdout))
        {
            sb.Append(' ').Append(res.Stdout.Trim());
        }

        sb.AppendLine();
    }

    private static string TruncateTail(string value, int maxChars)
    {
        return value.Length <= maxChars ? value : value[^maxChars..];
    }

    private static string TruncateString(string value, int maxChars)
    {
        return value.Length <= maxChars ? value : value[..maxChars];
    }

    [GeneratedRegex(@"\x1B\[[0-9;?]*[ -/]*[@-~]", RegexOptions.CultureInvariant)]
    private static partial Regex AnsiEscapeRegex();
}
