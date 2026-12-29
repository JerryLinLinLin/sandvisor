using System.Security.Cryptography;
using Avalonia;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;

namespace Sandvisor.App.Services;

public readonly record struct AppShortcutStatus(
    bool HasDesktopShortcut,
    bool HasStartMenuShortcut,
    string? DesktopShortcutPath,
    string? StartMenuShortcutPath,
    string? IconFilePath);

/// <summary>
/// Creates, updates, queries, and removes per-user Windows Desktop and Start Menu <c>.lnk</c>
/// shortcuts for Sandvisor Apps Launcher entries, compositing each application's real icon with
/// the Sandvisor Split Cube corner badge into a multi-resolution Vista+ PNG-in-ICO file.
/// Strictly per-user (zero UAC required) and Native AOT compatible.
/// </summary>
public sealed class AppShortcutService
{
    private static readonly int[] s_icoSizes = [128, 48, 32, 16];
    private static readonly Color s_sandvisorCobalt = Color.Parse("#0066CC");
    private static readonly SolidColorBrush s_cobaltBrush = new(s_sandvisorCobalt);
    private static readonly SolidColorBrush s_ringBrush = new(Color.Parse("#FFFFFF"));
    private static readonly SolidColorBrush s_ringStrokeBrush = new(Color.FromArgb(46, 15, 23, 42));
    private static readonly SolidColorBrush s_fallbackTileBrush = new(Color.Parse("#EEF2F7"));
    private static readonly SolidColorBrush s_fallbackGlyphBrush = new(Color.Parse("#525E70"));
    private static readonly SolidColorBrush s_whiteFull = new(Colors.White);
    private static readonly SolidColorBrush s_white72 = new(Color.FromArgb(184, 255, 255, 255));
    private static readonly SolidColorBrush s_white48 = new(Color.FromArgb(122, 255, 255, 255));

    // Exact Sandvisor Split Cube BrandLogo facets (48x48 coordinate space).
    private static readonly Geometry s_brandTopFacet = StreamGeometry.Parse("M24,10 L36.5,17.2 L36.5,23 L24,30.2 L11.5,23 L11.5,17.2 Z");
    private static readonly Geometry s_brandLeftFacet = StreamGeometry.Parse("M11.5,27.2 L22.2,33.4 L22.2,38.2 L11.5,32 Z");
    private static readonly Geometry s_brandRightFacet = StreamGeometry.Parse("M36.5,27.2 L25.8,33.4 L25.8,38.2 L36.5,32 Z");

    private readonly string? _shortcutsRootOverride;
    private readonly string? _desktopDirectoryOverride;
    private readonly string? _programsDirectoryOverride;
    private readonly string? _appExecutablePathOverride;
    private readonly Lock _sync = new();

    public AppShortcutService(
        string? shortcutsRootOverride = null,
        string? desktopDirectoryOverride = null,
        string? programsDirectoryOverride = null,
        string? appExecutablePathOverride = null)
    {
        _shortcutsRootOverride = string.IsNullOrWhiteSpace(shortcutsRootOverride) ? null : Path.GetFullPath(shortcutsRootOverride);
        _desktopDirectoryOverride = string.IsNullOrWhiteSpace(desktopDirectoryOverride) ? null : Path.GetFullPath(desktopDirectoryOverride);
        _programsDirectoryOverride = string.IsNullOrWhiteSpace(programsDirectoryOverride) ? null : Path.GetFullPath(programsDirectoryOverride);
        _appExecutablePathOverride = string.IsNullOrWhiteSpace(appExecutablePathOverride) ? null : Path.GetFullPath(appExecutablePathOverride);
    }

    public AppShortcutStatus GetShortcutStatus(string appId)
    {
        if (string.IsNullOrWhiteSpace(appId))
        {
            return default;
        }

        lock (_sync)
        {
            AppShortcutManifestDocument manifest = AppShortcutManifestStore.LoadManifest(_shortcutsRootOverride);
            AppShortcutManifestEntry? entry = FindManifestEntry(manifest.Entries, appId.Trim());
            if (entry is null)
            {
                return default;
            }

            bool hasDesktop = !string.IsNullOrWhiteSpace(entry.DesktopShortcutPath)
                && File.Exists(entry.DesktopShortcutPath);
            bool hasStartMenu = !string.IsNullOrWhiteSpace(entry.StartMenuShortcutPath)
                && File.Exists(entry.StartMenuShortcutPath);

            return new AppShortcutStatus(
                HasDesktopShortcut: hasDesktop,
                HasStartMenuShortcut: hasStartMenu,
                DesktopShortcutPath: hasDesktop ? entry.DesktopShortcutPath : null,
                StartMenuShortcutPath: hasStartMenu ? entry.StartMenuShortcutPath : null,
                IconFilePath: !string.IsNullOrWhiteSpace(entry.IconFilePath) && File.Exists(entry.IconFilePath)
                    ? entry.IconFilePath
                    : null);
        }
    }

    public AppShortcutStatus ApplyShortcuts(
        string appId,
        string displayName,
        Bitmap? appIconBitmap,
        bool createDesktopShortcut,
        bool createStartMenuShortcut)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(appId);
        ArgumentException.ThrowIfNullOrWhiteSpace(displayName);

        string normalizedAppId = appId.Trim();
        ResourceIdValidator.ValidateOrThrow(normalizedAppId, nameof(appId));
        string normalizedName = displayName.Trim();
        string appExePath = ResolveSandvisorAppExecutablePath();
        string appExeName = Path.GetFileName(appExePath);
        string workingDir = Path.GetDirectoryName(appExePath) ?? AppContext.BaseDirectory;
        string desktopDir = AppShortcutManifestStore.GetUserDesktopDirectory(_desktopDirectoryOverride);
        string startMenuDir = AppShortcutManifestStore.GetStartMenuAppsDirectory(_programsDirectoryOverride);
        string iconsDir = AppShortcutManifestStore.GetIconsDirectory(_shortcutsRootOverride);

        lock (_sync)
        {
            AppShortcutManifestDocument manifest = AppShortcutManifestStore.LoadManifest(_shortcutsRootOverride);
            List<AppShortcutManifestEntry> entries = [.. manifest.Entries];
            int existingIndex = FindManifestEntryIndex(entries, normalizedAppId);
            AppShortcutManifestEntry? existing = existingIndex >= 0 ? entries[existingIndex] : null;

            if (!createDesktopShortcut && !createStartMenuShortcut)
            {
                if (existing is not null)
                {
                    AppShortcutManifestStore.TryDeleteValidatedDirectChildFile(
                        existing.DesktopShortcutPath,
                        desktopDir,
                        ".lnk",
                        requireSandvisorShortcutOwnership: true,
                        expectedExecutableFileName: appExeName);
                    AppShortcutManifestStore.TryDeleteValidatedDirectChildFile(
                        existing.StartMenuShortcutPath,
                        startMenuDir,
                        ".lnk",
                        requireSandvisorShortcutOwnership: false,
                        expectedExecutableFileName: appExeName);
                    AppShortcutManifestStore.TryDeleteValidatedDirectChildFile(
                        existing.IconFilePath,
                        iconsDir,
                        ".ico",
                        requireSandvisorShortcutOwnership: false);
                    entries.RemoveAt(existingIndex);
                    AppShortcutManifestStore.SaveManifest(
                        new AppShortcutManifestDocument(AppShortcutManifestStore.CurrentManifestVersion, entries),
                        _shortcutsRootOverride);
                }

                return default;
            }

            string? iconPath = GenerateOrUpdateBadgedIconFile(normalizedAppId, appIconBitmap, existing?.IconFilePath);
            string iconLocation = !string.IsNullOrWhiteSpace(iconPath) ? iconPath : appExePath;
            string arguments = $"{AppShortcutManifestStore.LaunchAppFlag} {normalizedAppId}";

            string? desktopPath = null;
            if (createDesktopShortcut)
            {
                Directory.CreateDirectory(desktopDir);
                desktopPath = AppShortcutManifestStore.ResolveCollisionSafeShortcutPath(
                    desktopDir,
                    normalizedName,
                    normalizedAppId,
                    appExePath);

                if (existing?.DesktopShortcutPath is not null
                    && !string.Equals(existing.DesktopShortcutPath, desktopPath, StringComparison.OrdinalIgnoreCase))
                {
                    AppShortcutManifestStore.TryDeleteValidatedDirectChildFile(
                        existing.DesktopShortcutPath,
                        desktopDir,
                        ".lnk",
                        requireSandvisorShortcutOwnership: true,
                        expectedExecutableFileName: appExeName);
                }

                ShellShortcutWriter.CreateShortcut(
                    shortcutPath: desktopPath,
                    targetPath: appExePath,
                    arguments: arguments,
                    workingDirectory: workingDir,
                    description: $"{normalizedName} (Sandvisor)",
                    iconLocation: iconLocation,
                    iconIndex: 0);
            }
            else if (existing?.DesktopShortcutPath is not null)
            {
                AppShortcutManifestStore.TryDeleteValidatedDirectChildFile(
                    existing.DesktopShortcutPath,
                    desktopDir,
                    ".lnk",
                    requireSandvisorShortcutOwnership: true,
                    expectedExecutableFileName: appExeName);
            }

            string? startMenuPath = null;
            if (createStartMenuShortcut)
            {
                Directory.CreateDirectory(startMenuDir);
                startMenuPath = AppShortcutManifestStore.ResolveCollisionSafeShortcutPath(
                    startMenuDir,
                    normalizedName,
                    normalizedAppId,
                    appExePath);

                if (existing?.StartMenuShortcutPath is not null
                    && !string.Equals(existing.StartMenuShortcutPath, startMenuPath, StringComparison.OrdinalIgnoreCase))
                {
                    AppShortcutManifestStore.TryDeleteValidatedDirectChildFile(
                        existing.StartMenuShortcutPath,
                        startMenuDir,
                        ".lnk",
                        requireSandvisorShortcutOwnership: false,
                        expectedExecutableFileName: appExeName);
                }

                ShellShortcutWriter.CreateShortcut(
                    shortcutPath: startMenuPath,
                    targetPath: appExePath,
                    arguments: arguments,
                    workingDirectory: workingDir,
                    description: $"{normalizedName} (Sandvisor)",
                    iconLocation: iconLocation,
                    iconIndex: 0);
            }
            else if (existing?.StartMenuShortcutPath is not null)
            {
                AppShortcutManifestStore.TryDeleteValidatedDirectChildFile(
                    existing.StartMenuShortcutPath,
                    startMenuDir,
                    ".lnk",
                    requireSandvisorShortcutOwnership: false,
                    expectedExecutableFileName: appExeName);
            }

            var updatedEntry = new AppShortcutManifestEntry(
                AppId: normalizedAppId,
                DisplayName: normalizedName,
                DesktopShortcutPath: desktopPath,
                StartMenuShortcutPath: startMenuPath,
                IconFilePath: iconPath,
                UpdatedAtUtc: DateTimeOffset.UtcNow);

            if (existingIndex >= 0)
            {
                entries[existingIndex] = updatedEntry;
            }
            else
            {
                entries.Add(updatedEntry);
            }

            AppShortcutManifestStore.SaveManifest(
                new AppShortcutManifestDocument(AppShortcutManifestStore.CurrentManifestVersion, entries),
                _shortcutsRootOverride);

            return new AppShortcutStatus(
                HasDesktopShortcut: desktopPath is not null,
                HasStartMenuShortcut: startMenuPath is not null,
                DesktopShortcutPath: desktopPath,
                StartMenuShortcutPath: startMenuPath,
                IconFilePath: iconPath);
        }
    }

    public void RemoveShortcuts(string appId)
    {
        if (string.IsNullOrWhiteSpace(appId))
        {
            return;
        }

        _ = ApplyShortcuts(
            appId: appId,
            displayName: "Removed",
            appIconBitmap: null,
            createDesktopShortcut: false,
            createStartMenuShortcut: false);
    }

    public string PreviewDesktopShortcutFileName(string appId, string displayName)
    {
        string desktopDir = AppShortcutManifestStore.GetUserDesktopDirectory(_desktopDirectoryOverride);
        string appExe = ResolveSandvisorAppExecutablePath();
        string fullPath = AppShortcutManifestStore.ResolveCollisionSafeShortcutPath(
            desktopDir,
            displayName,
            string.IsNullOrWhiteSpace(appId) ? "preview" : appId.Trim(),
            appExe);
        return Path.GetFileName(fullPath);
    }

    /// <summary>
    /// Renders a multi-resolution Windows ICO byte payload compositing <paramref name="appIconBitmap"/>
    /// with the Sandvisor Split Cube brand badge in the bottom-right corner.
    /// </summary>
    public static byte[] RenderBadgedIcoBytes(Bitmap? appIconBitmap)
    {
        List<PngIcoFrame> frames = new(s_icoSizes.Length);
        for (int i = 0; i < s_icoSizes.Length; i++)
        {
            int size = s_icoSizes[i];
            byte[] png = RenderBadgedPngFrame(appIconBitmap, size);
            frames.Add(new PngIcoFrame(size, png));
        }

        return PngIcoEncoder.Encode(frames);
    }

    private string? GenerateOrUpdateBadgedIconFile(
        string appId,
        Bitmap? appIconBitmap,
        string? previousIconPath)
    {
        try
        {
            byte[] icoBytes = RenderBadgedIcoBytes(appIconBitmap);
            string hash8 = Convert.ToHexStringLower(SHA256.HashData(icoBytes))[..8];
            string safeId = AppShortcutManifestStore.SanitizeShortcutFileName(appId);
            string iconsDir = AppShortcutManifestStore.GetIconsDirectory(_shortcutsRootOverride);
            Directory.CreateDirectory(iconsDir);

            string targetIconPath = Path.Combine(iconsDir, $"{safeId}-{hash8}.ico");
            if (!File.Exists(targetIconPath))
            {
                string tempPath = targetIconPath + $".{Guid.NewGuid():N}.tmp";
                try
                {
                    File.WriteAllBytes(tempPath, icoBytes);
                    File.Move(tempPath, targetIconPath, overwrite: true);
                }
                finally
                {
                    AppShortcutManifestStore.TryDeleteFileBestEffort(tempPath);
                }
            }

            if (!string.IsNullOrWhiteSpace(previousIconPath)
                && !string.Equals(previousIconPath, targetIconPath, StringComparison.OrdinalIgnoreCase))
            {
                AppShortcutManifestStore.TryDeleteValidatedDirectChildFile(
                    previousIconPath,
                    iconsDir,
                    ".ico",
                    requireSandvisorShortcutOwnership: false);
            }

            return targetIconPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return previousIconPath;
        }
    }

    private static byte[] RenderBadgedPngFrame(Bitmap? appIconBitmap, int size)
    {
        using var target = new RenderTargetBitmap(new PixelSize(size, size), new Vector(96, 96));
        using (DrawingContext ctx = target.CreateDrawingContext(clear: true))
        {
            double pad = Math.Max(1.0, size * 0.04);
            var appRect = new Rect(pad, pad, size - (pad * 2.0), size - (pad * 2.0));

            if (appIconBitmap is not null
                && appIconBitmap.PixelSize.Width > 0
                && appIconBitmap.PixelSize.Height > 0)
            {
                var srcRect = new Rect(0, 0, appIconBitmap.PixelSize.Width, appIconBitmap.PixelSize.Height);
                ctx.DrawImage(appIconBitmap, srcRect, appRect);
            }
            else
            {
                // Fallback neutral app tile when no native app bitmap is available.
                double corner = Math.Max(2.0, size * 0.20);
                ctx.DrawRectangle(
                    s_fallbackTileBrush,
                    new Pen(s_ringStrokeBrush, Math.Max(1.0, size * 0.02)),
                    new RoundedRect(appRect, corner));

                double innerPad = size * 0.28;
                double boxSize = Math.Max(2.0, size - (innerPad * 2.0));
                ctx.DrawRectangle(
                    null,
                    new Pen(s_fallbackGlyphBrush, Math.Max(1.2, size * 0.055), lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round),
                    new RoundedRect(new Rect(innerPad, innerPad, boxSize, boxSize), Math.Max(1.5, size * 0.08)));
            }

            // Bottom-right Sandvisor Split Cube corner badge (~42% of icon size) with crisp white cutout halo
            // so the badge stays legible on both dark Windows wallpapers and blue app icons.
            double badgeSize = Math.Round(size * 0.42);
            double haloPad = Math.Max(1.0, Math.Round(size * 0.035));
            double outerSize = badgeSize + (haloPad * 2.0);
            double outerX = size - outerSize;
            double outerY = size - outerSize;
            double outerRadius = Math.Max(2.5, outerSize * 0.26);

            ctx.DrawRectangle(
                s_ringBrush,
                new Pen(s_ringStrokeBrush, Math.Max(0.75, size * 0.012)),
                new RoundedRect(new Rect(outerX, outerY, outerSize, outerSize), outerRadius));

            double scale = badgeSize / 48.0;
            Matrix brandTransform = Matrix.CreateScale(scale, scale)
                * Matrix.CreateTranslation(outerX + haloPad, outerY + haloPad);
            using (ctx.PushTransform(brandTransform))
            {
                ctx.DrawRectangle(s_cobaltBrush, null, new RoundedRect(new Rect(0, 0, 48, 48), 12));
                ctx.DrawGeometry(s_whiteFull, null, s_brandTopFacet);
                ctx.DrawGeometry(s_white72, null, s_brandLeftFacet);
                ctx.DrawGeometry(s_white48, null, s_brandRightFacet);
            }
        }

        using var ms = new MemoryStream(capacity: 4096);
        target.Save(ms, PngBitmapEncoderOptions.Default);
        return ms.ToArray();
    }

    private string ResolveSandvisorAppExecutablePath()
    {
        if (!string.IsNullOrWhiteSpace(_appExecutablePathOverride))
        {
            return _appExecutablePathOverride;
        }

        string candidate = Path.Combine(AppContext.BaseDirectory, "Sandvisor.App.exe");
        if (File.Exists(candidate))
        {
            return candidate;
        }

        string? procPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(procPath)
            && Path.GetFileName(procPath).Equals("Sandvisor.App.exe", StringComparison.OrdinalIgnoreCase))
        {
            return procPath;
        }

        return candidate;
    }

    private static AppShortcutManifestEntry? FindManifestEntry(
        IReadOnlyList<AppShortcutManifestEntry> entries,
        string appId)
    {
        int idx = FindManifestEntryIndex(entries, appId);
        return idx >= 0 ? entries[idx] : null;
    }

    private static int FindManifestEntryIndex(
        IReadOnlyList<AppShortcutManifestEntry> entries,
        string appId)
    {
        for (int i = 0; i < entries.Count; i++)
        {
            if (string.Equals(entries[i].AppId, appId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }
}
