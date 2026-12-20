using System.Globalization;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Services;

/// <summary>
/// Pure zero-Avalonia formatter for live directory copy progress shared between
/// <c>TrayDaemonHost</c> (native Win11 progress toasts) and <c>MainViewModel</c>
/// (Home launch checklist and Top-Bar Status Popover).
/// </summary>
public static class CopyProgressFormatter
{
    public static double ComputePercent(CopyProgressInfo progress)
    {
        ArgumentNullException.ThrowIfNull(progress);

        if (progress.TotalBytes > 0)
        {
            return Math.Clamp((double)progress.BytesCopied / progress.TotalBytes * 100.0, 0.0, 100.0);
        }

        if (progress.TotalFiles > 0)
        {
            return Math.Clamp((double)progress.FilesCompleted / progress.TotalFiles * 100.0, 0.0, 100.0);
        }

        return 0.0;
    }

    public static bool IsIndeterminate(CopyProgressInfo progress)
    {
        ArgumentNullException.ThrowIfNull(progress);
        return progress.TotalBytes <= 0 && progress.TotalFiles <= 0;
    }

    public static string FormatStatusSummary(CopyProgressInfo progress, double? bytesPerSecond = null)
    {
        ArgumentNullException.ThrowIfNull(progress);

        string copiedText = FormatByteCount(progress.BytesCopied);
        string totalText = FormatByteCount(Math.Max(progress.TotalBytes, progress.BytesCopied));

        if (bytesPerSecond is > 1024.0)
        {
            return AppStrings.Format(
                "Home.CopyProgressSpeedFormat",
                progress.FilesCompleted,
                Math.Max(progress.TotalFiles, progress.FilesCompleted),
                copiedText,
                totalText,
                FormatByteCount((long)bytesPerSecond.Value));
        }

        return AppStrings.Format(
            "Home.CopyProgressSummaryFormat",
            progress.FilesCompleted,
            Math.Max(progress.TotalFiles, progress.FilesCompleted),
            copiedText,
            totalText);
    }

    /// <summary>
    /// Compact progress summary sized for narrow containers (e.g. 292px Top-Bar Status Popover)
    /// without truncating key byte/file counts.
    /// </summary>
    public static string FormatCompactSummary(CopyProgressInfo progress)
    {
        ArgumentNullException.ThrowIfNull(progress);

        string copiedText = FormatByteCount(progress.BytesCopied);
        string totalText = FormatByteCount(Math.Max(progress.TotalBytes, progress.BytesCopied));

        if (progress.TotalFiles > 0)
        {
            int totalFiles = Math.Max(progress.TotalFiles, progress.FilesCompleted);
            return string.Create(
                CultureInfo.CurrentCulture,
                $"{progress.FilesCompleted}/{totalFiles}, {copiedText} / {totalText}");
        }

        return string.Create(CultureInfo.CurrentCulture, $"{copiedText} / {totalText}");
    }

    public static string FormatByteCount(long bytes)
    {
        if (bytes < 0)
        {
            bytes = 0;
        }

        const double Kb = 1024.0;
        const double Mb = 1024.0 * 1024.0;
        const double Gb = 1024.0 * 1024.0 * 1024.0;

        if (bytes >= Gb)
        {
            return string.Create(CultureInfo.CurrentCulture, $"{bytes / Gb:0.0} GB");
        }

        if (bytes >= Mb)
        {
            return string.Create(CultureInfo.CurrentCulture, $"{bytes / Mb:0.0} MB");
        }

        if (bytes >= Kb)
        {
            return string.Create(CultureInfo.CurrentCulture, $"{bytes / Kb:0.#} KB");
        }

        return string.Create(CultureInfo.CurrentCulture, $"{bytes} B");
    }
}
