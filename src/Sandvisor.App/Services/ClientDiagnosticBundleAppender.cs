using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.App.Services;

/// <summary>
/// Appends client-side display topology and interactive user-session logs
/// (<c>%LocalAppData%\Sandvisor\logs\*.log</c>) into the Service-generated
/// diagnostic archive without ever failing an already-completed backend export.
/// </summary>
public static class ClientDiagnosticBundleAppender
{
    private const int MaxRecentLogFiles = 16;
    private const long MaxLogFileTailBytes = 5L * 1024 * 1024;
    private const string ClientDisplaysEntryName = "client/displays.txt";
    private const string ClientLogsEntryPrefix = "client/logs/";

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static async Task AppendClientDiagnosticsAsync(
        string zipPath,
        string? logDirectoryOverride = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(zipPath) || !File.Exists(zipPath))
        {
            AppDiagnostics.Warning("DiagnosticsExport", $"Skipped client diagnostics append; archive missing at '{zipPath}'.");
            return;
        }

        string logDirectory = string.IsNullOrWhiteSpace(logDirectoryOverride)
            ? DiagnosticLogPaths.GetUserLogsDirectory()
            : logDirectoryOverride.Trim();

        await Task.Run(() => AppendCore(zipPath, logDirectory, cancellationToken), cancellationToken)
            .ConfigureAwait(false);
    }

    private static void AppendCore(string zipPath, string logDirectory, CancellationToken cancellationToken)
    {
        try
        {
            using var zipStream = new FileStream(zipPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            using var archive = new ZipArchive(zipStream, ZipArchiveMode.Update, leaveOpen: false);

            WriteDisplaySummaryEntry(archive);
            WriteRecentLogEntries(archive, logDirectory, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or NotSupportedException)
        {
            AppDiagnostics.Warning(
                "DiagnosticsExport",
                $"Failed to append client diagnostics to '{zipPath}'.",
                ex);
        }
    }

    private static void WriteDisplaySummaryEntry(ZipArchive archive)
    {
        archive.GetEntry(ClientDisplaysEntryName)?.Delete();
        ZipArchiveEntry entry = archive.CreateEntry(ClientDisplaysEntryName, CompressionLevel.Optimal);

        var sb = new StringBuilder(1024);
        sb.AppendLine(CultureInfo.InvariantCulture, $"CapturedUtc={DateTimeOffset.UtcNow:O}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"OSVersion={Environment.OSVersion.VersionString}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"OSDescription={RuntimeInformation.OSDescription}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"ProcessArchitecture={RuntimeInformation.ProcessArchitecture}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Is64BitProcess={Environment.Is64BitProcess}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"ClientDebugLoggingEnabled={AppDiagnostics.IsDebugEnabled}");

        try
        {
            HostDisplayTopologySnapshot snapshot = HostDisplayTopology.Capture();
            sb.AppendLine();
            sb.AppendLine(snapshot.FormatSummary());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("DiagnosticsExport", "Failed to capture host display topology.", ex);
            sb.AppendLine();
            sb.AppendLine(CultureInfo.InvariantCulture, $"TopologyCaptureError={ex.GetType().Name}: {ex.Message}");
        }

        using Stream entryStream = entry.Open();
        using var writer = new StreamWriter(entryStream, s_utf8NoBom, leaveOpen: false);
        writer.Write(sb.ToString());
    }

    private static void WriteRecentLogEntries(
        ZipArchive archive,
        string logDirectory,
        CancellationToken cancellationToken)
    {
        if (!Directory.Exists(logDirectory))
        {
            return;
        }

        string[] files;
        try
        {
            files = Directory.GetFiles(logDirectory, "*.log", SearchOption.TopDirectoryOnly);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppDiagnostics.Warning(
                "DiagnosticsExport",
                $"Unable to enumerate client logs in '{logDirectory}'.",
                ex);
            return;
        }

        if (files.Length == 0)
        {
            return;
        }

        List<(string Path, DateTime LastWriteUtc)> candidates = new(files.Length);
        for (int i = 0; i < files.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                candidates.Add((files[i], File.GetLastWriteTimeUtc(files[i])));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AppDiagnostics.Warning(
                    "DiagnosticsExport",
                    $"Skipped log file timestamp read for '{files[i]}'.",
                    ex);
            }
        }

        candidates.Sort(static (left, right) => right.LastWriteUtc.CompareTo(left.LastWriteUtc));
        int count = Math.Min(candidates.Count, MaxRecentLogFiles);

        byte[] buffer = new byte[64 * 1024];
        for (int i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string filePath = candidates[i].Path;
            string fileName = Path.GetFileName(filePath);
            if (string.IsNullOrWhiteSpace(fileName))
            {
                continue;
            }

            try
            {
                using var sourceStream = new FileStream(
                    filePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);

                string entryName = string.Concat(ClientLogsEntryPrefix, fileName);
                archive.GetEntry(entryName)?.Delete();
                ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);

                using Stream entryStream = entry.Open();
                long totalLength = sourceStream.Length;
                if (totalLength > MaxLogFileTailBytes)
                {
                    long skippedBytes = totalLength - MaxLogFileTailBytes;
                    sourceStream.Seek(skippedBytes, SeekOrigin.Begin);
                    byte[] header = s_utf8NoBom.GetBytes(
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"[...truncated first {skippedBytes} bytes; showing last {MaxLogFileTailBytes} bytes...]{Environment.NewLine}"));
                    entryStream.Write(header, 0, header.Length);
                }

                long remaining = Math.Min(totalLength, MaxLogFileTailBytes);
                while (remaining > 0)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    int toRead = (int)Math.Min(buffer.Length, remaining);
                    int read = sourceStream.Read(buffer, 0, toRead);
                    if (read <= 0)
                    {
                        break;
                    }

                    entryStream.Write(buffer, 0, read);
                    remaining -= read;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                AppDiagnostics.Warning(
                    "DiagnosticsExport",
                    $"Skipped client log file '{filePath}' while updating diagnostic archive.",
                    ex);
            }
        }
    }
}
