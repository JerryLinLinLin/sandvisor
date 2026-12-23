using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Updates;

namespace Sandvisor.Core.Diagnostics;

public readonly record struct DiagnosticLogFileCandidate(string FullPath, DateTime LastWriteUtc);

public readonly record struct DiagnosticLogPrefixQuota(string Prefix, int ReservedCount);

/// <summary>
/// Shared read-only host environment, SCM service status, log quota selection,
/// client log appender, and offline diagnostic bundle helpers used by
/// <c>Sandvisor.Service</c>, <c>Sandvisor.App</c>, and <c>Sandvisor.Cli</c>.
/// </summary>
public static partial class HostDiagnosticsSnapshot
{
    private sealed class SafeScmHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeScmHandle()
            : base(ownsHandle: true)
        {
        }

        public SafeScmHandle(nint existingHandle)
            : base(ownsHandle: true)
        {
            SetHandle(existingHandle);
        }

        protected override bool ReleaseHandle()
        {
            return NativeMethods.CloseServiceHandle(handle) != 0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    public const int DefaultClientMaxLogFiles = 20;
    public const long DefaultMaxLogTailBytes = 5L * 1024 * 1024;
    public const string ClientDisplaysEntryName = "client/displays.txt";
    public const string ClientUpdaterStateEntryName = "client/updater-state.txt";
    public const string ClientLogsEntryPrefix = "client/logs/";
    public const string BundleModeEntryName = "BUNDLE-MODE.txt";

    private const uint ScManagerConnect = 0x0001u;
    private const uint ServiceQueryStatus = 0x0004u;
    private const int ScStatusProcessInfo = 0;
    private const int ErrorAccessDenied = 5;
    private const int ErrorServiceDoesNotExist = 1060;
    private const int MaxUpdaterStateChars = 32 * 1024;

    private static readonly string[] s_monitoredHostServices =
    [
        SandvisorConstants.ServiceName,
        "vmcompute",
        "vmms",
        "hns",
        "WinNat",
    ];

    private static readonly DiagnosticLogPrefixQuota[] s_clientLogQuotas =
    [
        new("tray", 3),
        new("ui", 3),
        new("app", 2),
        new("cli", 2),
        new("shellext", 2),
        new("rail-worker", 4),
        new("msrdpex", 4),
    ];

    public static IReadOnlyList<DiagnosticLogPrefixQuota> DefaultClientLogQuotas => s_clientLogQuotas;

    public static string GetInformationalVersion(Assembly assembly)
    {
        ArgumentNullException.ThrowIfNull(assembly);

        string? informational = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(informational))
        {
            return informational.Trim();
        }

        return assembly.GetName().Version?.ToString() ?? "unknown";
    }

    public static string ReadWindowsOsSummary()
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                writable: false);
            if (key is null)
            {
                return RuntimeInformation.OSDescription;
            }

            string productName = key.GetValue("ProductName") as string ?? "Windows";
            string displayVersion = key.GetValue("DisplayVersion") as string
                ?? key.GetValue("ReleaseId") as string
                ?? string.Empty;
            string currentBuild = key.GetValue("CurrentBuildNumber") as string ?? string.Empty;
            string editionId = key.GetValue("EditionID") as string ?? string.Empty;
            int? ubr = key.GetValue("UBR") is int ubrInt ? ubrInt : null;

            string buildString = string.IsNullOrWhiteSpace(currentBuild)
                ? Environment.OSVersion.Version.ToString()
                : ubr.HasValue
                    ? string.Create(CultureInfo.InvariantCulture, $"{currentBuild}.{ubr.Value}")
                    : currentBuild;

            return string.Create(
                CultureInfo.InvariantCulture,
                $"{productName} | DisplayVersion={displayVersion} | Edition={editionId} | Build={buildString}");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return $"{RuntimeInformation.OSDescription} (registry detail unavailable: {ex.Message})";
        }
    }

    public static unsafe bool TryQueryWindowsServiceProcessId(
        string serviceName,
        out uint currentState,
        out int processId)
    {
        currentState = 0;
        processId = 0;
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return false;
        }

        nint rawScm = NativeMethods.OpenSCManagerW(null, null, ScManagerConnect);
        if (rawScm == nint.Zero)
        {
            return false;
        }

        using var scm = new SafeScmHandle(rawScm);
        nint rawService = NativeMethods.OpenServiceW(scm.DangerousGetHandle(), serviceName, ServiceQueryStatus);
        if (rawService == nint.Zero)
        {
            return false;
        }

        using var service = new SafeScmHandle(rawService);
        ServiceStatusProcess status = default;
        uint needed = 0;
        int ok = NativeMethods.QueryServiceStatusEx(
            service.DangerousGetHandle(),
            ScStatusProcessInfo,
            (byte*)&status,
            (uint)sizeof(ServiceStatusProcess),
            out needed);

        if (ok == 0)
        {
            return false;
        }

        currentState = status.CurrentState;
        processId = checked((int)status.ProcessId);
        return true;
    }

    public static unsafe string QueryWindowsServiceState(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return "Unknown";
        }

        nint rawScm = NativeMethods.OpenSCManagerW(null, null, ScManagerConnect);
        if (rawScm == nint.Zero)
        {
            int scmError = Marshal.GetLastPInvokeError();
            return scmError == ErrorAccessDenied
                ? "AccessDenied"
                : string.Create(CultureInfo.InvariantCulture, $"ScmError({scmError})");
        }

        using var scm = new SafeScmHandle(rawScm);
        nint rawService = NativeMethods.OpenServiceW(scm.DangerousGetHandle(), serviceName, ServiceQueryStatus);
        if (rawService == nint.Zero)
        {
            int openError = Marshal.GetLastPInvokeError();
            return openError switch
            {
                ErrorServiceDoesNotExist => "NotInstalled",
                ErrorAccessDenied => "AccessDenied",
                _ => string.Create(CultureInfo.InvariantCulture, $"OpenError({openError})"),
            };
        }

        using var service = new SafeScmHandle(rawService);
        ServiceStatusProcess status = default;
        uint needed = 0;
        int ok = NativeMethods.QueryServiceStatusEx(
            service.DangerousGetHandle(),
            ScStatusProcessInfo,
            (byte*)&status,
            (uint)sizeof(ServiceStatusProcess),
            out needed);

        if (ok == 0)
        {
            int queryError = Marshal.GetLastPInvokeError();
            return string.Create(CultureInfo.InvariantCulture, $"QueryError({queryError})");
        }

        string stateName = status.CurrentState switch
        {
            1 => "Stopped",
            2 => "StartPending",
            3 => "StopPending",
            4 => "Running",
            5 => "ContinuePending",
            6 => "PausePending",
            7 => "Paused",
            _ => string.Create(CultureInfo.InvariantCulture, $"State({status.CurrentState})"),
        };

        return status.ProcessId > 0
            ? string.Create(CultureInfo.InvariantCulture, $"{stateName} (pid={status.ProcessId})")
            : status.Win32ExitCode != 0
                ? string.Create(CultureInfo.InvariantCulture, $"{stateName} (win32Exit={status.Win32ExitCode})")
                : stateName;
    }

    public static string FormatHostServicesSummary()
    {
        var sb = new StringBuilder(256);
        for (int i = 0; i < s_monitoredHostServices.Length; i++)
        {
            string svc = s_monitoredHostServices[i];
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"{svc}: {QueryWindowsServiceState(svc)}"));
        }

        return sb.ToString().TrimEnd();
    }

    public static string FormatDriveSpaceSummary(IReadOnlyList<string?> paths)
    {
        var seenRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder(256);

        for (int i = 0; i < paths.Count; i++)
        {
            string? path = paths[i];
            if (string.IsNullOrWhiteSpace(path))
            {
                continue;
            }

            try
            {
                string? root = Path.GetPathRoot(Path.GetFullPath(path));
                if (string.IsNullOrWhiteSpace(root) || !seenRoots.Add(root))
                {
                    continue;
                }

                var drive = new DriveInfo(root);
                if (!drive.IsReady)
                {
                    sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"{root}: not ready"));
                    continue;
                }

                double freeGb = drive.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0);
                double totalGb = drive.TotalSize / (1024.0 * 1024.0 * 1024.0);
                sb.AppendLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"{root}: {freeGb:F2} GB free / {totalGb:F2} GB total ({drive.DriveFormat})"));
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
            {
            }
        }

        return sb.Length > 0 ? sb.ToString().TrimEnd() : "(drive space unavailable)";
    }

    public static string ReadClientUpdaterStateSummary()
    {
        try
        {
            string statePath = UpdateCoordinator.GetDefaultStateFilePath();
            string? stateDir = Path.GetDirectoryName(statePath);
            if (string.IsNullOrWhiteSpace(stateDir))
            {
                return $"StateFile={statePath}\r\nStatus=SkippedUnsafePath";
            }

            string fullStateDir = Path.GetFullPath(stateDir)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            try
            {
                DirectoryAclHelper.EnsureNoNameSurrogateReparsePointsInAncestors(fullStateDir);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or NotSupportedException or PathTooLongException)
            {
                return $"StateFile={statePath}\r\nStatus=SkippedUnsafePath";
            }

            if (IsPrivilegedSystemDirectory(fullStateDir) || DirectoryAclHelper.IsDirectoryReparsePoint(fullStateDir))
            {
                return $"StateFile={statePath}\r\nStatus=SkippedUnsafePath";
            }

            if (!Directory.Exists(fullStateDir))
            {
                return $"StateFile={statePath}\r\nStatus=NotFound";
            }

            if (!TryResolveSafeClientDiagnosticsDirectory(fullStateDir, out string? resolvedStateDir, filePath: statePath))
            {
                return $"StateFile={statePath}\r\nStatus=SkippedUnsafePath";
            }

            using SafeFileHandle? handle = RollingDiagnosticLogger.OpenVerifiedLogFileHandle(
                statePath,
                resolvedStateDir!,
                PipeSecurityNative.GenericRead,
                PipeSecurityNative.OpenExisting,
                out _);
            if (handle is null || handle.IsInvalid)
            {
                return $"StateFile={statePath}\r\nStatus=NotFound";
            }

            using var stream = new FileStream(handle, FileAccess.Read, bufferSize: 4096, isAsync: false);
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            char[] buffer = new char[MaxUpdaterStateChars + 1];
            int totalRead = 0;
            while (totalRead < buffer.Length)
            {
                int read = reader.Read(buffer, totalRead, buffer.Length - totalRead);
                if (read <= 0)
                {
                    break;
                }

                totalRead += read;
            }

            string raw = totalRead > MaxUpdaterStateChars
                ? new string(buffer, 0, MaxUpdaterStateChars) + "\r\n[...truncated...]"
                : new string(buffer, 0, totalRead);

            return $"StateFile={statePath}\r\n{raw}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"UpdaterStateReadError={ex.GetType().Name}: {ex.Message}";
        }
    }

    public static bool IsFileReparsePoint(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            return false;
        }

        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    /// <summary>
    /// Selects up to <paramref name="maxTotalFiles"/> log candidates while guaranteeing
    /// reserved slots for each configured filename prefix so noisy logs cannot evict
    /// critical logs (<c>service</c>, <c>setup</c>, <c>tray</c>, <c>ui</c>, etc.).
    /// </summary>
    public static List<DiagnosticLogFileCandidate> SelectLogsWithPrefixQuotas(
        IReadOnlyList<DiagnosticLogFileCandidate> candidates,
        IReadOnlyList<DiagnosticLogPrefixQuota> quotas,
        int maxTotalFiles)
    {
        if (candidates.Count == 0 || maxTotalFiles <= 0)
        {
            return [];
        }

        var sorted = new List<DiagnosticLogFileCandidate>(candidates);
        sorted.Sort(static (left, right) => right.LastWriteUtc.CompareTo(left.LastWriteUtc));

        var selected = new List<DiagnosticLogFileCandidate>(Math.Min(sorted.Count, maxTotalFiles));
        var selectedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int q = 0; q < quotas.Count && selected.Count < maxTotalFiles; q++)
        {
            DiagnosticLogPrefixQuota quota = quotas[q];
            if (quota.ReservedCount <= 0 || string.IsNullOrWhiteSpace(quota.Prefix))
            {
                continue;
            }

            int takenForPrefix = 0;
            for (int i = 0; i < sorted.Count && takenForPrefix < quota.ReservedCount && selected.Count < maxTotalFiles; i++)
            {
                DiagnosticLogFileCandidate candidate = sorted[i];
                if (selectedPaths.Contains(candidate.FullPath))
                {
                    continue;
                }

                string fileName = Path.GetFileName(candidate.FullPath);
                if (MatchesLogPrefix(fileName, quota.Prefix))
                {
                    selected.Add(candidate);
                    selectedPaths.Add(candidate.FullPath);
                    takenForPrefix++;
                }
            }
        }

        for (int i = 0; i < sorted.Count && selected.Count < maxTotalFiles; i++)
        {
            DiagnosticLogFileCandidate candidate = sorted[i];
            if (selectedPaths.Add(candidate.FullPath))
            {
                selected.Add(candidate);
            }
        }

        return selected;
    }

    public static async Task AppendClientDiagnosticsToZipAsync(
        string zipPath,
        string? logDirectoryOverride = null,
        string? redactionKeyBase64 = null,
        bool clientDebugLoggingEnabled = false,
        IDiagnosticSink? warningSink = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(zipPath) || !File.Exists(zipPath))
        {
            warningSink?.LogWarning("DiagnosticsExport", $"Skipped client diagnostics append; archive missing at '{zipPath}'.");
            return;
        }

        string logDirectory = string.IsNullOrWhiteSpace(logDirectoryOverride)
            ? DiagnosticLogPaths.GetUserLogsDirectory()
            : logDirectoryOverride.Trim();

        var redactor = new DiagnosticRedactor(redactionKeyBase64);

        try
        {
            await using var zipStream = new FileStream(zipPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            using var archive = new ZipArchive(zipStream, ZipArchiveMode.Update, leaveOpen: false, entryNameEncoding: Encoding.UTF8);

            await AppendClientEntriesToArchiveAsync(
                archive,
                logDirectory,
                redactor,
                clientDebugLoggingEnabled,
                warningSink,
                cancellationToken).ConfigureAwait(false);

            await DiagnosticRedactor.EnsureRedactionNoticeEntryAsync(archive, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or NotSupportedException)
        {
            warningSink?.LogWarning("DiagnosticsExport", $"Failed to append client diagnostics to '{zipPath}'.", ex);
        }
    }

    public static async Task<string> CreateOfflineDiagnosticBundleAsync(
        string outputZipPath,
        string reason,
        Assembly callerAssembly,
        string? logDirectoryOverride = null,
        bool clientDebugLoggingEnabled = false,
        IDiagnosticSink? warningSink = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(outputZipPath);
        ArgumentNullException.ThrowIfNull(callerAssembly);

        string fullOutputPath = Path.GetFullPath(outputZipPath.Trim().Trim('"'));
        string? parentDir = Path.GetDirectoryName(fullOutputPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        string logDirectory = string.IsNullOrWhiteSpace(logDirectoryOverride)
            ? DiagnosticLogPaths.GetUserLogsDirectory()
            : logDirectoryOverride.Trim();

        var redactor = new DiagnosticRedactor();
        string eventLogsText = await WindowsEventLogCollector.CollectSummaryAsync(cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        await using var zipStream = new FileStream(
            fullOutputPath,
            FileMode.Create,
            FileAccess.ReadWrite,
            FileShare.None,
            bufferSize: 65536,
            FileOptions.Asynchronous);
        using var archive = new ZipArchive(zipStream, ZipArchiveMode.Create, leaveOpen: false, entryNameEncoding: Encoding.UTF8);

        string modeSummary = string.Create(
            CultureInfo.InvariantCulture,
            $"BundleMode=OfflineClientFallback\r\nReason={reason}\r\nCapturedAtUtc={DateTimeOffset.UtcNow:O}\r\nNote=Sandvisor.Service logs, state-redacted.json, and live GuestAgent diagnostics were unavailable. Only user-accessible client diagnostics, service status, and user-readable event logs are included.");
        await redactor.WriteRedactedTextEntryAsync(archive, BundleModeEntryName, modeSummary, cancellationToken)
            .ConfigureAwait(false);

        string envSummary = BuildOfflineEnvironmentSummary(callerAssembly, reason, clientDebugLoggingEnabled);
        await redactor.WriteRedactedTextEntryAsync(archive, "environment-offline.txt", envSummary, cancellationToken)
            .ConfigureAwait(false);

        await redactor.WriteRedactedTextEntryAsync(archive, "event-logs.txt", eventLogsText, cancellationToken)
            .ConfigureAwait(false);

        await AppendClientEntriesToArchiveAsync(
            archive,
            logDirectory,
            redactor,
            clientDebugLoggingEnabled,
            warningSink,
            cancellationToken).ConfigureAwait(false);

        await DiagnosticRedactor.EnsureRedactionNoticeEntryAsync(archive, cancellationToken).ConfigureAwait(false);
        return fullOutputPath;
    }

    private static async Task AppendClientEntriesToArchiveAsync(
        ZipArchive archive,
        string logDirectory,
        DiagnosticRedactor redactor,
        bool clientDebugLoggingEnabled,
        IDiagnosticSink? warningSink,
        CancellationToken cancellationToken)
    {
        string displaySummary = BuildClientDisplaySummary(clientDebugLoggingEnabled, warningSink);
        await redactor.WriteRedactedTextEntryAsync(archive, ClientDisplaysEntryName, displaySummary, cancellationToken)
            .ConfigureAwait(false);

        string updaterState = ReadClientUpdaterStateSummary();
        await redactor.WriteRedactedTextEntryAsync(archive, ClientUpdaterStateEntryName, updaterState, cancellationToken)
            .ConfigureAwait(false);

        if (!Directory.Exists(logDirectory))
        {
            return;
        }

        if (!TryResolveSafeClientDiagnosticsDirectory(logDirectory, out string? resolvedLogDir))
        {
            warningSink?.LogWarning("DiagnosticsExport", $"Skipped unsafe client log directory '{logDirectory}'.");
            return;
        }

        string[] files;
        try
        {
            files = Directory.GetFiles(resolvedLogDir!, "*.log", SearchOption.TopDirectoryOnly);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            warningSink?.LogWarning("DiagnosticsExport", $"Unable to enumerate client logs in '{resolvedLogDir}'.", ex);
            return;
        }

        if (files.Length == 0)
        {
            return;
        }

        var candidates = new List<DiagnosticLogFileCandidate>(files.Length);
        for (int i = 0; i < files.Length; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IsFileReparsePoint(files[i]))
            {
                continue;
            }

            try
            {
                candidates.Add(new DiagnosticLogFileCandidate(files[i], File.GetLastWriteTimeUtc(files[i])));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                warningSink?.LogWarning("DiagnosticsExport", $"Skipped log file timestamp read for '{files[i]}'.", ex);
            }
        }

        List<DiagnosticLogFileCandidate> selected = SelectLogsWithPrefixQuotas(
            candidates,
            s_clientLogQuotas,
            DefaultClientMaxLogFiles);

        for (int i = 0; i < selected.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string filePath = selected[i].FullPath;
            string fileName = Path.GetFileName(filePath);
            if (string.IsNullOrWhiteSpace(fileName))
            {
                continue;
            }

            try
            {
                using SafeFileHandle? verifiedHandle = RollingDiagnosticLogger.OpenVerifiedLogFileHandle(
                    filePath,
                    resolvedLogDir,
                    PipeSecurityNative.GenericRead,
                    PipeSecurityNative.OpenExisting,
                    out _);
                if (verifiedHandle is null || verifiedHandle.IsInvalid)
                {
                    warningSink?.LogWarning(
                        "DiagnosticsExport",
                        $"Skipped client log file '{filePath}' because it failed handle reparse/path verification.");
                    continue;
                }

                await using var sourceStream = new FileStream(
                    verifiedHandle,
                    FileAccess.Read,
                    bufferSize: 65536,
                    isAsync: false);

                string entryName = string.Concat(ClientLogsEntryPrefix, fileName);
                if (archive.Mode == ZipArchiveMode.Update)
                {
                    archive.GetEntry(entryName)?.Delete();
                }

                ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
                await using Stream entryStream = entry.Open();
                await redactor.CopyRedactedLogTailAsync(
                    sourceStream,
                    entryStream,
                    DefaultMaxLogTailBytes,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                warningSink?.LogWarning(
                    "DiagnosticsExport",
                    $"Skipped client log file '{filePath}' while updating diagnostic archive.",
                    ex);
            }
        }
    }

    private static bool TryResolveSafeClientDiagnosticsDirectory(
        string candidateDirectory,
        [NotNullWhen(true)] out string? resolvedDirectory,
        string? filePath = null)
    {
        resolvedDirectory = null;
        if (string.IsNullOrWhiteSpace(candidateDirectory))
        {
            return false;
        }

        string fullCandidate;
        try
        {
            fullCandidate = Path.GetFullPath(candidateDirectory)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            DirectoryAclHelper.EnsureNoNameSurrogateReparsePointsInAncestors(fullCandidate);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (!RollingDiagnosticLogger.IsLogTailSafe(fullCandidate, filePath))
        {
            return false;
        }

        string? resolved = RollingDiagnosticLogger.TryResolveVerifiedLogDirectory(fullCandidate);
        if (string.IsNullOrWhiteSpace(resolved))
        {
            return false;
        }

        // Prevent HKCU LocalAppData redirection or ancestor junction races from tricking an
        // elevated diagnostics export into reading privileged system/service directories.
        if (IsPrivilegedSystemDirectory(resolved))
        {
            return false;
        }

        resolvedDirectory = resolved;
        return true;
    }

    private static bool IsPrivilegedSystemDirectory(string resolvedPath)
    {
        string normalized = resolvedPath.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

        return IsSameOrDescendantPath(normalized, SandvisorConstants.DefaultDataRoot)
            || IsSameOrDescendantPath(normalized, SandvisorConstants.DefaultUpdatesStagingRoot)
            || (!string.IsNullOrEmpty(programData) && IsSameOrDescendantPath(normalized, programData))
            || (!string.IsNullOrEmpty(windowsDir) && IsSameOrDescendantPath(normalized, windowsDir));
    }

    private static bool IsSameOrDescendantPath(string candidate, string root)
    {
        string normalizedRoot = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.Equals(candidate, normalizedRoot, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return candidate.StartsWith(normalizedRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    private static string BuildClientDisplaySummary(bool clientDebugLoggingEnabled, IDiagnosticSink? warningSink)
    {
        var sb = new StringBuilder(1024);
        sb.AppendLine(CultureInfo.InvariantCulture, $"CapturedUtc={DateTimeOffset.UtcNow:O}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"OSVersion={Environment.OSVersion.VersionString}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"OSDetail={ReadWindowsOsSummary()}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"OSDescription={RuntimeInformation.OSDescription}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"ProcessArchitecture={RuntimeInformation.ProcessArchitecture}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Is64BitProcess={Environment.Is64BitProcess}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"ClientDebugLoggingEnabled={clientDebugLoggingEnabled}");

        try
        {
            HostDisplayTopologySnapshot snapshot = HostDisplayTopology.Capture();
            sb.AppendLine();
            sb.AppendLine(snapshot.FormatSummary());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            warningSink?.LogWarning("DiagnosticsExport", "Failed to capture host display topology.", ex);
            sb.AppendLine();
            sb.AppendLine(CultureInfo.InvariantCulture, $"TopologyCaptureError={ex.GetType().Name}: {ex.Message}");
        }

        return sb.ToString();
    }

    private static string BuildOfflineEnvironmentSummary(
        Assembly callerAssembly,
        string reason,
        bool clientDebugLoggingEnabled)
    {
        var sb = new StringBuilder(1024);
        sb.AppendLine("Sandvisor Offline Diagnostic Environment Summary");
        sb.AppendLine("================================================");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ExportedAtUtc: {DateTimeOffset.UtcNow:O}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"FallbackReason: {reason}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ClientVersion: {GetInformationalVersion(callerAssembly)}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSDetail: {ReadWindowsOsSummary()}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSArchitecture: {RuntimeInformation.OSArchitecture}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ProcessorCount: {Environment.ProcessorCount}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ClientDebugLoggingEnabled: {clientDebugLoggingEnabled}"));
        sb.AppendLine();
        sb.AppendLine("Host Services");
        sb.AppendLine("-------------");
        sb.AppendLine(FormatHostServicesSummary());
        sb.AppendLine();
        sb.AppendLine("Disk Space");
        sb.AppendLine("----------");
        sb.AppendLine(FormatDriveSpaceSummary(
        [
            Environment.SystemDirectory,
            SandvisorConstants.DefaultDataRoot,
            DiagnosticLogPaths.GetUserLogsDirectory(),
        ]));
        return sb.ToString();
    }

    private static bool MatchesLogPrefix(string fileName, string prefix)
    {
        if (!fileName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (fileName.Length == prefix.Length)
        {
            return true;
        }

        char next = fileName[prefix.Length];
        return next is '.' or '-' or '_';
    }

    private static unsafe partial class NativeMethods
    {
        [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial nint OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

        [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial nint OpenServiceW(nint hSCManager, string lpServiceName, uint dwDesiredAccess);

        [LibraryImport("advapi32.dll", EntryPoint = "QueryServiceStatusEx", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int QueryServiceStatusEx(
            nint hService,
            int infoLevel,
            byte* lpBuffer,
            uint cbBufSize,
            out uint pcbBytesNeeded);

        [LibraryImport("advapi32.dll", EntryPoint = "CloseServiceHandle", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int CloseServiceHandle(nint hSCObject);
    }
}
