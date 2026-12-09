using Sandvisor.Core.Models;

namespace Sandvisor.Core.Diagnostics;

/// <summary>
/// Centralizes Sandvisor log directory resolution while enforcing the
/// <c>C:\ProgramData\Sandvisor</c> host-safety boundary for machine-wide logs
/// and <c>%LocalAppData%\Sandvisor\logs</c> for interactive user-session logs.
/// </summary>
public static class DiagnosticLogPaths
{
    public const string LogsDirectoryName = "logs";

    public static string GetServiceLogsDirectory(string? dataRootPath = null)
    {
        string root = string.IsNullOrWhiteSpace(dataRootPath)
            ? SandvisorConstants.DefaultDataRoot
            : dataRootPath.Trim();
        return Path.Combine(root, LogsDirectoryName);
    }

    public static string GetUserLogsDirectory()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }

        return Path.Combine(localAppData, "Sandvisor", LogsDirectoryName);
    }

    public static string SanitizeFileToken(string? rawValue, string fallback = "default")
    {
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return fallback;
        }

        ReadOnlySpan<char> trimmed = rawValue.AsSpan().Trim();
        Span<char> buffer = stackalloc char[Math.Min(trimmed.Length, 64)];
        int written = 0;

        for (int i = 0; i < trimmed.Length && written < buffer.Length; i++)
        {
            char c = trimmed[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
            {
                buffer[written++] = char.ToLowerInvariant(c);
            }
            else if (written > 0 && buffer[written - 1] != '-')
            {
                buffer[written++] = '-';
            }
        }

        while (written > 0 && buffer[written - 1] == '-')
        {
            written--;
        }

        return written > 0 ? new string(buffer[..written]) : fallback;
    }

    public static bool IsDebugLogLevel(string? logLevel)
    {
        return string.Equals(logLevel?.Trim(), "debug", StringComparison.OrdinalIgnoreCase);
    }
}
