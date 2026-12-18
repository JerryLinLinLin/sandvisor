using Sandvisor.Core.Diagnostics;

namespace Sandvisor.App.Services;

/// <summary>
/// Appends redacted client-side display topology, updater state, and interactive user-session logs
/// (<c>%LocalAppData%\Sandvisor\logs\*.log</c>) into the Service-generated diagnostic archive
/// without ever failing an already-completed backend export.
/// </summary>
public static class ClientDiagnosticBundleAppender
{
    public static async Task AppendClientDiagnosticsAsync(
        string zipPath,
        string? logDirectoryOverride = null,
        string? redactionKeyBase64 = null,
        CancellationToken cancellationToken = default)
    {
        AppDiagnostics.Flush();
        await HostDiagnosticsSnapshot.AppendClientDiagnosticsToZipAsync(
            zipPath,
            logDirectoryOverride: logDirectoryOverride,
            redactionKeyBase64: redactionKeyBase64,
            clientDebugLoggingEnabled: AppDiagnostics.IsDebugEnabled,
            warningSink: AppDiagnostics.Sink,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }
}
