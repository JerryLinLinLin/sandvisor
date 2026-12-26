using System.ComponentModel;
using System.Diagnostics;

namespace Sandvisor.Core.Storage;

internal static class DiskpartRunner
{
    internal static Task<string> RunScriptAsync(
        string scriptPath,
        CancellationToken cancellationToken) =>
        RunSystemToolAsync("diskpart.exe", ["/s", scriptPath], cancellationToken);

    internal static async Task<string> RunSystemToolAsync(
        string toolFileName,
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken)
    {
        string executablePath = Path.Combine(Environment.SystemDirectory, toolFileName);
        var startInfo = new ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        for (int i = 0; i < arguments.Count; i++)
        {
            startInfo.ArgumentList.Add(arguments[i]);
        }

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start '{executablePath}'.");
        }

        Task<string> stdOutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> stdErrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            await Task.WhenAll(stdOutTask, stdErrTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            TryKillProcessTree(process);
            throw;
        }

        string stdOut = await stdOutTask.ConfigureAwait(false);
        string stdErr = await stdErrTask.ConfigureAwait(false);

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"{toolFileName} exited with code {process.ExitCode}. "
                + $"Output: {TrimDiagnosticOutput(stdOut, stdErr)}");
        }

        return stdOut;
    }

    internal static string TrimDiagnosticOutput(string stdOut, string stdErr)
    {
        string combined = string.IsNullOrWhiteSpace(stdErr)
            ? stdOut.Trim()
            : $"{stdOut.Trim()} {stdErr.Trim()}".Trim();

        const int MaxLength = 1000;
        return combined.Length <= MaxLength ? combined : combined[^MaxLength..];
    }

    internal static void TryKillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                _ = process.WaitForExit(5000);
            }
        }
        catch (InvalidOperationException)
        {
            // Process already exited.
        }
        catch (Win32Exception)
        {
            // Process is terminating.
        }
    }
}
