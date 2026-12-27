using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace Sandvisor.Analysis;

/// <summary>Opt-in, unprivileged, offline file inspection. Run outside the telemetry database transaction.</summary>
public static class SuricataRunner
{
    private const int MiB = 1024 * 1024;
    private const int MaxOutputBytes = 8 * MiB;

    public static async Task<SuricataResult> ScanAsync(SuricataRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (!request.Enabled)
        {
            return Failure("disabled");
        }

        if (request.Run == Guid.Empty || request.Epoch == Guid.Empty || request.Run == request.Epoch ||
            request.TimeoutSeconds is < 1 or > 120 || request.Rules?.Path is not { } rulePath ||
            !rulePath.EndsWith(".rules", StringComparison.OrdinalIgnoreCase))
        {
            return Failure("invalid-request");
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(request.TimeoutSeconds));
        CancellationToken token = deadline.Token;
        try
        {
            DirectoryInfo work = Directory.CreateTempSubdirectory("Sandvisor-Scan-");
            try
            {
                // Stable local names avoid command injection, glob expansion and accidental input deletion.
                using FileStream executable = OpenInput(request.Executable, 256 * MiB);
                await VerifyAsync(executable, request.Executable.Sha256, token).ConfigureAwait(false);
                await StageAsync(request.Configuration, "offline.yaml", 1 * MiB).ConfigureAwait(false);
                await StageAsync(request.Rules, "selection.rules", 64 * MiB).ConfigureAwait(false);
                await StageAsync(request.Capture, "capture.pcap", 16 * MiB).ConfigureAwait(false);
                string eve = Path.Combine(work.FullName, "eve.json");
                int exitCode = await InspectAsync(executable.Name, work.FullName, eve, token).ConfigureAwait(false);
                if (exitCode != 0)
                {
                    return Failure("engine-failed");
                }

                var output = new FileInfo(eve);
                if (!output.Exists || output.LinkTarget != null || output.Length is <= 0 or > MaxOutputBytes)
                {
                    return Failure("invalid-output");
                }

                using FileStream log = output.OpenRead();
                byte[] bytes = new byte[output.Length];
                await log.ReadExactlyAsync(bytes, token).ConfigureAwait(false);
                if (log.Length != bytes.Length)
                {
                    return Failure("invalid-output");
                }
                return SuricataEve.Read(request, bytes, token);

                async Task StageAsync(SuricataInput input, string name, int limit)
                {
                    using FileStream source = OpenInput(input, limit);
                    string target = Path.Combine(work.FullName, name);
                    using FileStream copy = new(target, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
                    byte[] buffer = new byte[64 * 1024];
                    int count;
                    while ((count = await source.ReadAsync(buffer, token).ConfigureAwait(false)) > 0)
                    {
                        if (copy.Position + count > limit)
                        {
                            throw new InvalidDataException();
                        }
                        await copy.WriteAsync(buffer.AsMemory(0, count), token).ConfigureAwait(false);
                    }
                    copy.Position = 0;
                    await VerifyAsync(copy, input.Sha256, token).ConfigureAwait(false);
                }
            }
            finally
            {
                work.Delete(recursive: true);
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Failure("timeout");
        }
        catch (InvalidDataException)
        {
            return Failure("invalid-input");
        }
        catch (JsonException)
        {
            return Failure("invalid-output");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or Win32Exception)
        {
            return Failure("local-io");
        }

        SuricataResult Failure(string reason) => new(request.Run, request.Epoch,
            request.Capture?.Sha256 ?? "", request.Rules?.Sha256 ?? "",
            reason == "disabled" ? "disabled" : "unavailable", reason, 0, 0, []);
    }

    private static FileStream OpenInput(SuricataInput input, int limit)
    {
        if (input is not { Path.Length: > 0, Sha256.Length: 64 } ||
            !Path.IsPathFullyQualified(input.Path) || input.Path.StartsWith(@"\\", StringComparison.Ordinal) ||
            input.Path.StartsWith("//", StringComparison.Ordinal))
        {
            throw new InvalidDataException();
        }

        var file = new FileInfo(input.Path);
        if (!file.Exists || file.LinkTarget != null || file.Length <= 0 || file.Length > limit)
        {
            throw new InvalidDataException();
        }
        return file.Open(FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    private static async Task VerifyAsync(Stream file, string expected, CancellationToken token)
    {
        byte[] hash = await SHA256.HashDataAsync(file, token).ConfigureAwait(false);
        if (!Convert.ToHexString(hash).Equals(expected, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException();
        }
    }

    private static async Task<int> InspectAsync(string executable, string work, string eve, CancellationToken token)
    {
        var start = new ProcessStartInfo(executable)
        {
            WorkingDirectory = work,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            ArgumentList =
            {
                "-r", "capture.pcap", "-S", "selection.rules", "-c", "offline.yaml", "-l", work,
                "--runmode", "single", "--init-errors-fatal", "-k", "all",
                "--set", "unix-command.enabled=no", "--set", "security.lua.allow-rules=false"
            }
        };
        start.Environment.Clear();
        if (OperatingSystem.IsWindows())
        {
            start.Environment["SystemRoot"] = Environment.GetEnvironmentVariable("SystemRoot");
        }
        start.Environment["TZ"] = "UTC";
        token.ThrowIfCancellationRequested();
        using Process process = Process.Start(start) ?? throw new IOException();
        try
        {
            Task output = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, token);
            Task errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, token);
            Task exit = process.WaitForExitAsync(token);
            using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(50));
            while (!exit.IsCompleted && await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
            {
                if (new FileInfo(eve) is { Exists: true, Length: > MaxOutputBytes })
                {
                    return -1;
                }
            }
            await Task.WhenAll(exit, output, errors).ConfigureAwait(false);
            return process.ExitCode;
        }
        finally
        {
            if (!process.HasExited)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException) when (process.HasExited)
                {
                    // Normal exit raced with cancellation.
                }
                await process.WaitForExitAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }
    }
}
