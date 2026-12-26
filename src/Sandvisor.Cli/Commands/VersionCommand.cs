using System.Globalization;
using System.Runtime.InteropServices;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class VersionCommand
{
    private static readonly CliOptionSpec[] s_options =
    [
        new("check-service"),
    ];

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_options, "version");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected argument '{parsed.Positionals[0]}'.", command: "version");
        }

        string cliVersion = ctx.Env.GetCliVersion();
        string runtimeVersion = RuntimeInformation.FrameworkDescription;
        string osVersion = Environment.OSVersion.VersionString;
        string osDetail = HostDiagnosticsSnapshot.ReadWindowsOsSummary();
        int osBuild = Environment.OSVersion.Version.Build;

        bool? serviceReachable = null;
        string? serviceState = null;
        string? serviceVersion = null;

        if (parsed.HasFlag("check-service"))
        {
            serviceState = HostDiagnosticsSnapshot.QueryWindowsServiceState(SandvisorConstants.ServiceName);
            try
            {
                IpcResponse status = await ctx.Ipc.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
                    "version",
                    cancellationToken,
                    defaultTimeout: TimeSpan.FromSeconds(5),
                    allowUacRetry: false).ConfigureAwait(false);
                serviceReachable = status.Success;
                serviceVersion = status.ServiceVersion;
            }
            catch (CliException ex) when (ex.Error.ExitCode == CliExitCodes.ServiceUnavailable)
            {
                serviceReachable = false;
            }
        }

        var dto = new CliVersionDto(
            CliVersion: cliVersion,
            RuntimeVersion: runtimeVersion,
            OsVersion: osVersion,
            OsDetail: osDetail,
            OsBuild: osBuild,
            IsElevatedAdmin: ctx.Env.IsElevatedAdmin,
            ServiceReachable: serviceReachable,
            ServiceState: serviceState,
            ServiceVersion: serviceVersion);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("version", dto, CliJsonContext.Default.CliVersionDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(cliVersion);
            return CliExitCodes.Success;
        }

        var pairs = new List<(string, string)>
        {
            ("CLI Version", cliVersion),
            ("Runtime", runtimeVersion),
            ("OS", $"{osDetail} (Build {osBuild})"),
            ("Elevated", ctx.Env.IsElevatedAdmin ? "yes" : "no"),
        };
        if (parsed.HasFlag("check-service"))
        {
            pairs.Add(("Service State", serviceState ?? "unknown"));
            pairs.Add(("Service Reachable", serviceReachable == true ? "yes" : "no"));
            pairs.Add(("Service Version", serviceVersion ?? "unknown"));
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout, pairs);
        return CliExitCodes.Success;
    }
}
