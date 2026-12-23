using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Cli.Commands;

internal sealed record CliContext(
    CliRuntimeEnvironment Env,
    CliGlobalOptions Globals,
    CliOutputWriter Output,
    CliIpcClient Ipc,
    RollingDiagnosticLogger? Logger);
