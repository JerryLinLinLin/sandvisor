namespace Sandvisor.Cli.Infrastructure;

internal enum CliOutputMode
{
    Human = 0,
    Json = 1,
    Quiet = 2,
}

internal enum CliElevationPolicy
{
    Auto = 0,
    ForceElevate = 1,
    NoElevate = 2,
}

internal sealed record CliGlobalOptions(
    CliOutputMode OutputMode,
    bool NoColor,
    CliElevationPolicy ElevationPolicy,
    bool NonInteractive,
    bool HelpRequested,
    bool VersionRequested,
    TimeSpan? TimeoutOverride)
{
    public bool IsJson => OutputMode == CliOutputMode.Json;

    public bool IsQuiet => OutputMode == CliOutputMode.Quiet;

    public bool CanPromptInteractively(CliRuntimeEnvironment env) =>
        !NonInteractive
        && !IsJson
        && env.IsInteractiveTerminal
        && env.SessionId != 0
        && !env.IsCiEnvironment();

    public bool ShouldRequestUacOnElevationRequired(CliRuntimeEnvironment env)
    {
        if (env.IsElevatedAdmin)
        {
            return false;
        }

        if (ElevationPolicy == CliElevationPolicy.NoElevate || env.HasNoElevateEnv() || NonInteractive)
        {
            return false;
        }

        if (env.SessionId == 0)
        {
            return false;
        }

        if (ElevationPolicy == CliElevationPolicy.ForceElevate)
        {
            return true;
        }

        return !IsJson && env.IsInteractiveTerminal && !env.IsCiEnvironment();
    }
}
