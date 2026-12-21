namespace Sandvisor.Cli.Infrastructure;

internal static class CliExitCodes
{
    public const int Success = 0;
    public const int GeneralError = 1;
    public const int UsageError = 2;
    public const int ServiceUnavailable = 3;
    public const int NotFound = 4;
    public const int AccessDenied = 5;
    public const int PreconditionFailed = 6;
    public const int Timeout = 7;
    public const int Canceled = 130;
}
