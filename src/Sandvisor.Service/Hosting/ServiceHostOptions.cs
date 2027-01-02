namespace Sandvisor.Service.Hosting;

internal sealed record ServiceHostOptions(
    bool ConsoleMode,
    string DataRootPath,
    string PipeName,
    bool ShowHelp);
