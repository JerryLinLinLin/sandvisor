using Sandvisor.Core.Shell;

namespace Sandvisor.App.Services;

public sealed class ShellLanguagePreferenceService : IShellLanguagePreferenceService
{
    private sealed class NoOpShellLanguagePreferenceService : IShellLanguagePreferenceService
    {
        public void SyncLanguage(string? configuredLanguageCode)
        {
        }
    }

    public static IShellLanguagePreferenceService NoOp { get; } = new NoOpShellLanguagePreferenceService();

    public void SyncLanguage(string? configuredLanguageCode) =>
        ShellLanguageRegistryHelper.WriteConfiguredLanguage(configuredLanguageCode);
}
