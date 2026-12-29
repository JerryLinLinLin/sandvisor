using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

/// <summary>
/// The guest emits a live SetValue only after a successful kernel operation. The write
/// alone cannot establish a different value, an effective browser setting or consent.
/// </summary>
internal static class BrowserPolicyEvidence
{
    internal const string Home = "browser-home-policy";
    internal const string Extension = "browser-extension-forcelist-policy";
    private const string ExtensionList = @"\ExtensionInstallForcelist";
    internal const string Search = "browser-search-policy";

    internal static string? Target(TelemetryRegistryEvent reg)
    {
        if (reg.Source != TelemetrySource.LiveKernel || reg.Action != "SetValue"
            || reg.KeyPath is not { Length: <= 96 } path || reg.ValueName is not { Length: <= 48 } value)
        {
            return null;
        }

        bool extensionList = path.EndsWith(ExtensionList, StringComparison.OrdinalIgnoreCase);
        if (extensionList)
        {
            path = path[..^ExtensionList.Length];
        }

        if (!(path.Equals(@"HKCU\Software\Policies\Microsoft\Edge", StringComparison.OrdinalIgnoreCase)
                || path.Equals(@"HKLM\Software\Policies\Microsoft\Edge", StringComparison.OrdinalIgnoreCase)
                || path.Equals(@"HKCU\Software\Policies\Google\Chrome", StringComparison.OrdinalIgnoreCase)
                || path.Equals(@"HKLM\Software\Policies\Google\Chrome", StringComparison.OrdinalIgnoreCase)))
        {
            return null;
        }

        if (extensionList)
        {
            // A numbered policy slot says nothing about extension identity or actual installation.
            return value.Length is > 0 and <= 9 && value[0] != '0' && value.All(char.IsAsciiDigit) ? Extension : null;
        }

        if (value.Equals("HomepageLocation", StringComparison.OrdinalIgnoreCase)
            || value.Equals("HomepageIsNewTabPage", StringComparison.OrdinalIgnoreCase))
        {
            return Home;
        }

        return value.Equals("DefaultSearchProviderEnabled", StringComparison.OrdinalIgnoreCase)
            || value.Equals("DefaultSearchProviderSearchURL", StringComparison.OrdinalIgnoreCase) ? Search : null;
    }
}
