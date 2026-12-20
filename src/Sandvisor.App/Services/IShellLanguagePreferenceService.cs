namespace Sandvisor.App.Services;

/// <summary>
/// Mirrors the user's configured UI language preference to the per-user registry key read by
/// the Windows 11 File Explorer context menu extension (<c>Sandvisor.ShellExt.dll</c>).
/// </summary>
public interface IShellLanguagePreferenceService
{
    void SyncLanguage(string? configuredLanguageCode);
}
