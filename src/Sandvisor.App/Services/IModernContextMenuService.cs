namespace Sandvisor.App.Services;

public readonly record struct ContextMenuOperationResult(bool Success, string? ErrorMessage = null);

public interface IModernContextMenuService
{
    bool CanRegisterInDirectory(string installDirectory);

    bool IsInstalled(string installDirectory);

    ContextMenuOperationResult Install(string installDirectory);

    ContextMenuOperationResult Uninstall(bool allUsers = false);

    void RemoveLegacyClassicContextMenuKeys();
}
