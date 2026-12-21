using Sandvisor.Core.Shell;

namespace Sandvisor.App.Services;

public sealed class ModernContextMenuService : IModernContextMenuService
{
    private readonly ModernContextMenuRegistrar _registrar;

    public ModernContextMenuService()
        : this(new ModernContextMenuRegistrar())
    {
    }

    public ModernContextMenuService(ModernContextMenuRegistrar registrar)
    {
        ArgumentNullException.ThrowIfNull(registrar);
        _registrar = registrar;
    }

    public bool CanRegisterInDirectory(string installDirectory) =>
        ModernContextMenuRegistrar.CanRegisterInDirectory(installDirectory);

    public bool IsInstalled(string installDirectory) => _registrar.IsInstalledForDirectory(installDirectory);

    public ContextMenuOperationResult Install(string installDirectory)
    {
        (bool success, string? errorMessage) = _registrar.Install(installDirectory);
        return new ContextMenuOperationResult(success, errorMessage);
    }

    public ContextMenuOperationResult Uninstall(bool allUsers = false)
    {
        (bool success, string? errorMessage) = _registrar.Uninstall(allUsers);
        return new ContextMenuOperationResult(success, errorMessage);
    }

    public void RemoveLegacyClassicContextMenuKeys() =>
        ModernContextMenuRegistrar.RemoveLegacyClassicContextMenuKeys();
}
