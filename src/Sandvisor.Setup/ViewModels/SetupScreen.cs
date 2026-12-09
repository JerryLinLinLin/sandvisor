namespace Sandvisor.Setup.ViewModels;

public enum SetupScreen
{
    Ready = 0,
    UninstallConfirm = 1,
    Progress = 2,
    Complete = 3,
    Error = 4,
}

public enum SetupOperationMode
{
    Install = 0,
    Upgrade = 1,
    Repair = 2,
    Uninstall = 3,
    Reinstall = 4,
}
