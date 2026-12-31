namespace Sandvisor.App.ViewModels;

public enum NavigationSection
{
    Home = 0,
    Sandboxes = 1,
    Inspector = 2,
    BaseImages = 3,
    Templates = 4,
    Activity = 5,
    Settings = 6,
    Apps = 7,
}

public enum SandboxDetailTab
{
    Status = 0,
    General = 1,
    Network = 2,
    FoldersAndDevices = 3,
    Compute = 4,
    Snapshots = 5,
}

public enum InspectorTab
{
    Signals = 0,
    Analysis = 1,
    Report = 2,
    Graph = 3,
    Artifacts = 4,
    ProcessTree = 5,
    Files = 6,
    Registry = 7,
    Network = 8,
    Api = 9,
}

public enum HomeTargetMode
{
    NewSandbox = 0,
    ExistingSandbox = 1,
}
