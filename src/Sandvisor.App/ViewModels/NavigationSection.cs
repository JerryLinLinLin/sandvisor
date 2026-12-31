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
    Analysis = 0,
    Report = 1,
    Graph = 2,
    Artifacts = 3,
    ProcessTree = 4,
    Files = 5,
    Registry = 6,
    Network = 7,
    Api = 8,
    Signals = 9,
}

public enum HomeTargetMode
{
    NewSandbox = 0,
    ExistingSandbox = 1,
}
