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
    Graph = 0,
    ProcessTree = 1,
    Artifacts = 2,
    Files = 3,
    Registry = 4,
    Network = 5,
}

public enum ActivityFilterMode
{
    All = 0,
    InProgress = 1,
    Issues = 2,
}

public enum HomeTargetMode
{
    NewSandbox = 0,
    ExistingSandbox = 1,
}
