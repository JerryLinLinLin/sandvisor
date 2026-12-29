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
    Graph = 1,
    Timeline = 2,
    Artifacts = 3,
    Report = 4,
    Events = 5,
}

public enum InspectorEventsSubTab
{
    Processes = 0,
    Files = 1,
    Registry = 2,
    Network = 3,
    Api = 4,
    Signals = 5,
}

public enum HomeTargetMode
{
    NewSandbox = 0,
    ExistingSandbox = 1,
}
