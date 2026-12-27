using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sandvisor.Core.Models;

public sealed record SchemaVersion(int Major, int Minor);

public sealed record HcsComputeSystemDocument(
    string Owner,
    SchemaVersion SchemaVersion,
    bool ShouldTerminateOnLastHandleClosed,
    HcsVirtualMachine VirtualMachine);

public sealed record HcsVirtualMachine(
    bool StopOnReset,
    HcsChipset Chipset,
    HcsComputeTopology ComputeTopology,
    HcsDevices Devices,
    HcsGuestState? GuestState = null,
    HcsRestoreState? RestoreState = null);

public sealed record HcsChipset(
    HcsUefi Uefi);

public sealed record HcsUefi(
    bool EnableDebugger = false,
    string? ApplySecureBootTemplate = null,
    string? SecureBootTemplateId = null,
    HcsUefiBootThis? BootThis = null);

public sealed record HcsUefiBootThis(
    string DeviceType,
    string DevicePath,
    uint DiskNumber = 0);

public sealed record HcsComputeTopology(
    HcsMemory Memory,
    HcsProcessor Processor);

public sealed record HcsMemory(
    ulong SizeInMB,
    bool AllowOvercommit = true,
    bool EnableDeferredCommit = true,
    bool EnableColdDiscardHint = true);

public sealed record HcsProcessor(
    uint Count,
    bool ExposeVirtualizationExtensions = false);

public sealed record HcsDevices(
    Dictionary<string, HcsScsi>? Scsi = null,
    Dictionary<string, HcsNetworkAdapter>? NetworkAdapters = null,
    HcsVideoMonitor? VideoMonitor = null,
    HcsKeyboard? Keyboard = null,
    HcsMouse? Mouse = null,
    HcsEnhancedModeVideo? EnhancedModeVideo = null,
    HcsHvSocket? HvSocket = null,
    HcsPlan9? Plan9 = null,
    Dictionary<string, HcsComPort>? ComPorts = null);

public sealed record HcsScsi(
    Dictionary<string, HcsAttachment> Attachments);

public sealed record HcsAttachment(
    string Type,
    string Path,
    bool ReadOnly = false,
    string? CachingMode = null);

public sealed record HcsNetworkAdapter(
    Guid EndpointId,
    string? MacAddress = null);

public sealed record HcsVideoMonitor(
    uint HorizontalResolution = 1920,
    uint VerticalResolution = 1080,
    HcsRdpConnectionOptions? ConnectionOptions = null);

public sealed record HcsEnhancedModeVideo(
    HcsRdpConnectionOptions? ConnectionOptions = null);

public sealed record HcsRdpConnectionOptions(
    IReadOnlyList<string>? AccessSids = null,
    string? NamedPipe = null);

public sealed record HcsKeyboard;

public sealed record HcsMouse;

public sealed record HcsComPort(
    string NamedPipe);

public sealed record HcsHvSocket(
    HcsHvSocketSystemConfig HvSocketConfig);

public sealed record HcsHvSocketSystemConfig(
    string DefaultBindSecurityDescriptor,
    string DefaultConnectSecurityDescriptor,
    Dictionary<string, HcsHvSocketServiceConfig>? ServiceTable = null);

public sealed record HcsHvSocketServiceConfig(
    string? BindSecurityDescriptor = null,
    string? ConnectSecurityDescriptor = null,
    bool AllowWildcardBinds = false,
    bool Disabled = false);

public sealed record HcsPlan9(
    IReadOnlyList<HcsPlan9Share>? Shares = null);

[Flags]
public enum HcsPlan9ShareFlags
{
    None = 0x00000000,
    ReadOnly = 0x00000001,
    LinuxMetadata = 0x00000004,
    CaseSensitive = 0x00000008,
    UseShareRootIdentity = 0x00000010,
    AllowOptions = 0x00000020,
    AllowSubPaths = 0x00000040,
    RestrictFileAccess = 0x00000080,
    UnlimitedConnections = 0x00000100,
}

public sealed record HcsPlan9Share(
    string Name,
    string AccessName,
    string Path,
    uint Port,
    int Flags);

public sealed record HcsGpuConfiguration(
    string AssignmentMode,
    Dictionary<string, ushort>? AssignmentRequest = null,
    bool AllowVendorExtension = true);

public sealed record HcsGuestState(
    string GuestStateFilePath,
    string? RuntimeStateFilePath = null,
    bool ForceTransientState = false);

public sealed record HcsRestoreState(
    string? SaveStateFilePath = null,
    string? TemplateSystemId = null);

public sealed record HcsSaveOptions(
    string SaveType,
    string SaveStateFilePath);

public sealed record HcsPauseOptions(
    string SuspensionLevel,
    HcsPauseNotification? HostedNotification = null);

public sealed record HcsPauseNotification(
    string Reason);

public sealed record HcsModifyPlan9Request(
    string ResourcePath,
    string RequestType,
    HcsPlan9Share Settings);

public sealed record HcsModifyGpuRequest(
    string ResourcePath,
    string RequestType,
    HcsGpuConfiguration Settings);

public sealed record HcsPropertyQuery(
    IReadOnlyList<string> PropertyTypes);

public sealed record HcsSystemQuery(
    IReadOnlyList<string>? Owners = null,
    IReadOnlyList<string>? Types = null);

public sealed record HcsComputeSystemSummary(
    string Id,
    string SystemType,
    string? Owner,
    string? State,
    Guid RuntimeId);

public sealed record HcsSystemProperties(
    string Id,
    string SystemType,
    string? Owner,
    string? State,
    Guid RuntimeId,
    HcsMemoryStats? Memory = null);

public sealed record HcsMemoryStats(
    ulong? MemoryUsageCommitBytes = null,
    ulong? MemoryUsageCommitPeakBytes = null,
    ulong? MemoryUsagePrivateWorkingSetBytes = null);

public sealed record HcsSystemExitStatus(
    long? Status = null,
    string? ExitType = null,
    IReadOnlyList<HcsAttributionRecord>? Attribution = null);

public sealed record HcsAttributionRecord(
    HcsWorkerExit? WorkerExit = null,
    HcsSystemExit? SystemExit = null,
    HcsOperationFailure? OperationFailure = null,
    JsonElement? GuestCrash = null,
    JsonElement? TripleFault = null,
    JsonElement? VirtualDeviceFailure = null);

public sealed record HcsWorkerExit(
    long? ExitCode = null,
    string? Type = null,
    string? Detail = null,
    string? Initiator = null);

public sealed record HcsSystemExit(
    string? Detail = null,
    string? Initiator = null);

public sealed record HcsOperationFailure(
    string? Detail = null);

[JsonSourceGenerationOptions(
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    PropertyNameCaseInsensitive = true,
    WriteIndented = false)]
[JsonSerializable(typeof(HcsComputeSystemDocument))]
[JsonSerializable(typeof(HcsSaveOptions))]
[JsonSerializable(typeof(HcsPauseOptions))]
[JsonSerializable(typeof(HcsModifyPlan9Request))]
[JsonSerializable(typeof(HcsModifyGpuRequest))]
[JsonSerializable(typeof(HcsPropertyQuery))]
[JsonSerializable(typeof(HcsSystemQuery))]
[JsonSerializable(typeof(HcsComputeSystemSummary[]))]
[JsonSerializable(typeof(HcsSystemProperties))]
[JsonSerializable(typeof(HcsSystemExitStatus))]
public sealed partial class HcsJsonContext : JsonSerializerContext;
