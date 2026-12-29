namespace Sandvisor.Core.Models;

/// <summary>
/// Reason code describing why a guest memory region was captured by the native API hook
/// engine or out-of-process snapshot worker. Matches <c>SvMemoryPayloadReason</c> in
/// <c>sv_hook_abi.h</c>.
/// </summary>
public enum SvMemoryPayloadReason : uint
{
    None = 0u,
    RwToRxUnpack = 1u,
    RemotePeWrite = 2u,
    HollowedImage = 3u,
    HollowResumeDiff = 4u,
    GhostingImage = 5u,
    DotNetAssembly = 6u,
    AmsiFullScript = 7u,
    EarlyCascade = 8u,
}
