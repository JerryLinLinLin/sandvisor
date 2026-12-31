namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// The caller and the target process of a hook signal that a genuine program also causes, as a browser does when it
/// prepares its own processes. Hostile code in the same process causes the same signal with another caller or target,
/// so a signal is only a repetition when both agree. Other signals have the default value and are reported once.
/// </summary>
internal readonly record struct HookSignalOrigin(uint CallerTier, uint CallerRva, int TargetPid);
