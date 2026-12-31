namespace Sandvisor.GuestAgent.Hooks;

/// <summary>What the telemetry collector asks the API hook about a process that opened something of the agent.</summary>
internal interface IHookEvidenceSource
{
    /// <summary>
    /// Why the hook cannot support that a handle the process opened at <paramref name="openedAtUtc"/> was only looked
    /// at. <see langword="null"/> when it has nothing against it, which alone does not prove that.
    /// </summary>
    string? FindGap(int processId, ulong processStartKey, DateTimeOffset openedAtUtc);

    /// <summary>
    /// Whether the hook saw the process open this registry key at that time with rights that only allow reading.
    /// Each record answers for one open, so this has to be asked once for every open that a kernel event shows.
    /// </summary>
    bool TryConfirmKeyRead(int processId, ulong processStartKey, string keyPath, DateTimeOffset openedAtUtc);
}
