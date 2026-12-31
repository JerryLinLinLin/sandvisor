namespace Sandvisor.GuestAgent.Hooks;

/// <summary>
/// What the API hook knows about one process. A process controls its own hook, so a missing record never proves that
/// nothing happened: this can only make a finding about an open handle worse, or show that the records about registry
/// keys are not to be believed. Can be used from any thread.
/// </summary>
/// <param name="isWow64">The process is a 32-bit one.</param>
/// <param name="mayBeSystem">
/// The process runs as Windows itself. Windows lets such a process add every right to a handle that it has to the
/// agent, and no kernel event shows that.
/// </param>
internal sealed class HookEvidence(bool isWow64, bool mayBeSystem)
{
    public const string RunsAsSystem = "RunsAsSystem";
    public const string NotHooked = "NotHooked";
    public const string HookedAfterOpen = "HookedAfterOpen";
    public const string DirectSyscallsNotVisible = "DirectSyscallsNotVisible";
    public const string RecordsDropped = "RecordsDropped";
    public const string RecordsUnreadable = "RecordsUnreadable";
    public const string HooksBypassed = "HooksBypassed";
    public const string HookingTurnedOff = "HookingTurnedOff";
    public const string HandleGivenAway = "HandleGivenAway";
    public const string HandleTakenFromOtherProcess = "HandleTakenFromOtherProcess";
    public const string HandleGotNewRights = "HandleGotNewRights";

    /// <summary>Hook records use the coarse system clock, which runs up to 16 ms behind the one in kernel events.</summary>
    public static readonly TimeSpan ClockTolerance = TimeSpan.FromMilliseconds(20);

    private readonly Lock _lock = new();
    private DateTimeOffset? _hookedSinceUtc;

    // The syscall monitor exists in 64-bit processes only. A 32-bit one could copy a handle unseen.
    private string? _hookGap = isWow64 ? DirectSyscallsNotVisible : null;
    private string? _handleUse;
    private DateTimeOffset _handleUseUtc;

    /// <summary>Something went wrong with the hook that is not simply true of every 32-bit process.</summary>
    public bool IsHookBroken
    {
        get
        {
            lock (_lock)
            {
                return _hookGap is not (null or DirectSyscallsNotVisible);
            }
        }
    }

    public void MarkHooked(DateTimeOffset sinceUtc)
    {
        lock (_lock)
        {
            _hookedSinceUtc ??= sinceUtc;
        }
    }

    /// <summary>The hook no longer sees everything this process does.</summary>
    public void MarkHookGap(string reason)
    {
        lock (_lock)
        {
            if (_hookGap is null or DirectSyscallsNotVisible)
            {
                _hookGap = reason;
            }
        }
    }

    /// <summary>The process did something with a handle that may have been any of those it had open at that time.</summary>
    public void MarkHandleUse(DateTimeOffset atUtc, string reason)
    {
        lock (_lock)
        {
            if (_handleUse is null || atUtc > _handleUseUtc)
            {
                _handleUse = reason;
                _handleUseUtc = atUtc;
            }
        }
    }

    /// <summary>
    /// Why the hook cannot support that a handle opened at <paramref name="openedAtUtc"/> was only looked at.
    /// <see langword="null"/> when it has nothing against it.
    /// </summary>
    public string? FindGap(DateTimeOffset openedAtUtc)
    {
        lock (_lock)
        {
            if (mayBeSystem)
            {
                return RunsAsSystem;
            }

            return _hookGap
                ?? (_hookedSinceUtc is not { } hookedSinceUtc || openedAtUtc - ClockTolerance < hookedSinceUtc
                    ? HookedAfterOpen
                    : _handleUse is not null && openedAtUtc - ClockTolerance <= _handleUseUtc ? _handleUse : null);
        }
    }
}
