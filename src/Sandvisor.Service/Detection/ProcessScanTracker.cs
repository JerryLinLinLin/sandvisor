using System.Globalization;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Recognizes programs that list running processes. Such a program opens every process with the same
/// read-and-query access within moments, LSASS included, so a refused open of LSASS during the list is
/// not an attempt to read its memory in particular.
/// </summary>
internal sealed class ProcessScanTracker
{
    private const uint VmRead = 0x0000_0010u;
    private const uint DuplicateHandle = 0x0000_0040u;
    private const uint ReadAndQueryAccess =
        VmRead
        | DuplicateHandle
        | 0x0000_0400u // PROCESS_QUERY_INFORMATION
        | 0x0000_1000u // PROCESS_QUERY_LIMITED_INFORMATION
        | 0x0002_0000u // READ_CONTROL
        | 0x0010_0000u; // SYNCHRONIZE

    // Process IDs are multiples of four, and Windows ignores the rest: 1001 opens the same process as 1000.
    private const int ProcessIdMask = ~3;

    private const int MinDistinctTargets = 5;
    private const int MaxTargetsPerCaller = 256;
    private const int MaxCallers = 256;
    private static readonly TimeSpan s_window = TimeSpan.FromSeconds(10);

    private readonly Dictionary<(int CallerPid, uint Access), Dictionary<int, DateTimeOffset>> _opens = [];
    private DateTimeOffset _latest = DateTimeOffset.MinValue;

    public void Clear()
    {
        _opens.Clear();
        _latest = DateTimeOffset.MinValue;
    }

    /// <summary>Notes an open that named an existing process, whether it was allowed or refused.</summary>
    public void Record(int callerPid, int targetPid, uint access, DateTimeOffset timestamp)
    {
        targetPid &= ProcessIdMask;
        if (targetPid <= 4 || targetPid == callerPid || !IsReadAndQueryOnly(access))
        {
            return;
        }

        if (timestamp > _latest)
        {
            _latest = timestamp;
        }

        if (!_opens.TryGetValue((callerPid, access), out Dictionary<int, DateTimeOffset>? targets))
        {
            if (_opens.Count >= MaxCallers)
            {
                RemoveExpired();
                if (_opens.Count >= MaxCallers)
                {
                    return;
                }
            }

            targets = [];
            _opens[(callerPid, access)] = targets;
        }

        if (targets.Count < MaxTargetsPerCaller || targets.ContainsKey(targetPid))
        {
            targets[targetPid] = timestamp;
        }
    }

    /// <summary>
    /// Whether the caller opened several other processes with the same access around the same time. Its own
    /// processes, such as its children, do not count, because it could start them for this purpose.
    /// </summary>
    public bool IsScan(int callerPid, int targetPid, uint access, DateTimeOffset timestamp, Predicate<int> isOwnProcess)
    {
        targetPid &= ProcessIdMask;
        if (!_opens.TryGetValue((callerPid, access), out Dictionary<int, DateTimeOffset>? targets))
        {
            return false;
        }

        int others = 0;
        foreach ((int otherPid, DateTimeOffset openedAt) in targets)
        {
            if (otherPid != targetPid
                && (timestamp - openedAt).Duration() <= s_window
                && !isOwnProcess(otherPid)
                && ++others >= MinDistinctTargets)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Forgets opens that are too old to belong to a list that is still running.</summary>
    public void RemoveExpired()
    {
        foreach ((var caller, Dictionary<int, DateTimeOffset> targets) in _opens)
        {
            foreach ((int targetPid, DateTimeOffset openedAt) in targets)
            {
                if (_latest - openedAt > s_window)
                {
                    targets.Remove(targetPid);
                }
            }

            if (targets.Count == 0)
            {
                _opens.Remove(caller);
            }
        }
    }

    /// <summary>Reads the access value of an API record, written as a number or as access names joined with '|'.</summary>
    public static bool TryParseAccess(string? arguments, out uint access)
    {
        const string Marker = "access=";
        access = 0u;
        int start = arguments?.IndexOf(Marker, StringComparison.OrdinalIgnoreCase) ?? -1;
        if (start < 0)
        {
            return false;
        }

        ReadOnlySpan<char> value = arguments.AsSpan(start + Marker.Length);
        int end = value.IndexOfAny(" ,;\t");
        value = end >= 0 ? value[..end] : value;
        foreach (Range part in value.Split('|'))
        {
            uint bits = value[part] switch
            {
                "PROCESS_VM_READ" => VmRead,
                "PROCESS_DUP_HANDLE" => DuplicateHandle,
                "PROCESS_QUERY_INFORMATION" => 0x0000_0400u,
                "PROCESS_QUERY_LIMITED_INFORMATION" => 0x0000_1000u,
                "READ_CONTROL" => 0x0002_0000u,
                "SYNCHRONIZE" => 0x0010_0000u,
                ['0', 'x' or 'X', .. var hex]
                    when uint.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint number) => number,
                _ => 0u,
            };
            if (bits == 0u)
            {
                return false;
            }

            access |= bits;
        }

        return true;
    }

    private static bool IsReadAndQueryOnly(uint access) =>
        (access & VmRead) != 0u && (access & ~ReadAndQueryAccess) == 0u;
}
