using System.Globalization;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

internal static class HookProcessTarget
{
    private const string ChildPidLabel = "childPid=";

    private static readonly System.Buffers.SearchValues<char> s_hexDigits =
        System.Buffers.SearchValues.Create("0123456789ABCDEF");

    // Creation reports the result PID in a typed field. Other supported calls use
    // ABI v2 slot zero. Neither the PID nor a handle belongs in decision evidence.
    public static bool TryGetPid(TelemetryApiEvent api, out int pid)
    {
        const uint Tlv = 0x0400;
        const uint Truncated = 0x0040;
        const uint BadPointerRecovered = 0x0020;
        pid = 0;
        if ((api.Flags & (Truncated | BadPointerRecovered)) != 0 || api.ProcessId <= 0
            || api.TargetProcessId < 0 || api.AuxPort != 0)
        {
            return false;
        }

        if (api.ApiName is "NtCreateUserProcess" or "CreateProcessInternalW")
        {
            // The guest extracts this result independently of the argument preview.
            // Require the correct hook source, ID, category and successful return.
            if (api.TargetProcessId == 0 || api.TargetProcessId == api.ProcessId
                || HookApiObservation.Decode(api).Outcome != "ok"
                || !ConsistentChildSummary(api.ArgumentsSummary, api.TargetProcessId))
            {
                return false;
            }

            pid = api.TargetProcessId;
            return true;
        }

        bool scalar = api.ApiName is "NtOpenProcess" or "MiniDumpWriteDump";
        string prefix = scalar ? "targetPid=" : "target=pid=";
        if ((api.Flags & Tlv) == 0 || !HookApiObservation.HasProcessTarget(api)
            || api.ArgumentsSummary is not { Length: <= 4096 } text || !text.StartsWith(prefix, StringComparison.Ordinal)
            || text.Contains('\0', StringComparison.Ordinal))
        {
            return false;
        }

        ReadOnlySpan<char> value = text.AsSpan(prefix.Length);
        int split = value.IndexOf(scalar ? ", " : " (0x", StringComparison.Ordinal);
        if (scalar && split < 0)
        {
            split = value.Length;
        }

        if (split is < 1 or > 10 || value[0] == '0'
            || !int.TryParse(value[..split], NumberStyles.None, CultureInfo.InvariantCulture, out int parsed)
            || parsed <= 0 || (api.TargetProcessId != 0 && api.TargetProcessId != parsed))
        {
            return false;
        }

        ReadOnlySpan<char> suffix = value[split..];
        if (!scalar)
        {
            ReadOnlySpan<char> handle = suffix[4..];
            int end = handle.IndexOf(')');
            if (end is < 1 or > 16 || handle[0] == '0' || handle[..end].IndexOfAnyExcept(s_hexDigits) >= 0
                || (parsed != api.ProcessId
                    && handle[..end] is "FFFFFFFF" or "FFFFFFFFFFFFFFFF" or "FFFFFFFE" or "FFFFFFFFFFFFFFFE"))
            {
                return false;
            }

            suffix = handle[(end + 1)..];
        }

        if (!suffix.IsEmpty && (!suffix.StartsWith(", ", StringComparison.Ordinal)
            || suffix.Length == 2 || suffix.Contains("target=", StringComparison.OrdinalIgnoreCase)
            || suffix.Contains("targetPid=", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        pid = parsed;
        return true;
    }

    // Preserve legacy projection for hooks without a childPid field. A current field
    // can veto a contradictory or ambiguous typed PID, never supply a missing one.
    internal static bool CanEnrichCreation(TelemetryApiEvent api) =>
        api.TargetProcessId > 0
        && (api.ArgumentsSummary?.Contains(ChildPidLabel, StringComparison.OrdinalIgnoreCase) != true
            || (api.TargetProcessId != api.ProcessId && ConsistentChildSummary(api.ArgumentsSummary, api.TargetProcessId)));

    private static bool ConsistentChildSummary(string? summary, int child)
    {
        if (string.IsNullOrEmpty(summary))
        {
            return true;
        }

        if (summary.Length > 4096 || summary.Contains('\0', StringComparison.Ordinal)
            || summary.Contains("target=", StringComparison.OrdinalIgnoreCase)
            || summary.Contains("targetPid=", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        int index = summary.IndexOf(ChildPidLabel, StringComparison.OrdinalIgnoreCase);
        if (index < 0)
        {
            return true;
        }

        ReadOnlySpan<char> tail = summary.AsSpan(index + ChildPidLabel.Length);
        int separator = tail.IndexOf(", ", StringComparison.Ordinal);
        ReadOnlySpan<char> value = separator < 0 ? tail : tail[..separator];
        return (index == 0 || summary.AsSpan(0, index).EndsWith(", ", StringComparison.Ordinal))
            && !tail.Contains(ChildPidLabel, StringComparison.OrdinalIgnoreCase)
            && value.Length is > 0 and <= 10 && value[0] != '0'
            && int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int parsed)
            && parsed == child;
    }
}
