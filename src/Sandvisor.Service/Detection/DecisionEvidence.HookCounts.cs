using System.Globalization;
using System.Text;
using Sandvisor.Core.Detection;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    // At most one entry per canonical hook name plus "other". Record outcomes
    // before run compression. Repeated calls cannot displace an earlier symbol.
    private sealed class HookCounts
    {
        public long Ok { get; private set; }
        public long Failed { get; private set; }
        public long Unknown { get; private set; }
        public long OtherStatus { get; private set; }

        public long SameProcess { get; private set; }
        public long DifferentProcess { get; private set; }

        public HookCountCheckpoint Capture(uint id) =>
            new(id, Ok, Failed, Unknown, OtherStatus, SameProcess, DifferentProcess);

        public static HookCounts? Restore(HookCountCheckpoint row)
        {
            if (row.Ok is < 0 or > long.MaxValue / 2 || row.Failed is < 0 or > long.MaxValue / 2
                || row.Unknown is < 0 or > long.MaxValue / 2 || row.Other is < 0 or > long.MaxValue / 2
                || row.Same < 0 || row.Different < 0 || row.Same > row.Ok || row.Different > row.Ok - row.Same)
            {
                return null;
            }

            return new()
            {
                Ok = row.Ok,
                Failed = row.Failed,
                Unknown = row.Unknown,
                OtherStatus = row.Other,
                SameProcess = row.Same,
                DifferentProcess = row.Different,
            };
        }

        public void Observe(string outcome, string target)
        {
            switch (outcome)
            {
                case "ok":
                    Ok++;
                    if (target == "self")
                    {
                        SameProcess++;
                    }
                    else if (target == "different")
                    {
                        DifferentProcess++;
                    }

                    break;
                case "failed":
                    Failed++;
                    break;
                case "nonzero" or "more-data":
                    OtherStatus++;
                    break;
                default:
                    Unknown++;
                    break;
            }
        }
    }

    private bool AppendHookCounts(StringBuilder output, int limit)
    {
        int start = output.Length;
        if (_hookCounts.TryGetValue("RmShutdown", out HookCounts? shutdown))
        {
            output.Append(CultureInfo.InvariantCulture,
                $"RmShutdown(ok/failed/unknown)={shutdown.Ok}/{shutdown.Failed}/{shutdown.Unknown}\n");
        }

        if (output.Length > limit)
        {
            output.Length = start;
            return true;
        }

        var entries = new List<(string Name, string Counts)>();
        int required = 0;
        const string Header = "Hook records(ok/failed/unknown/other_status)";
        foreach ((string name, HookCounts counts) in _hookCounts.OrderBy(static item => item.Key, StringComparer.Ordinal))
        {
            if (name == "RmShutdown")
            {
                continue;
            }

            string entry = string.Create(CultureInfo.InvariantCulture,
                $"{Count(counts.Ok)}/{Count(counts.Failed)}/{Count(counts.Unknown)}/{Count(counts.OtherStatus)}");
            if (counts.SameProcess + counts.DifferentProcess > 0)
            {
                entry += string.Create(CultureInfo.InvariantCulture,
                    $"[ok:self={Count(counts.SameProcess)},different={Count(counts.DifferentProcess)},unresolved={Count(counts.Ok - counts.SameProcess - counts.DifferentProcess)}]");
            }

            entries.Add((name, entry));
            required += name.Length + entry.Length + 2;
        }

        if (entries.Count == 0)
        {
            return false;
        }

        const string Omitted = " more_omitted=1\n";
        if (output.Length + Header.Length + Math.Min(required + 1, Omitted.Length) > limit)
        {
            return true;
        }

        output.Append(Header);
        // When a dense catalog competes with cumulative observations, collapse
        // identical display tuples only. Each symbol still owns its own counts.
        const string Legend = " (comma groups give counts per API)";
        int remaining = limit - output.Length - 1;
        bool fits = required <= remaining;
        if (!fits)
        {
            var groups = entries.GroupBy(static item => item.Counts, StringComparer.Ordinal)
                .Select(static g => (Name: string.Join(",", g.Select(static item => item.Name)), Counts: g.Key))
                .ToList();
            if (Legend.Length + groups.Sum(static g => g.Name.Length + g.Counts.Length + 2) <= remaining)
            {
                output.Append(Legend);
                entries = groups;
                fits = true;
            }
            else
            {
                // Keep complete tables stable. Only when clipping, prefer reported
                // changes and different-PID successes, retaining all outcomes per API.
                entries = [.. entries.OrderByDescending(item => HasChange(item.Name))
                    .ThenByDescending(item => _hookCounts[item.Name].DifferentProcess > 0)];
            }
        }

        foreach ((string name, string counts) in entries)
        {
            if (!fits && output.Length + name.Length + counts.Length + 2 + Omitted.Length > limit)
            {
                // Prefer a complete outcome tuple over losing the operation to
                // shorter routine entries. Omit only the optional target breakdown.
                int suffix = counts.IndexOf('[', StringComparison.Ordinal);
                if (suffix > 0 && output.Length + name.Length + suffix + 2 + Omitted.Length <= limit)
                {
                    output.Append(' ').Append(name).Append('=').Append(counts.AsSpan(0, suffix));
                }

                continue;
            }

            output.Append(' ').Append(name).Append('=').Append(counts);
        }

        output.Append(fits ? "\n" : Omitted);
        return !fits;

        bool HasChange(string name)
        {
            HookCounts counts = _hookCounts[name];
            return counts.Ok > 0 && IsChangeHook(name,
                mayDiffer: counts.Ok > counts.SameProcess, different: counts.DifferentProcess > 0);
        }

        static string Count(long value) => value > 99 ? "99+" : value.ToString(CultureInfo.InvariantCulture);
    }
}
