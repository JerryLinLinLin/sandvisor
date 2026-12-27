using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Service.Detection;

/// <summary>
/// One short window per retained group in one run. Only an identical informational
/// observation can move down the list. Never removes hits or changes rule state.
/// </summary>
internal sealed class InfoRepeatTracker
{
    private readonly record struct Window(string Member, Evidence Observation, long FirstTicks);
    internal readonly record struct Evidence(int Pid, ulong Key, string Action, ulong ArtifactId,
        ulong ArtifactVersion, string Fingerprint);

    private const long IntervalTicks = 30 * TimeSpan.TicksPerSecond;
    private readonly Dictionary<(string Source, string Group), Window> _windows = [];

    internal void Clear() => _windows.Clear();

    internal string? Observe((string Source, string Group) group, string member, Evidence? evidence, long ticks)
    {
        if (evidence is not { } current)
        {
            _windows.Remove(group);
            return null;
        }

        if (_windows.TryGetValue(group, out Window prior) && prior.Member == member && prior.Observation == current
            && ticks - prior.FirstTicks is >= 0 and < IntervalTicks)
        {
            return current.Action == "registry.set" ? "same_registry_preview_30s" : "same_file_30s";
        }

        // Keep a fixed origin so a steady stream cannot extend the quiet interval.
        _windows[group] = new(member, current, ticks);
        return null;
    }

    internal static Evidence? Identify(OpenEvent item)
    {
        if (item.ProcessId <= 0 || item.ProcessStartKey == 0 || item.Sequence <= 0 ||
            !item.Fields.ContainsKey("process"))
        {
            return null;
        }

        switch (item.Event)
        {
            case "file.read" or "file.create" or "file.write":
                if (!item.Fields.ContainsKey("path") ||
                    !long.TryParse(item.Fields.GetValueOrDefault("sizeBytes"), NumberStyles.None,
                        CultureInfo.InvariantCulture, out long size) || size <= 0 ||
                    ((item.ArtifactId == 0 || item.ArtifactVersion == 0) && !HasDigest(item)))
                {
                    return null;
                }
                break;
            case "registry.set":
                // Equal previews can still come from different full values.
                if (!item.Fields.ContainsKey("key") || !item.Fields.ContainsKey("value") ||
                    !item.Fields.ContainsKey("data"))
                {
                    return null;
                }
                break;
            default:
                return null;
        }

        // The projection rejects embedded NULs. Separate complete UTF-16 fields
        // so boundaries cannot collide. A different enumeration order is a miss.
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        ReadOnlySpan<byte> separator = [0, 0];
        foreach ((string name, string value) in item.Fields)
        {
            hash.AppendData(MemoryMarshal.AsBytes(name.AsSpan()));
            hash.AppendData(separator);
            hash.AppendData(MemoryMarshal.AsBytes(value.AsSpan()));
            hash.AppendData(separator);
        }
        return new(item.ProcessId, item.ProcessStartKey, item.Event, item.ArtifactId, item.ArtifactVersion,
            Convert.ToHexString(hash.GetHashAndReset()));
    }

    private static bool HasDigest(OpenEvent item) =>
        item.Fields.TryGetValue("sha256", out string? value) && value.Length == 64 &&
        value.AsSpan().ContainsAnyExcept('0') && value.All(char.IsAsciiHexDigit);
}
