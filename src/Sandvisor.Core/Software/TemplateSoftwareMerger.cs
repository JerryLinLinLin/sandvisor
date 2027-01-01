using System.Text;
using System.Text.RegularExpressions;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Software;

/// <summary>
/// The name and optional WinGet ID used to decide whether two records describe the same app.
/// </summary>
public readonly record struct SoftwareIdentity(string? WingetId, string DisplayName);

/// <summary>
/// Inventory and disk snapshot after a template disk check.
/// </summary>
public sealed record TemplateDiskMergeResult(
    IReadOnlyList<TemplateSoftwareEntry> Inventory,
    IReadOnlyList<string> DiskSnapshot);

/// <summary>
/// Combines software scans with the saved inventory of a template and decides which apps are new.
/// The in-guest scan knows WinGet IDs, icons, and Store apps. The disk scan works for every way a template gets
/// locked but sees only uninstall records and shortcuts, so it adds to the inventory and never replaces it.
/// </summary>
public static partial class TemplateSoftwareMerger
{
    public const int MaxInventoryEntries = 256;

    // Windows installs these by itself after the first sign-in, so they are never reported as newly found.
    private static readonly string[] s_installedByWindows =
    [
        "Microsoft OneDrive",
    ];

    private static readonly string[] s_architectures = ["x64", "x86", "arm64", "64-bit", "32-bit"];

    [GeneratedRegex(
        @"^(v(er(sion)?)?\.?)?\d+([._]\d+)*([-+._]?(alpha|beta|preview|pre|rc|build)[-._]?\d*)?$",
        RegexOptions.IgnoreCase | RegexOptions.NonBacktracking)]
    private static partial Regex VersionTokenRegex();

    /// <summary>
    /// Returns, for each item in <paramref name="items"/>, the index of the same app in <paramref name="candidates"/>,
    /// or -1. WinGet IDs decide when both sides have one. Otherwise the full names are compared. Names that differ
    /// only in their version match last, and only when neither app has an exact match, so Python 3.11 and 3.12
    /// stay separate while 7-Zip 24 still matches 7-Zip 25 after an upgrade. The same processor architecture is
    /// preferred, and several possible matches count as none.
    /// </summary>
    public static int[] MatchSameApps(
        IReadOnlyList<SoftwareIdentity> items,
        IReadOnlyList<SoftwareIdentity> candidates)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(candidates);

        int[] matches = MatchIdsAndFullNames(items, candidates, out bool[] claimed);
        MatchNamesWithoutVersion(items, candidates, matches, claimed, keepArchitecture: true, acceptFirst: false);
        MatchNamesWithoutVersion(items, candidates, matches, claimed, keepArchitecture: false, acceptFirst: false);
        return matches;
    }

    private static int[] MatchIdsAndFullNames(
        IReadOnlyList<SoftwareIdentity> items,
        IReadOnlyList<SoftwareIdentity> candidates,
        out bool[] claimed)
    {
        int[] matches = new int[items.Count];
        Array.Fill(matches, -1);
        claimed = new bool[candidates.Count];

        for (int i = 0; i < items.Count; i++)
        {
            for (int c = 0; c < candidates.Count; c++)
            {
                if (HasSameWingetId(items[i], candidates[c]))
                {
                    matches[i] = c;
                    claimed[c] = true;
                    break;
                }
            }
        }

        for (int i = 0; i < items.Count; i++)
        {
            for (int c = 0; c < candidates.Count && matches[i] < 0; c++)
            {
                if (!HasConflictingWingetIds(items[i], candidates[c]) && HasSameFullName(items[i], candidates[c]))
                {
                    matches[i] = c;
                    claimed[c] = true;
                }
            }
        }

        return matches;
    }

    private static void MatchNamesWithoutVersion(
        IReadOnlyList<SoftwareIdentity> items,
        IReadOnlyList<SoftwareIdentity> candidates,
        int[] matches,
        bool[] claimed,
        bool keepArchitecture,
        bool acceptFirst)
    {
        string[] candidateNames = [.. candidates.Select(candidate => RemoveVersion(candidate.DisplayName, keepArchitecture))];
        for (int i = 0; i < items.Count; i++)
        {
            if (matches[i] >= 0)
            {
                continue;
            }

            string itemName = RemoveVersion(items[i].DisplayName, keepArchitecture);
            int match = -1;
            for (int c = 0; c < candidates.Count; c++)
            {
                if (claimed[c]
                    || HasConflictingWingetIds(items[i], candidates[c])
                    || !string.Equals(itemName, candidateNames[c], StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (match >= 0)
                {
                    match = -1;
                    break;
                }

                match = c;
                if (acceptFirst)
                {
                    break;
                }
            }

            if (match >= 0)
            {
                matches[i] = match;
                claimed[match] = true;
            }
        }
    }

    /// <summary>
    /// Uses a completed in-guest scan as the new inventory and keeps what that scan could not read this time:
    /// WinGet IDs and Store apps when <c>winget list</c> returned nothing, launch targets, first-seen times, the mark
    /// for newly found apps, and portable apps known only by a shortcut. While the user edits the template by hand
    /// (<paramref name="markNewlyFound"/>), apps that appear for the first time are marked as new. This is the only
    /// way to notice a Store app, because the disk scan cannot see it. It needs a saved inventory from a working
    /// <c>winget list</c>. Without one, the Store apps that come with Windows would be reported as new.
    /// </summary>
    public static IReadOnlyList<TemplateSoftwareEntry> MergeGuestScan(
        IReadOnlyList<TemplateSoftwareEntry>? previous,
        IReadOnlyList<TemplateSoftwareEntry> scanned,
        IReadOnlyList<string>? lastSnapshot,
        bool markNewlyFound)
    {
        ArgumentNullException.ThrowIfNull(scanned);

        if (previous is not { Count: > 0 })
        {
            return scanned;
        }

        SoftwareIdentity[] scannedIdentities = ToIdentities(scanned);
        SoftwareIdentity[] previousIdentities = ToIdentities(previous);
        int[] matches = MatchSameApps(scannedIdentities, previousIdentities);
        bool[] isInSnapshot = FindInSnapshot(scannedIdentities, lastSnapshot);
        bool[] wasInSnapshot = FindInSnapshot(previousIdentities, lastSnapshot);
        bool canMarkNewlyFound = markNewlyFound && lastSnapshot is not null && previous.Any(HasWingetId);
        bool isMissingWingetList = !scanned.Any(HasWingetId);
        bool[] matchedPrevious = new bool[previous.Count];
        var merged = new List<TemplateSoftwareEntry>(scanned.Count);
        for (int i = 0; i < scanned.Count; i++)
        {
            TemplateSoftwareEntry current = scanned[i];
            if (matches[i] < 0)
            {
                bool isNew = canMarkNewlyFound && !isInSnapshot[i] && !IsInstalledByWindows(current);
                merged.Add(isNew ? current with { IsNewlyFound = true } : current);
                continue;
            }

            TemplateSoftwareEntry known = previous[matches[i]];
            matchedPrevious[matches[i]] = true;
            bool keepWingetIdentity = string.IsNullOrWhiteSpace(current.WingetId) && !string.IsNullOrWhiteSpace(known.WingetId);
            bool keepLaunchTarget = current.LaunchTarget is null && known.LaunchTarget is not null;

            // An upgrade gave a known app a new name. The disk check compares names only and would take it for a new app.
            bool wasRenamed = !isInSnapshot[i] && wasInSnapshot[matches[i]];
            merged.Add(current with
            {
                WingetId = keepWingetIdentity ? known.WingetId : current.WingetId,
                Source = keepWingetIdentity ? known.Source : current.Source,
                Category = current.Category ?? known.Category,
                IconKey = keepWingetIdentity ? known.IconKey ?? current.IconKey : current.IconKey ?? known.IconKey,
                NeedsLightBackdrop = current.NeedsLightBackdrop || known.NeedsLightBackdrop,
                InstalledAtUtc = known.InstalledAtUtc ?? current.InstalledAtUtc,
                LaunchTarget = keepLaunchTarget ? known.LaunchTarget : current.LaunchTarget,
                IsLaunchableGuiApp = keepLaunchTarget ? known.IsLaunchableGuiApp : current.IsLaunchableGuiApp,
                IsNewlyFound = known.IsNewlyFound ?? (wasRenamed ? false : null),
            });
        }

        for (int p = 0; p < previous.Count && merged.Count < MaxInventoryEntries; p++)
        {
            if (!matchedPrevious[p]
                && (previous[p].Source == TemplateSoftwareSource.Shortcut || (isMissingWingetList && HasWingetId(previous[p]))))
            {
                merged.Add(previous[p]);
            }
        }

        SortByName(merged);
        return merged;
    }

    /// <summary>
    /// Applies a disk scan to the inventory. Apps that are on the disk now but not in
    /// <paramref name="lastSnapshot"/> are new when <paramref name="markNewlyFound"/> is set. Without a snapshot
    /// nothing can be called new, so everything on the disk simply joins the inventory.
    /// Entries the disk scan can never see, such as Store apps, stay in the inventory.
    /// </summary>
    public static TemplateDiskMergeResult MergeDiskScan(
        IReadOnlyList<TemplateSoftwareEntry>? previous,
        IReadOnlyList<TemplateSoftwareEntry> onDisk,
        IReadOnlyList<string>? lastSnapshot,
        bool markNewlyFound)
    {
        ArgumentNullException.ThrowIfNull(onDisk);

        previous ??= [];
        SoftwareIdentity[] diskIdentities = ToIdentities(onDisk);
        SoftwareIdentity[] previousIdentities = ToIdentities(previous);
        int[] inventoryMatches = MatchSameApps(diskIdentities, previousIdentities);
        bool[] isInSnapshot = FindInSnapshot(diskIdentities, lastSnapshot);
        bool[] wasInSnapshot = FindInSnapshot(previousIdentities, lastSnapshot);
        bool[] isNew =
        [
            .. onDisk.Select((entry, index) => markNewlyFound
                && lastSnapshot is not null
                && !isInSnapshot[index]
                && !IsInstalledByWindows(entry)),
        ];

        var diskIndexByInventoryIndex = new Dictionary<int, int>();
        var added = new List<TemplateSoftwareEntry>();
        var snapshot = new List<string>(onDisk.Count);
        for (int d = 0; d < onDisk.Count; d++)
        {
            TemplateSoftwareEntry current = onDisk[d];
            snapshot.Add(current.DisplayName);

            if (inventoryMatches[d] >= 0)
            {
                _ = diskIndexByInventoryIndex.TryAdd(inventoryMatches[d], d);
            }
            else if (isNew[d] || lastSnapshot is null || current.Source != TemplateSoftwareSource.Shortcut)
            {
                added.Add(current with { IsNewlyFound = isNew[d] ? true : null });
            }
        }

        var merged = new List<TemplateSoftwareEntry>(previous.Count + added.Count);
        for (int p = 0; p < previous.Count; p++)
        {
            TemplateSoftwareEntry known = previous[p];
            if (!diskIndexByInventoryIndex.TryGetValue(p, out int diskIndex))
            {
                bool wasUninstalled = known.Source == TemplateSoftwareSource.Shortcut || wasInSnapshot[p];
                if (!wasUninstalled)
                {
                    merged.Add(known);
                }

                continue;
            }

            TemplateSoftwareEntry current = onDisk[diskIndex];
            bool wasRenamed = !string.Equals(known.DisplayName, current.DisplayName, StringComparison.OrdinalIgnoreCase)
                && string.IsNullOrWhiteSpace(known.WingetId);
            merged.Add(known with
            {
                DisplayName = wasRenamed ? current.DisplayName : known.DisplayName,
                Version = wasRenamed ? current.Version ?? known.Version : known.Version,
                LaunchTarget = known.LaunchTarget ?? current.LaunchTarget,
                IsLaunchableGuiApp = known.LaunchTarget is null ? current.IsLaunchableGuiApp : known.IsLaunchableGuiApp,
                IsNewlyFound = known.IsNewlyFound ?? (isNew[diskIndex] ? true : null),
            });
        }

        for (int i = 0; i < added.Count && merged.Count < MaxInventoryEntries; i++)
        {
            merged.Add(added[i]);
        }

        SortByName(merged);
        return new TemplateDiskMergeResult(merged, snapshot);
    }

    /// <summary>
    /// Finds the inventory entry that a saved app opens: by WinGet ID or app key, then by name. The saved name can
    /// carry an older version when the app was upgraded inside the template. Returns -1 when there is no match.
    /// </summary>
    public static int FindAppEntry(
        IReadOnlyList<TemplateSoftwareEntry> inventory,
        string? wingetId,
        string appKey,
        string displayName)
    {
        ArgumentNullException.ThrowIfNull(inventory);

        int match = FindAppEntryByKey(inventory, wingetId, appKey);
        if (match >= 0)
        {
            return match;
        }

        // WinGet can list the same software under another ID than before, so an equal name is enough.
        var app = new SoftwareIdentity(wingetId, displayName);
        SoftwareIdentity[] identities = ToIdentities(inventory);
        match = Array.FindIndex(identities, identity => HasSameFullName(app, identity));
        return match >= 0 ? match : MatchSameApps([app], identities)[0];
    }

    /// <summary>
    /// Finds the inventory entry with the WinGet ID or the app key of a saved app, or returns -1.
    /// </summary>
    public static int FindAppEntryByKey(
        IReadOnlyList<TemplateSoftwareEntry> inventory,
        string? wingetId,
        string appKey)
    {
        ArgumentNullException.ThrowIfNull(inventory);

        for (int i = 0; i < inventory.Count; i++)
        {
            TemplateSoftwareEntry entry = inventory[i];
            bool hasSameWingetId = !string.IsNullOrWhiteSpace(wingetId)
                && string.Equals(entry.WingetId, wingetId, StringComparison.OrdinalIgnoreCase);
            if (hasSameWingetId
                || string.Equals(
                    GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(entry.WingetId, entry.DisplayName),
                    appKey,
                    StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>
    /// Removes the saved apps of a template whose software was in the inventory before a check and is gone now. An
    /// upgrade that changed the version in the name is not an uninstall. Apps that did not match the old inventory
    /// stay, because nothing shows that their software was there.
    /// </summary>
    public static IReadOnlyList<SandboxAppEntry>? RemoveUninstalledApps(
        IReadOnlyList<SandboxAppEntry>? savedApps,
        string templateId,
        IReadOnlyList<TemplateSoftwareEntry>? before,
        IReadOnlyList<TemplateSoftwareEntry>? after)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateId);

        if (savedApps is not { Count: > 0 } || before is not { Count: > 0 } || after is null)
        {
            return savedApps;
        }

        bool[] isStillInstalled = FindPossiblyInstalled(ToIdentities(before), ToIdentities(after));
        if (Array.TrueForAll(isStillInstalled, static installed => installed))
        {
            return savedApps;
        }

        var kept = new List<SandboxAppEntry>(savedApps.Count);
        for (int i = 0; i < savedApps.Count; i++)
        {
            SandboxAppEntry app = savedApps[i];
            int match = string.Equals(app.TemplateId, templateId, StringComparison.OrdinalIgnoreCase)
                ? FindAppEntry(before, app.WingetId, app.AppKey, app.DisplayName)
                : -1;
            if (match < 0 || isStillInstalled[match] || FindAppEntryByKey(after, app.WingetId, app.AppKey) >= 0)
            {
                kept.Add(app);
            }
        }

        return kept;
    }

    /// <summary>
    /// Returns the names shown as installed software: everything except the apps that come with Windows.
    /// </summary>
    public static IReadOnlyList<string> GetInstalledSoftwareNames(IReadOnlyList<TemplateSoftwareEntry> inventory)
    {
        ArgumentNullException.ThrowIfNull(inventory);

        return
        [
            .. inventory
                .Where(static entry => !string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase))
                .Select(static entry => entry.DisplayName),
        ];
    }

    /// <summary>
    /// Marks the apps a store job has just installed as known, so the disk check does not report them as new.
    /// </summary>
    public static IReadOnlyList<TemplateSoftwareEntry> MarkInstalledFromStore(
        IReadOnlyList<TemplateSoftwareEntry> inventory,
        IReadOnlyCollection<string> wingetIds)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(wingetIds);

        return
        [
            .. inventory.Select(entry => entry.WingetId is string wingetId
                && wingetIds.Contains(wingetId, StringComparer.OrdinalIgnoreCase)
                ? entry with { IsNewlyFound = false }
                : entry),
        ];
    }

    /// <summary>
    /// Removes version numbers and, unless <paramref name="keepArchitecture"/> is set, processor architectures:
    /// <c>7-Zip 24.09 (x64)</c> becomes <c>7-Zip</c>. Returns the trimmed name when nothing else would be left.
    /// </summary>
    private static string RemoveVersion(string displayName, bool keepArchitecture)
    {
        string trimmed = displayName.Trim();
        var kept = new StringBuilder(trimmed.Length);
        foreach (string token in trimmed.Split([' ', '(', ')', '[', ']', ','], StringSplitOptions.RemoveEmptyEntries))
        {
            if (token is "-" or "–"
                || VersionTokenRegex().IsMatch(token)
                || token.Equals("version", StringComparison.OrdinalIgnoreCase)
                || (!keepArchitecture && s_architectures.Contains(token, StringComparer.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (kept.Length > 0)
            {
                kept.Append(' ');
            }

            kept.Append(token);
        }

        return kept.Length == 0 ? trimmed : kept.ToString();
    }

    private static bool HasSameFullName(SoftwareIdentity left, SoftwareIdentity right) =>
        string.Equals(left.DisplayName.Trim(), right.DisplayName.Trim(), StringComparison.OrdinalIgnoreCase);

    private static bool HasSameWingetId(SoftwareIdentity left, SoftwareIdentity right) =>
        !string.IsNullOrWhiteSpace(left.WingetId)
        && !string.IsNullOrWhiteSpace(right.WingetId)
        && string.Equals(left.WingetId.Trim(), right.WingetId.Trim(), StringComparison.OrdinalIgnoreCase);

    private static bool HasConflictingWingetIds(SoftwareIdentity left, SoftwareIdentity right) =>
        !string.IsNullOrWhiteSpace(left.WingetId)
        && !string.IsNullOrWhiteSpace(right.WingetId)
        && !string.Equals(left.WingetId.Trim(), right.WingetId.Trim(), StringComparison.OrdinalIgnoreCase);

    private static bool HasWingetId(TemplateSoftwareEntry entry) => !string.IsNullOrWhiteSpace(entry.WingetId);

    /// <summary>
    /// Tells which apps were on the disk at the last check. Here it does not matter which version became which, so
    /// two .NET runtimes that were updated together are both recognized.
    /// </summary>
    private static bool[] FindInSnapshot(SoftwareIdentity[] items, IReadOnlyList<string>? lastSnapshot)
    {
        if (lastSnapshot is null)
        {
            return new bool[items.Length];
        }

        SoftwareIdentity[] candidates = [.. lastSnapshot.Select(static name => new SoftwareIdentity(null, name))];
        int[] matches = MatchSameApps(items, candidates);
        bool[] claimed = new bool[candidates.Length];
        foreach (int match in matches.Where(static match => match >= 0))
        {
            claimed[match] = true;
        }

        MatchNamesWithoutVersion(items, candidates, matches, claimed, keepArchitecture: false, acceptFirst: true);
        return [.. matches.Select(static match => match >= 0)];
    }

    /// <summary>
    /// Tells which apps are still installed or could be. When one of two versions was uninstalled and the other one
    /// updated, the names do not show which is which. Both count as installed then, so no app in use is lost.
    /// </summary>
    private static bool[] FindPossiblyInstalled(SoftwareIdentity[] before, SoftwareIdentity[] after)
    {
        int[] matches = MatchIdsAndFullNames(before, after, out bool[] claimed);
        string[] namesAfter = [.. after.Select(static app => RemoveVersion(app.DisplayName, keepArchitecture: false))];
        bool[] isPossiblyInstalled = new bool[before.Length];
        for (int b = 0; b < before.Length; b++)
        {
            string name = RemoveVersion(before[b].DisplayName, keepArchitecture: false);
            isPossiblyInstalled[b] = matches[b] >= 0;
            for (int a = 0; a < after.Length && !isPossiblyInstalled[b]; a++)
            {
                isPossiblyInstalled[b] = HasSameFullName(before[b], after[a])
                    || (!claimed[a]
                        && !HasConflictingWingetIds(before[b], after[a])
                        && string.Equals(name, namesAfter[a], StringComparison.OrdinalIgnoreCase));
            }
        }

        return isPossiblyInstalled;
    }

    private static bool IsInstalledByWindows(TemplateSoftwareEntry entry)
    {
        if (string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        for (int i = 0; i < s_installedByWindows.Length; i++)
        {
            if (entry.DisplayName.Trim().Equals(s_installedByWindows[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static SoftwareIdentity[] ToIdentities(IReadOnlyList<TemplateSoftwareEntry> entries)
    {
        var identities = new SoftwareIdentity[entries.Count];
        for (int i = 0; i < entries.Count; i++)
        {
            identities[i] = new SoftwareIdentity(entries[i].WingetId, entries[i].DisplayName);
        }

        return identities;
    }

    private static void SortByName(List<TemplateSoftwareEntry> entries) =>
        entries.Sort(static (a, b) => string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase));
}
