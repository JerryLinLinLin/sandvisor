using System.Globalization;
using Avalonia.Media.Imaging;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    private readonly List<TelemetryProcessRecord> _rawProcessPageItems = [];
    private readonly HashSet<string> _collapsedProcessKeys = new(StringComparer.Ordinal);
    private readonly HashSet<string> _processParentKeys = new(StringComparer.Ordinal);
    private bool _isProcessTreeHierarchical;

    public bool HasExpandableProcessTree => _isProcessTreeHierarchical && _processParentKeys.Count > 0;

    public bool CanExpandAllProcesses => _isProcessTreeHierarchical && _collapsedProcessKeys.Count > 0;

    public bool CanCollapseAllProcesses => _isProcessTreeHierarchical
        && _processParentKeys.Count > 0
        && _collapsedProcessKeys.Count < _processParentKeys.Count;

    [RelayCommand]
    private void ToggleProcessNodeExpand(InspectorProcessRow? row)
    {
        if (row is null || !row.HasChildren || !_isProcessTreeHierarchical)
        {
            return;
        }

        if (!_collapsedProcessKeys.Add(row.NodeKey))
        {
            _collapsedProcessKeys.Remove(row.NodeKey);
        }

        RebuildVisibleProcessTreeRows(SelectedDetail?.ItemKey ?? _highlightedRowKey);
    }

    [RelayCommand]
    private void ExpandAllProcesses()
    {
        if (_collapsedProcessKeys.Count == 0)
        {
            return;
        }

        _collapsedProcessKeys.Clear();
        RebuildVisibleProcessTreeRows(SelectedDetail?.ItemKey ?? _highlightedRowKey);
    }

    [RelayCommand]
    private void CollapseAllProcesses()
    {
        if (!_isProcessTreeHierarchical || _processParentKeys.Count == 0)
        {
            return;
        }

        foreach (string key in _processParentKeys)
        {
            _collapsedProcessKeys.Add(key);
        }

        RebuildVisibleProcessTreeRows(SelectedDetail?.ItemKey ?? _highlightedRowKey);
    }

    private void ResetProcessTreeCollapseState()
    {
        _collapsedProcessKeys.Clear();
        _processParentKeys.Clear();
        _rawProcessPageItems.Clear();
        _isProcessTreeHierarchical = false;
        NotifyProcessTreeControlsChanged();
    }

    private void ClearRawProcessPageCache()
    {
        _rawProcessPageItems.Clear();
        _processParentKeys.Clear();
        _isProcessTreeHierarchical = false;
    }

    private int? ApplyProcessTreePage(
        IReadOnlyList<TelemetryProcessRecord> items,
        string? activeSelectionKey,
        string? locateItemKey)
    {
        _rawProcessPageItems.Clear();
        for (int i = 0; i < items.Count; i++)
        {
            _rawProcessPageItems.Add(items[i]);
        }

        _isProcessTreeHierarchical = !_processExplicitSort
            && string.IsNullOrWhiteSpace(ProcessSearchText)
            && !HasActiveFilterForTab(TelemetryPageTab.ProcessTree);

        // If locating a specific process from Graph, ensure none of its ancestors remain collapsed.
        if (_isProcessTreeHierarchical
            && TryParseProcessLocateKey(locateItemKey) is { } locateKey)
        {
            ExpandAncestorsOfTarget(locateKey);
        }

        return RebuildVisibleProcessTreeRows(activeSelectionKey, locateItemKey);
    }

    private void ExpandAncestorsOfTarget(ProcessLocateKey target)
    {
        if (_collapsedProcessKeys.Count == 0 || _rawProcessPageItems.Count == 0)
        {
            return;
        }

        BuildProcessLookup(
            _rawProcessPageItems,
            out Dictionary<string, TelemetryProcessRecord> byKey,
            out Dictionary<string, string?> parentKeyByNodeKey,
            out _);

        string? targetKey = null;
        for (int i = 0; i < _rawProcessPageItems.Count; i++)
        {
            if (MatchesProcessLocateKey(_rawProcessPageItems[i], target))
            {
                targetKey = GetProcessItemKey(_rawProcessPageItems[i]);
                break;
            }
        }

        if (targetKey is null)
        {
            return;
        }

        HashSet<string> guard = new(StringComparer.Ordinal);
        string? current = targetKey;
        while (current is not null
            && guard.Add(current)
            && parentKeyByNodeKey.TryGetValue(current, out string? parentKey)
            && parentKey is not null
            && byKey.ContainsKey(parentKey))
        {
            _collapsedProcessKeys.Remove(parentKey);
            current = parentKey;
        }
    }

    private int? RebuildVisibleProcessTreeRows(string? activeSelectionKey, string? locateItemKey = null)
    {
        bool prevSyncing = _syncingListSelection;
        _syncingListSelection = true;
        try
        {
            _processParentKeys.Clear();

            int? locatedVisibleIndex = null;
            InspectorProcessRow? matchedSelected = null;
            ProcessLocateKey? locateKey = TryParseProcessLocateKey(locateItemKey);

            if (_rawProcessPageItems.Count == 0)
            {
                PagedProcesses.Clear();
                SelectedProcessRow = null;
                SyncActiveHighlightedRowAfterReplace<InspectorProcessRow>(null);
                OnPropertyChanged(nameof(HasPagedProcesses));
                OnPropertyChanged(nameof(HasNoPagedProcesses));
                OnPropertyChanged(nameof(ShowPagedProcessesList));
                OnPropertyChanged(nameof(ShowNoPagedProcesses));
                NotifyProcessTreeControlsChanged();
                return null;
            }

            if (!_isProcessTreeHierarchical)
            {
                var flatRows = new List<InspectorProcessRow>(_rawProcessPageItems.Count);
                for (int i = 0; i < _rawProcessPageItems.Count; i++)
                {
                    TelemetryProcessRecord proc = _rawProcessPageItems[i];
                    IReadOnlyList<TelemetrySecuritySignal> procSignals = GetSignalsForProcess(proc);
                    IReadOnlyList<DetectionFindingDto> procFindings = GetFindingsForProcess(proc);
                    string itemKey = GetProcessItemKey(proc);
                    Bitmap? icon = _iconCache.TryGet(proc.ImagePath);
                    bool matchesLocate = locateKey.HasValue && MatchesProcessLocateKey(proc, locateKey.Value);
                    bool isSelected = matchedSelected is null
                        && (locateKey.HasValue
                            ? matchesLocate
                            : string.Equals(itemKey, activeSelectionKey, StringComparison.Ordinal));
                    var row = new InspectorProcessRow(
                        record: proc,
                        depth: 0,
                        iconBitmap: icon,
                        nodeKey: itemKey,
                        showTreeToggleSlot: false,
                        signals: procSignals,
                        findings: procFindings)
                    {
                        IsSelected = isSelected,
                    };

                    if (matchesLocate && !locatedVisibleIndex.HasValue)
                    {
                        locatedVisibleIndex = flatRows.Count;
                    }

                    if (isSelected)
                    {
                        matchedSelected = row;
                    }

                    flatRows.Add(row);
                }

                PagedProcesses.ReplaceAll(flatRows);
                SelectedProcessRow = matchedSelected;
                SyncActiveHighlightedRowAfterReplace(matchedSelected);

                OnPropertyChanged(nameof(HasPagedProcesses));
                OnPropertyChanged(nameof(HasNoPagedProcesses));
                OnPropertyChanged(nameof(ShowPagedProcessesList));
                OnPropertyChanged(nameof(ShowNoPagedProcesses));
                NotifyProcessTreeControlsChanged();
                return locatedVisibleIndex;
            }

            BuildProcessLookup(
                _rawProcessPageItems,
                out Dictionary<string, TelemetryProcessRecord> byKey,
                out Dictionary<string, string?> parentKeyByNodeKey,
                out Dictionary<string, List<string>> childrenByParentKey);

            List<string> roots = [];
            for (int i = 0; i < _rawProcessPageItems.Count; i++)
            {
                string key = GetProcessItemKey(_rawProcessPageItems[i]);
                if (!parentKeyByNodeKey.TryGetValue(key, out string? parentKey) || parentKey is null)
                {
                    roots.Add(key);
                }
            }

            int CompareKeys(string aKey, string bKey)
            {
                TelemetryProcessRecord a = byKey[aKey];
                TelemetryProcessRecord b = byKey[bKey];
                int rootCmp = b.IsTrackedRoot.CompareTo(a.IsTrackedRoot);
                if (rootCmp != 0)
                {
                    return rootCmp;
                }

                int timeCmp = a.StartedAtUtc.CompareTo(b.StartedAtUtc);
                return timeCmp != 0 ? timeCmp : a.ProcessId.CompareTo(b.ProcessId);
            }

            roots.Sort(CompareKeys);
            foreach (KeyValuePair<string, List<string>> pair in childrenByParentKey)
            {
                pair.Value.Sort(CompareKeys);
                if (pair.Value.Count > 0)
                {
                    _processParentKeys.Add(pair.Key);
                }
            }

            // Prune stale collapsed keys that no longer have children in the current page.
            _collapsedProcessKeys.RemoveWhere(key => !_processParentKeys.Contains(key));

            bool anyParentExists = _processParentKeys.Count > 0;
            Dictionary<string, int> descendantCountCache = new(StringComparer.Ordinal);
            HashSet<string> countGuard = new(StringComparer.Ordinal);

            int CountDescendants(string key)
            {
                if (descendantCountCache.TryGetValue(key, out int cached))
                {
                    return cached;
                }

                if (!countGuard.Add(key))
                {
                    return 0;
                }

                int total = 0;
                if (childrenByParentKey.TryGetValue(key, out List<string>? kids))
                {
                    for (int i = 0; i < kids.Count; i++)
                    {
                        total += 1 + CountDescendants(kids[i]);
                    }
                }

                countGuard.Remove(key);
                descendantCountCache[key] = total;
                return total;
            }

            HashSet<string> visited = new(StringComparer.Ordinal);
            var treeRows = new List<InspectorProcessRow>(_rawProcessPageItems.Count);

            void Walk(string key, int depth, bool isLastSibling, ulong ancestorMask)
            {
                if (!visited.Add(key) || !byKey.TryGetValue(key, out TelemetryProcessRecord? proc))
                {
                    return;
                }

                bool hasChildren = childrenByParentKey.TryGetValue(key, out List<string>? kids) && kids.Count > 0;
                bool isCollapsed = hasChildren && _collapsedProcessKeys.Contains(key);
                int hiddenCount = isCollapsed ? CountDescendants(key) : 0;

                Bitmap? icon = _iconCache.TryGet(proc.ImagePath);
                IReadOnlyList<TelemetrySecuritySignal> procSignals = GetSignalsForProcess(proc);
                IReadOnlyList<DetectionFindingDto> procFindings = GetFindingsForProcess(proc);
                bool matchesLocate = locateKey.HasValue && MatchesProcessLocateKey(proc, locateKey.Value);
                bool isSelected = matchedSelected is null
                    && (locateKey.HasValue
                        ? matchesLocate
                        : string.Equals(key, activeSelectionKey, StringComparison.Ordinal));
                var row = new InspectorProcessRow(
                    record: proc,
                    depth: depth,
                    iconBitmap: icon,
                    nodeKey: key,
                    isLastSibling: isLastSibling,
                    ancestorContinuesMask: ancestorMask,
                    hasChildren: hasChildren,
                    isCollapsed: isCollapsed,
                    hiddenDescendantCount: hiddenCount,
                    showTreeToggleSlot: anyParentExists,
                    signals: procSignals,
                    findings: procFindings)
                {
                    IsSelected = isSelected,
                };

                if (matchesLocate && !locatedVisibleIndex.HasValue)
                {
                    locatedVisibleIndex = treeRows.Count;
                }

                if (isSelected)
                {
                    matchedSelected = row;
                }

                treeRows.Add(row);

                if (!hasChildren || kids is null)
                {
                    return;
                }

                if (isCollapsed)
                {
                    MarkDescendantsVisited(kids, childrenByParentKey, visited);
                    return;
                }

                ulong childMask = ancestorMask;
                if (depth > 0 && depth <= 63 && !isLastSibling)
                {
                    childMask |= 1UL << (depth - 1);
                }

                for (int i = 0; i < kids.Count; i++)
                {
                    Walk(kids[i], depth + 1, isLastSibling: i == kids.Count - 1, childMask);
                }
            }

            for (int i = 0; i < roots.Count; i++)
            {
                Walk(roots[i], depth: 0, isLastSibling: i == roots.Count - 1, ancestorMask: 0UL);
            }

            // Cycle-safe fallback for any disconnected cycle nodes.
            for (int i = 0; i < _rawProcessPageItems.Count; i++)
            {
                string key = GetProcessItemKey(_rawProcessPageItems[i]);
                if (!visited.Contains(key))
                {
                    Walk(key, depth: 0, isLastSibling: true, ancestorMask: 0UL);
                }
            }

            PagedProcesses.ReplaceAll(treeRows);
            SelectedProcessRow = matchedSelected;
            SyncActiveHighlightedRowAfterReplace(matchedSelected);
            OnPropertyChanged(nameof(HasPagedProcesses));
            OnPropertyChanged(nameof(HasNoPagedProcesses));
            OnPropertyChanged(nameof(ShowPagedProcessesList));
            OnPropertyChanged(nameof(ShowNoPagedProcesses));
            NotifyProcessTreeControlsChanged();
            return locatedVisibleIndex;
        }
        finally
        {
            _syncingListSelection = prevSyncing;
        }
    }

    private static void MarkDescendantsVisited(
        List<string> kids,
        Dictionary<string, List<string>> childrenByParentKey,
        HashSet<string> visited)
    {
        for (int i = 0; i < kids.Count; i++)
        {
            string childKey = kids[i];
            if (visited.Add(childKey)
                && childrenByParentKey.TryGetValue(childKey, out List<string>? grandKids))
            {
                MarkDescendantsVisited(grandKids, childrenByParentKey, visited);
            }
        }
    }

    internal static string GetProcessLocateKey(TelemetryProcessRecord proc)
    {
        int bootSeq = Math.Max(1, proc.BootSeq);
        if (proc.ProcessStartKey != 0)
        {
            return string.Create(CultureInfo.InvariantCulture, $"proc:b{bootSeq}:k:{proc.ProcessStartKey}");
        }

        return string.Create(CultureInfo.InvariantCulture, $"proc:b{bootSeq}:{proc.ProcessId}:{proc.StartedAtUtc.UtcTicks}");
    }

    internal static string GetProcessItemKey(TelemetryProcessRecord proc)
    {
        int bootSeq = Math.Max(1, proc.BootSeq);
        if (proc.ProcessStartKey != 0)
        {
            return bootSeq > 1
                ? $"proc:b{bootSeq.ToString(CultureInfo.InvariantCulture)}:k:{proc.ProcessStartKey.ToString(CultureInfo.InvariantCulture)}"
                : $"proc:k:{proc.ProcessStartKey.ToString(CultureInfo.InvariantCulture)}";
        }

        return bootSeq > 1
            ? $"proc:b{bootSeq.ToString(CultureInfo.InvariantCulture)}:{proc.ProcessId.ToString(CultureInfo.InvariantCulture)}:{proc.StartedAtUtc.UtcTicks.ToString(CultureInfo.InvariantCulture)}"
            : $"proc:{proc.ProcessId.ToString(CultureInfo.InvariantCulture)}:{proc.StartedAtUtc.UtcTicks.ToString(CultureInfo.InvariantCulture)}";
    }

    private readonly record struct ProcessLocateKey(int? BootSeq, ulong? ProcessStartKey, int? ProcessId, long? StartedAtTicks);

    private static ProcessLocateKey? TryParseProcessLocateKey(string? locateKey)
    {
        const string Prefix = "proc:";
        if (string.IsNullOrWhiteSpace(locateKey)
            || !locateKey.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        ReadOnlySpan<char> payload = locateKey.AsSpan(Prefix.Length).Trim();
        if (payload.IsEmpty)
        {
            return null;
        }

        int? bootSeq = null;
        if (payload.Length > 2 && (payload[0] == 'b' || payload[0] == 'B'))
        {
            int bootColon = payload.IndexOf(':');
            if (bootColon > 1
                && int.TryParse(payload[1..bootColon], NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedBoot)
                && parsedBoot > 0)
            {
                bootSeq = parsedBoot;
                payload = payload[(bootColon + 1)..];
                if (payload.IsEmpty)
                {
                    return null;
                }
            }
        }

        if (payload.StartsWith("k:", StringComparison.OrdinalIgnoreCase)
            && ulong.TryParse(payload[2..], NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong startKey))
        {
            return new ProcessLocateKey(BootSeq: bootSeq, ProcessStartKey: startKey, ProcessId: null, StartedAtTicks: null);
        }

        int colonIdx = payload.IndexOf(':');
        if (colonIdx > 0
            && int.TryParse(payload[..colonIdx], NumberStyles.Integer, CultureInfo.InvariantCulture, out int pidWithTicks)
            && long.TryParse(payload[(colonIdx + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out long ticks))
        {
            return new ProcessLocateKey(BootSeq: bootSeq, ProcessStartKey: null, ProcessId: pidWithTicks, StartedAtTicks: ticks);
        }

        if (int.TryParse(payload, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid))
        {
            return new ProcessLocateKey(BootSeq: bootSeq, ProcessStartKey: null, ProcessId: pid, StartedAtTicks: null);
        }

        return null;
    }

    private static bool MatchesProcessLocateKey(TelemetryProcessRecord process, ProcessLocateKey locateKey)
    {
        if (locateKey.BootSeq.HasValue && Math.Max(1, process.BootSeq) != locateKey.BootSeq.Value)
        {
            return false;
        }

        if (locateKey.ProcessStartKey.HasValue)
        {
            return process.ProcessStartKey == locateKey.ProcessStartKey.Value;
        }

        if (locateKey.ProcessId.HasValue && locateKey.StartedAtTicks.HasValue)
        {
            return process.ProcessId == locateKey.ProcessId.Value
                && process.StartedAtUtc.UtcTicks == locateKey.StartedAtTicks.Value;
        }

        return locateKey.ProcessId.HasValue && process.ProcessId == locateKey.ProcessId.Value;
    }

    internal static void BuildProcessLookup(
        List<TelemetryProcessRecord> items,
        out Dictionary<string, TelemetryProcessRecord> byKey,
        out Dictionary<string, string?> parentKeyByNodeKey,
        out Dictionary<string, List<string>> childrenByParentKey)
    {
        byKey = new Dictionary<string, TelemetryProcessRecord>(items.Count, StringComparer.Ordinal);
        Dictionary<(int BootSeq, ulong StartKey), string> keyByStartKey = new(items.Count);
        Dictionary<(int BootSeq, int Pid), List<(string Key, TelemetryProcessRecord Record)>> candidatesByPid = new(items.Count);

        for (int i = 0; i < items.Count; i++)
        {
            TelemetryProcessRecord proc = items[i];
            int bootSeq = Math.Max(1, proc.BootSeq);
            string key = GetProcessItemKey(proc);
            byKey[key] = proc;
            if (proc.ProcessStartKey != 0)
            {
                keyByStartKey[(bootSeq, proc.ProcessStartKey)] = key;
            }

            if (proc.ProcessId > 0)
            {
                var pidSlot = (bootSeq, proc.ProcessId);
                if (!candidatesByPid.TryGetValue(pidSlot, out List<(string Key, TelemetryProcessRecord Record)>? pidList))
                {
                    pidList = [];
                    candidatesByPid[pidSlot] = pidList;
                }

                pidList.Add((key, proc));
            }
        }

        parentKeyByNodeKey = new Dictionary<string, string?>(items.Count, StringComparer.Ordinal);
        childrenByParentKey = new Dictionary<string, List<string>>(StringComparer.Ordinal);

        for (int i = 0; i < items.Count; i++)
        {
            TelemetryProcessRecord proc = items[i];
            int bootSeq = Math.Max(1, proc.BootSeq);
            string key = GetProcessItemKey(proc);
            string? parentKey = null;

            if (proc.ParentProcessStartKey != 0
                && proc.ParentProcessStartKey != proc.ProcessStartKey
                && keyByStartKey.TryGetValue((bootSeq, proc.ParentProcessStartKey), out string? pskParent))
            {
                parentKey = pskParent;
            }
            else if (proc.ParentProcessId > 0
                && proc.ParentProcessId != proc.ProcessId
                && candidatesByPid.TryGetValue((bootSeq, proc.ParentProcessId), out List<(string Key, TelemetryProcessRecord Record)>? pidCandidates))
            {
                parentKey = SelectBestSameBootParentKey(pidCandidates, key, proc.StartedAtUtc);
            }

            if (string.Equals(parentKey, key, StringComparison.Ordinal))
            {
                parentKey = null;
            }

            parentKeyByNodeKey[key] = parentKey;
            if (parentKey is not null)
            {
                if (!childrenByParentKey.TryGetValue(parentKey, out List<string>? kids))
                {
                    kids = [];
                    childrenByParentKey[parentKey] = kids;
                }

                kids.Add(key);
            }
        }
    }

    private static string? SelectBestSameBootParentKey(
        List<(string Key, TelemetryProcessRecord Record)> candidates,
        string childKey,
        DateTimeOffset childStartedAtUtc)
    {
        string? bestLiveAtSpawn = null;
        DateTimeOffset bestLiveStart = DateTimeOffset.MinValue;
        string? bestEarlierAny = null;
        DateTimeOffset bestEarlierStart = DateTimeOffset.MinValue;

        for (int i = 0; i < candidates.Count; i++)
        {
            (string candidateKey, TelemetryProcessRecord candidate) = candidates[i];
            if (string.Equals(candidateKey, childKey, StringComparison.Ordinal)
                || candidate.StartedAtUtc > childStartedAtUtc)
            {
                continue;
            }

            if (candidate.StartedAtUtc >= bestEarlierStart)
            {
                bestEarlierStart = candidate.StartedAtUtc;
                bestEarlierAny = candidateKey;
            }

            bool aliveAtSpawn = candidate.IsAlive
                || !candidate.ExitedAtUtc.HasValue
                || candidate.ExitedAtUtc.Value >= childStartedAtUtc;
            if (aliveAtSpawn && candidate.StartedAtUtc >= bestLiveStart)
            {
                bestLiveStart = candidate.StartedAtUtc;
                bestLiveAtSpawn = candidateKey;
            }
        }

        return bestLiveAtSpawn ?? bestEarlierAny;
    }

    private void NotifyProcessTreeControlsChanged()
    {
        OnPropertyChanged(nameof(HasExpandableProcessTree));
        OnPropertyChanged(nameof(CanExpandAllProcesses));
        OnPropertyChanged(nameof(CanCollapseAllProcesses));
    }
}
