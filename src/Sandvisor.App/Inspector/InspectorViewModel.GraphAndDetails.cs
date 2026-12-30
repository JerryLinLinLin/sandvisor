using System.Globalization;
using System.Text;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    public void SelectGraphNode(BehaviorGraphNode? node)
    {
        SelectedGraphNodeId = node?.Id;
        _highlightedRowKey = null;
        if (node is null)
        {
            CloseDetailDrawer();
            return;
        }

        switch (node.Payload)
        {
            case TelemetryProcessRecord proc:
                OpenProcessDetail(proc, setGraphSelection: true);
                break;

            case TelemetryFileEvent file:
                OpenFileDetail(file, setGraphSelection: true);
                break;

            case TelemetryRegistryEvent reg:
                OpenRegistryDetail(reg, setGraphSelection: true);
                break;

            case TelemetryNetworkEvent net:
                OpenNetworkDetail(net, setGraphSelection: true);
                break;

            default:
                CloseDetailDrawer();
                break;
        }
    }

    private void RebuildGraphModel()
    {
        if (_summary is null)
        {
            GraphModel = BehaviorGraphModel.Empty;
            return;
        }

        List<BehaviorGraphNode> nodes = [];
        List<BehaviorGraphEdge> edges = [];
        HashSet<string> includedIds = new(StringComparer.Ordinal);
        Dictionary<int, string> procNodeIdByPid = [];
        Dictionary<int, TelemetryProcessRecord> preferredProcByPid = [];
        Dictionary<(int BootSeq, ulong StartKey), string> procNodeIdByStartKey = [];
        Dictionary<(int BootSeq, int Pid), List<(string Key, TelemetryProcessRecord Record)>> procCandidatesByBootPid = [];
        string? fallbackRootId = null;

        // 1. Processes
        if (ShowGraphProcesses)
        {
            int maxProcs = Math.Min(_summary.GraphProcesses.Count, 12);
            for (int i = 0; i < maxProcs; i++)
            {
                TelemetryProcessRecord proc = _summary.GraphProcesses[i];
                int bootSeq = Math.Max(1, proc.BootSeq);
                string id = GetProcessItemKey(proc);
                if (!includedIds.Add(id))
                {
                    continue;
                }

                if (!preferredProcByPid.TryGetValue(proc.ProcessId, out TelemetryProcessRecord? existingForPid)
                    || (proc.IsAlive && !existingForPid.IsAlive)
                    || (proc.IsAlive == existingForPid.IsAlive && proc.StartedAtUtc >= existingForPid.StartedAtUtc))
                {
                    preferredProcByPid[proc.ProcessId] = proc;
                    procNodeIdByPid[proc.ProcessId] = id;
                }

                if (proc.ProcessStartKey != 0)
                {
                    procNodeIdByStartKey[(bootSeq, proc.ProcessStartKey)] = id;
                }

                if (proc.ProcessId > 0)
                {
                    var bootPidKey = (bootSeq, proc.ProcessId);
                    if (!procCandidatesByBootPid.TryGetValue(bootPidKey, out List<(string Key, TelemetryProcessRecord Record)>? bootPidList))
                    {
                        bootPidList = [];
                        procCandidatesByBootPid[bootPidKey] = bootPidList;
                    }

                    bootPidList.Add((id, proc));
                }

                if (fallbackRootId is null || proc.IsTrackedRoot)
                {
                    fallbackRootId = id;
                }

                bool isSuspiciousCreation =
                    string.Equals(proc.CreationMethod, "RemoteThread", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(proc.CreationMethod, "PpidSpoofed", StringComparison.OrdinalIgnoreCase);

                bool isWarnCreation =
                    string.Equals(proc.CreationMethod, "Wmi", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(proc.CreationMethod, "ScheduledTask", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(proc.CreationMethod, "PersistenceScheduledTask", StringComparison.OrdinalIgnoreCase);

                IReadOnlyList<TelemetrySecuritySignal> procSignals = GetSignalsForProcess(proc);
                int alertSignalCount = 0;
                bool hasDangerSignal = false;
                bool hasWarnSignal = false;
                for (int s = 0; s < procSignals.Count; s++)
                {
                    InspectorSignalTaxonomy.SignalPresentation pres = InspectorSignalTaxonomy.ClassifySignal(procSignals[s]);
                    if (pres.IsInformational || string.IsNullOrWhiteSpace(pres.Label))
                    {
                        continue;
                    }

                    alertSignalCount++;
                    if (pres.IsDanger)
                    {
                        hasDangerSignal = true;
                    }
                    else if (pres.IsWarn)
                    {
                        hasWarnSignal = true;
                    }
                }

                int nodeSeed = proc.ProcessStartKey != 0
                    ? HashCode.Combine(proc.ProcessId, proc.ProcessStartKey)
                    : HashCode.Combine(proc.ProcessId, proc.StartedAtUtc.UtcTicks);

                nodes.Add(CreateGraphNode(
                    id: id,
                    kind: BehaviorGraphNodeKind.Process,
                    label: proc.ImageName,
                    subLabel: $"PID {proc.ProcessId}",
                    isRoot: proc.IsTrackedRoot,
                    isWarning: isWarnCreation || (!hasDangerSignal && hasWarnSignal),
                    isDanger: isSuspiciousCreation || hasDangerSignal,
                    signalCount: alertSignalCount,
                    payload: proc,
                    seed: nodeSeed));
            }

            for (int i = 0; i < maxProcs; i++)
            {
                TelemetryProcessRecord proc = _summary.GraphProcesses[i];
                int bootSeq = Math.Max(1, proc.BootSeq);
                string childNodeId = GetProcessItemKey(proc);
                if (!includedIds.Contains(childNodeId))
                {
                    continue;
                }

                string? parentNodeId = null;
                if (proc.ParentProcessStartKey != 0
                    && proc.ParentProcessStartKey != proc.ProcessStartKey
                    && procNodeIdByStartKey.TryGetValue((bootSeq, proc.ParentProcessStartKey), out string? pskParent))
                {
                    parentNodeId = pskParent;
                }
                else if (proc.ParentProcessId > 0
                    && proc.ParentProcessId != proc.ProcessId
                    && procCandidatesByBootPid.TryGetValue((bootSeq, proc.ParentProcessId), out List<(string Key, TelemetryProcessRecord Record)>? bootPidCandidates))
                {
                    parentNodeId = SelectBestSameBootParentKey(bootPidCandidates, childNodeId, proc.StartedAtUtc);
                }

                if (parentNodeId is not null && !string.Equals(parentNodeId, childNodeId, StringComparison.Ordinal))
                {
                    bool isInjectedEdge = string.Equals(proc.CreationMethod, "RemoteThread", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(proc.CreationMethod, "PpidSpoofed", StringComparison.OrdinalIgnoreCase);
                    edges.Add(new BehaviorGraphEdge
                    {
                        SourceId = parentNodeId,
                        TargetId = childNodeId,
                        IsDanger = isInjectedEdge,
                        IsDashed = isInjectedEdge,
                    });
                }
            }
        }

        // 2. Files (pre-prioritized by SQLite summary)
        if (ShowGraphFiles && _summary.GraphFiles.Count > 0)
        {
            int maxFiles = Math.Min(_summary.GraphFiles.Count, 5);
            for (int i = 0; i < maxFiles; i++)
            {
                TelemetryFileEvent file = _summary.GraphFiles[i];
                string id = $"file:{file.Sequence}";
                if (!includedIds.Add(id))
                {
                    continue;
                }

                string leaf = Path.GetFileName(file.Path);
                if (string.IsNullOrWhiteSpace(leaf))
                {
                    leaf = file.Path;
                }

                bool isDeleted = string.Equals(file.Action, "Deleted", StringComparison.OrdinalIgnoreCase);
                nodes.Add(CreateGraphNode(
                    id: id,
                    kind: BehaviorGraphNodeKind.File,
                    label: leaf,
                    subLabel: FormatFileAction(file.Action),
                    isRoot: false,
                    isWarning: false,
                    isDanger: isDeleted,
                    payload: file,
                    seed: (int)(file.Sequence * 31)));

                if (TryResolveOwnerProcess(procNodeIdByPid, file.ProcessId, fallbackRootId, out string ownerId))
                {
                    edges.Add(new BehaviorGraphEdge
                    {
                        SourceId = ownerId,
                        TargetId = id,
                        IsDanger = isDeleted,
                    });
                }
            }
        }

        // 3. Registry (pre-prioritized by SQLite summary)
        if (ShowGraphRegistry && _summary.GraphRegistry.Count > 0)
        {
            int maxReg = Math.Min(_summary.GraphRegistry.Count, 4);
            for (int i = 0; i < maxReg; i++)
            {
                TelemetryRegistryEvent reg = _summary.GraphRegistry[i];
                string id = $"reg:{reg.Sequence}";
                if (!includedIds.Add(id))
                {
                    continue;
                }

                string label = !string.IsNullOrWhiteSpace(reg.ValueName)
                    ? reg.ValueName
                    : ExtractLastPathSegment(reg.KeyPath);

                nodes.Add(CreateGraphNode(
                    id: id,
                    kind: BehaviorGraphNodeKind.Registry,
                    label: label,
                    subLabel: reg.IsPersistence ? Loc.Instance.InspectorPersistenceTag : FormatRegistryAction(reg.Action),
                    isRoot: false,
                    isWarning: reg.IsPersistence,
                    isDanger: false,
                    payload: reg,
                    seed: (int)(reg.Sequence * 47)));

                if (TryResolveOwnerProcess(procNodeIdByPid, reg.ProcessId, fallbackRootId, out string ownerId))
                {
                    edges.Add(new BehaviorGraphEdge
                    {
                        SourceId = ownerId,
                        TargetId = id,
                        IsWarning = reg.IsPersistence,
                    });
                }
            }
        }

        // 4. Network (pre-prioritized by SQLite summary)
        if (ShowGraphNetwork && _summary.GraphNetwork.Count > 0)
        {
            int maxNet = Math.Min(_summary.GraphNetwork.Count, 5);
            for (int i = 0; i < maxNet; i++)
            {
                TelemetryNetworkEvent net = _summary.GraphNetwork[i];
                string id = $"net:{net.Sequence}";
                if (!includedIds.Add(id))
                {
                    continue;
                }

                string label = !string.IsNullOrWhiteSpace(net.DomainName)
                    ? net.DomainName
                    : $"{net.RemoteEndpoint}:{net.RemotePort}";

                nodes.Add(CreateGraphNode(
                    id: id,
                    kind: BehaviorGraphNodeKind.Network,
                    label: label,
                    subLabel: $"{net.Protocol}:{net.RemotePort}",
                    isRoot: false,
                    isWarning: false,
                    isDanger: net.IsBlocked,
                    payload: net,
                    seed: (int)(net.Sequence * 59)));

                if (net.ProcessId > 0
                    && TryResolveOwnerProcess(procNodeIdByPid, net.ProcessId, fallbackRootId, out string ownerId))
                {
                    edges.Add(new BehaviorGraphEdge
                    {
                        SourceId = ownerId,
                        TargetId = id,
                        IsDanger = net.IsBlocked,
                    });
                }
                else if (net.ProcessId <= 0
                    && !string.IsNullOrWhiteSpace(fallbackRootId)
                    && net.IsBlocked)
                {
                    // Unattributed host-enforced network blocks (ProcessId == 0) render with a
                    // dashed edge so they are visually distinct from direct process-attributed traffic.
                    edges.Add(new BehaviorGraphEdge
                    {
                        SourceId = fallbackRootId,
                        TargetId = id,
                        IsDanger = true,
                        IsDashed = true,
                    });
                }
            }
        }

        GraphModel = new BehaviorGraphModel
        {
            Nodes = nodes,
            Edges = edges,
        };
    }

    // ---------- Detail Drawer Builders ----------

    private void OpenProcessDetail(TelemetryProcessRecord proc, bool setGraphSelection)
    {
        string key = GetProcessItemKey(proc);
        _selectedDetailSourceRecord = proc;
        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColPid, proc.ProcessId.ToString(CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColParentPid, proc.ParentProcessId > 0 ? proc.ParentProcessId.ToString(CultureInfo.InvariantCulture) : "—", IsMonospace: true),
            new(Loc.Instance.InspectorColStatus, proc.IsAlive
                ? Loc.Instance.InspectorProcessRunning
                : proc.ExitCode.HasValue
                    ? Loc.FormatApp("Inspector.ProcessExitedCodeFormat", proc.ExitCode.Value)
                    : Loc.Instance.InspectorProcessExited),
            new(Loc.Instance.InspectorColStartedAt, proc.StartedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), IsMonospace: true),
        ];

        string creationMethodLabel = FormatCreationMethod(proc.CreationMethod);
        if (!string.IsNullOrEmpty(creationMethodLabel))
        {
            fields.Add(new(Loc.Instance.InspectorDetailCreationMethodLabel, creationMethodLabel));
        }

        if (proc.CreatorProcessId > 0)
        {
            fields.Add(new(
                Loc.Instance.InspectorDetailCreatorPidLabel,
                proc.CreatorProcessId.ToString(CultureInfo.InvariantCulture),
                IsMonospace: true));
        }

        if (proc.ExitedAtUtc.HasValue)
        {
            fields.Add(new(
                Loc.Instance.InspectorDetailExitedAtLabel,
                proc.ExitedAtUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                IsMonospace: true));
        }

        var monoSb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(proc.ImagePath))
        {
            monoSb.AppendLine(proc.ImagePath);
        }

        if (!string.IsNullOrWhiteSpace(proc.CommandLine))
        {
            if (monoSb.Length > 0)
            {
                monoSb.AppendLine();
            }

            monoSb.Append(proc.CommandLine);
        }

        IReadOnlyList<TelemetrySecuritySignal> rawSignals = GetSignalsForProcess(proc);
        List<InspectorDetailSignalItem> signalItems = [];
        bool hasDangerSignal = false;
        bool hasWarnSignal = false;
        for (int i = 0; i < rawSignals.Count; i++)
        {
            TelemetrySecuritySignal sig = rawSignals[i];
            InspectorSignalTaxonomy.SignalPresentation pres = InspectorSignalTaxonomy.ClassifySignal(sig);
            if (pres.IsInformational || string.IsNullOrWhiteSpace(pres.Label))
            {
                continue;
            }

            if (pres.IsDanger)
            {
                hasDangerSignal = true;
            }
            else if (pres.IsWarn)
            {
                hasWarnSignal = true;
            }

            signalItems.Add(new InspectorDetailSignalItem(
                sig,
                pres.Label,
                pres.AttackId,
                sig.Summary,
                pres.IsDanger,
                pres.IsWarn));
        }

        StatusIconState processIconState = hasDangerSignal
            ? StatusIconState.Error
            : hasWarnSignal
                ? StatusIconState.Warning
                : proc.IsAlive
                    ? StatusIconState.Active
                    : StatusIconState.Neutral;

        SelectedGraphNodeId = setGraphSelection ? key : null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.Process,
            ItemKey = key,
            HeaderTitle = Loc.Instance.InspectorDetailProcessTitle,
            Title = proc.ImageName,
            HeaderIcon = IconKind.Activity,
            IconState = processIconState,
            Metadata = fields,
            Signals = signalItems,
            MonospaceLabel = string.IsNullOrWhiteSpace(proc.CommandLine)
                ? Loc.Instance.InspectorDetailImagePathLabel
                : Loc.Instance.InspectorDetailCommandLineLabel,
            MonospaceText = monoSb.ToString().Trim(),
            CanDumpMemory = proc.IsAlive && IsSelectedRunning,
            CanViewProcessApiCalls = proc.ProcessId > 0,
            CanLocateProcessInGraph = !setGraphSelection && proc.ProcessId > 0,
            TargetProcessId = proc.ProcessId,
            TargetProcessStartKey = proc.ProcessStartKey,
            TargetProcessName = proc.ImageName,
        };

        UpdateRowSelectionFlags();
    }

    private void MergeProcessImagePaths(
        IReadOnlyDictionary<int, string>? byPid,
        IReadOnlyList<TelemetryProcessRecord>? processes)
    {
        if (byPid is not null)
        {
            foreach (KeyValuePair<int, string> pair in byPid)
            {
                if (pair.Key > 0 && !string.IsNullOrWhiteSpace(pair.Value))
                {
                    if (_processImagePathsByPid.Count >= MaxProcessImagePathsCache
                        && !_processImagePathsByPid.ContainsKey(pair.Key))
                    {
                        _processImagePathsByPid.Clear();
                    }

                    _processImagePathsByPid[pair.Key] = pair.Value.Trim();
                }
            }
        }

        if (processes is not null)
        {
            for (int i = 0; i < processes.Count; i++)
            {
                TelemetryProcessRecord proc = processes[i];
                if (proc.ProcessId > 0 && !string.IsNullOrWhiteSpace(proc.ImagePath))
                {
                    if (_processImagePathsByPid.Count >= MaxProcessImagePathsCache
                        && !_processImagePathsByPid.ContainsKey(proc.ProcessId))
                    {
                        _processImagePathsByPid.Clear();
                    }

                    _processImagePathsByPid[proc.ProcessId] = proc.ImagePath.Trim();
                }
            }
        }
    }

    private string? ResolveProcessImagePath(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }

        return _processImagePathsByPid.TryGetValue(processId, out string? path) ? path : null;
    }

    private void OpenArtifactDetail(TelemetryArtifactRecord artifact)
    {
        _selectedDetailSourceRecord = artifact;
        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColAction, FormatFileAction(artifact.InitialAction)),
            new(Loc.Instance.InspectorColLastWrite, artifact.LastWriteUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColSourceProcess, FormatSourceProcess(artifact.ProcessName, artifact.ProcessId, artifact.Source)),
        ];

        string? artifactProcessPath = ResolveProcessImagePath(artifact.ProcessId);
        if (!string.IsNullOrWhiteSpace(artifactProcessPath))
        {
            fields.Add(new(Loc.Instance.InspectorDetailProcessPathLabel, artifactProcessPath, IsMonospace: true));
        }

        fields.Add(new(Loc.Instance.InspectorColSize, artifact.SizeBytes > 0 ? FormatByteSize(artifact.SizeBytes) : "—", IsMonospace: true));
        fields.Add(new(Loc.Instance.InspectorColArtifact, artifact.CanExtract ? Loc.Instance.InspectorArtifactExtractable : Loc.Instance.InspectorArtifactUnavailable));

        var monoSb = new StringBuilder(artifact.NormalizedPath);
        if (!string.IsNullOrWhiteSpace(artifact.Sha256))
        {
            monoSb.AppendLine();
            monoSb.AppendLine();
            monoSb.Append("SHA-256: ").Append(artifact.Sha256);
        }

        SelectedGraphNodeId = null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.File,
            ItemKey = artifact.ItemKey,
            HeaderTitle = Loc.Instance.InspectorDetailArtifactTitle,
            Title = artifact.FileName,
            HeaderIcon = IconKind.File,
            Metadata = fields,
            MonospaceLabel = Loc.Instance.InspectorDetailPathAndHashLabel,
            MonospaceText = monoSb.ToString(),
            CanExtractArtifact = artifact.CanExtract,
            TargetGuestPath = artifact.NormalizedPath,
            CanLocateTriggeringApi = artifact.Source == TelemetrySource.UserApiHook && artifact.ProcessId > 0,
            TargetProcessId = artifact.ProcessId > 0 ? artifact.ProcessId : null,
            TargetProcessName = artifact.ProcessName,
        };

        UpdateRowSelectionFlags();
    }

    private void OpenFileDetail(TelemetryFileEvent file, bool setGraphSelection, UnifiedBehaviorEventDto? unified = null)
    {
        string key = unified is not null
            ? (string.Equals(unified.AnchorTable, "file_events", StringComparison.OrdinalIgnoreCase) && unified.AnchorSeq > 0
                ? $"file:{unified.AnchorSeq}"
                : $"unified:{unified.UnifiedSeq}")
            : $"file:{file.Sequence}";
        _selectedDetailSourceRecord = unified is not null ? (object)unified : file;
        bool isDeleted = string.Equals(file.Action, "Deleted", StringComparison.OrdinalIgnoreCase);

        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColAction, FormatFileAction(file.Action)),
            new(Loc.Instance.InspectorColTime, file.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColSourceProcess, FormatSourceProcess(file.ProcessName, file.ProcessId, file.Source)),
        ];

        if (unified is not null)
        {
            fields.Add(new(Loc.Instance.InspectorColSource, InspectorFileRow.FormatSourceMaskBadge(unified.Sources), IsMonospace: true));
            if (!string.IsNullOrWhiteSpace(unified.PrimaryApiName))
            {
                fields.Add(new(Loc.Instance.InspectorColApiName, unified.PrimaryApiName, IsMonospace: true));
            }
        }

        string? fileProcessPath = ResolveProcessImagePath(file.ProcessId);
        if (!string.IsNullOrWhiteSpace(fileProcessPath))
        {
            fields.Add(new(Loc.Instance.InspectorDetailProcessPathLabel, fileProcessPath, IsMonospace: true));
        }

        fields.Add(new(Loc.Instance.InspectorColSize, file.SizeBytes > 0 ? FormatByteSize(file.SizeBytes) : "—", IsMonospace: true));
        fields.Add(new(Loc.Instance.InspectorColArtifact, file.CanExtract ? Loc.Instance.InspectorArtifactExtractable : Loc.Instance.InspectorArtifactUnavailable));

        var monoSb = new StringBuilder(file.Path);
        if (!string.IsNullOrWhiteSpace(file.Sha256))
        {
            monoSb.AppendLine();
            monoSb.AppendLine();
            monoSb.Append("SHA-256: ").Append(file.Sha256);
        }

        string title = Path.GetFileName(file.Path);
        if (string.IsNullOrWhiteSpace(title))
        {
            title = file.Path;
        }

        SelectedGraphNodeId = setGraphSelection ? key : null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.File,
            ItemKey = key,
            HeaderTitle = Loc.Instance.InspectorDetailFileTitle,
            Title = title,
            HeaderIcon = IconKind.File,
            IconState = isDeleted ? StatusIconState.Error : StatusIconState.Neutral,
            Metadata = fields,
            MonospaceLabel = Loc.Instance.InspectorDetailPathAndHashLabel,
            MonospaceText = monoSb.ToString(),
            CanExtractArtifact = file.CanExtract,
            TargetGuestPath = file.Path,
            CanLocateProcessInTree = file.ProcessId > 0,
            CanLocateProcessInGraph = !setGraphSelection && file.ProcessId > 0,
            TargetProcessId = file.ProcessId > 0 ? file.ProcessId : null,
            TargetProcessStartKey = file.ProcessStartKey,
            TargetProcessName = file.ProcessName,
            UnifiedSeq = unified?.UnifiedSeq,
            FallbackEvidenceTable = unified?.AnchorTable ?? "file_events",
            FallbackEvidenceSeq = unified?.AnchorSeq > 0 ? unified.AnchorSeq : file.Sequence,
            LinkedRecordCount = Math.Max(1, unified?.LinkedRecordCount ?? 1),
            Sources = unified?.Sources ?? UnifiedSourceMask.Etw,
        };

        UpdateRowSelectionFlags();
    }

    private void OpenRegistryDetail(TelemetryRegistryEvent reg, bool setGraphSelection, UnifiedBehaviorEventDto? unified = null)
    {
        string key = unified is not null
            ? (string.Equals(unified.AnchorTable, "registry_events", StringComparison.OrdinalIgnoreCase) && unified.AnchorSeq > 0
                ? $"reg:{unified.AnchorSeq}"
                : $"unified:{unified.UnifiedSeq}")
            : $"reg:{reg.Sequence}";
        _selectedDetailSourceRecord = unified is not null ? (object)unified : reg;
        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColAction, FormatRegistryAction(reg.Action)),
            new(Loc.Instance.InspectorColTime, reg.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColSourceProcess, FormatSourceProcess(reg.ProcessName, reg.ProcessId, reg.Source)),
        ];

        if (unified is not null)
        {
            fields.Add(new(Loc.Instance.InspectorColSource, InspectorFileRow.FormatSourceMaskBadge(unified.Sources), IsMonospace: true));
            if (!string.IsNullOrWhiteSpace(unified.PrimaryApiName))
            {
                fields.Add(new(Loc.Instance.InspectorColApiName, unified.PrimaryApiName, IsMonospace: true));
            }
        }

        string? regProcessPath = ResolveProcessImagePath(reg.ProcessId);
        if (!string.IsNullOrWhiteSpace(regProcessPath))
        {
            fields.Add(new(Loc.Instance.InspectorDetailProcessPathLabel, regProcessPath, IsMonospace: true));
        }

        if (!string.IsNullOrWhiteSpace(reg.ValueName))
        {
            fields.Add(new(Loc.Instance.InspectorDetailValueNameLabel, reg.ValueName, IsMonospace: true));
        }

        if (reg.IsPersistence)
        {
            fields.Add(new(Loc.Instance.InspectorColStatus, Loc.Instance.InspectorFilterPersistence));
        }

        var monoSb = new StringBuilder(reg.KeyPath);
        if (!string.IsNullOrWhiteSpace(reg.ValueName))
        {
            monoSb.Append('\\').Append(reg.ValueName);
        }

        if (!string.IsNullOrWhiteSpace(reg.ValueData))
        {
            monoSb.AppendLine();
            monoSb.AppendLine();
            monoSb.Append(reg.ValueData);
        }

        string title = !string.IsNullOrWhiteSpace(reg.ValueName)
            ? reg.ValueName
            : ExtractLastPathSegment(reg.KeyPath);

        SelectedGraphNodeId = setGraphSelection ? key : null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.Registry,
            ItemKey = key,
            HeaderTitle = Loc.Instance.InspectorDetailRegistryTitle,
            Title = title,
            HeaderIcon = IconKind.Lock,
            IconState = reg.IsPersistence ? StatusIconState.Warning : StatusIconState.Neutral,
            Metadata = fields,
            MonospaceLabel = Loc.Instance.InspectorDetailRegistryValueLabel,
            MonospaceText = monoSb.ToString(),
            CanLocateProcessInTree = reg.ProcessId > 0,
            CanLocateProcessInGraph = !setGraphSelection && reg.ProcessId > 0,
            TargetProcessId = reg.ProcessId > 0 ? reg.ProcessId : null,
            TargetProcessStartKey = reg.ProcessStartKey,
            TargetProcessName = reg.ProcessName,
            UnifiedSeq = unified?.UnifiedSeq,
            FallbackEvidenceTable = unified?.AnchorTable ?? "registry_events",
            FallbackEvidenceSeq = unified?.AnchorSeq > 0 ? unified.AnchorSeq : reg.Sequence,
            LinkedRecordCount = Math.Max(1, unified?.LinkedRecordCount ?? 1),
            Sources = unified?.Sources ?? UnifiedSourceMask.Etw,
        };

        UpdateRowSelectionFlags();
    }

    private void OpenNetworkDetail(TelemetryNetworkEvent net, bool setGraphSelection, UnifiedBehaviorEventDto? unified = null)
    {
        string key = unified is not null
            ? (string.Equals(unified.AnchorTable, "network_events", StringComparison.OrdinalIgnoreCase) && unified.AnchorSeq > 0
                ? $"net:{unified.AnchorSeq}"
                : $"unified:{unified.UnifiedSeq}")
            : $"net:{net.Sequence}";
        _selectedDetailSourceRecord = unified is not null ? (object)unified : net;
        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColProtocol, net.Protocol, IsMonospace: true),
            new(Loc.Instance.InspectorColTime, net.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColStatus, net.IsBlocked ? Loc.Instance.InspectorNetworkBlocked : Loc.Instance.InspectorNetworkAllowed),
            new(Loc.Instance.InspectorDetailPortLabel, net.RemotePort.ToString(CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColSourceProcess, FormatSourceProcess(net.ProcessName, net.ProcessId, net.Source)),
        ];

        if (unified is not null)
        {
            fields.Add(new(Loc.Instance.InspectorColSource, InspectorFileRow.FormatSourceMaskBadge(unified.Sources), IsMonospace: true));
            if (!string.IsNullOrWhiteSpace(unified.PrimaryApiName))
            {
                fields.Add(new(Loc.Instance.InspectorColApiName, unified.PrimaryApiName, IsMonospace: true));
            }
        }

        string? netProcessPath = ResolveProcessImagePath(net.ProcessId);
        if (!string.IsNullOrWhiteSpace(netProcessPath))
        {
            fields.Add(new(Loc.Instance.InspectorDetailProcessPathLabel, netProcessPath, IsMonospace: true));
        }

        if (!string.IsNullOrWhiteSpace(net.DomainName))
        {
            fields.Add(new(Loc.Instance.InspectorDetailDomainLabel, net.DomainName, IsMonospace: true));
        }

        if (net.BytesSent > 0)
        {
            fields.Add(new(Loc.Instance.InspectorDetailBytesSentLabel, FormatByteSize(net.BytesSent), IsMonospace: true));
        }

        string title = !string.IsNullOrWhiteSpace(net.DomainName)
            ? $"{net.DomainName}:{net.RemotePort}"
            : $"{net.RemoteEndpoint}:{net.RemotePort}";

        var monoSb = new StringBuilder();
        monoSb.Append(net.Protocol).Append("  ").Append(net.RemoteEndpoint).Append(':').Append(net.RemotePort);
        if (!string.IsNullOrWhiteSpace(net.DomainName))
        {
            monoSb.AppendLine();
            monoSb.Append(net.DomainName);
        }

        SelectedGraphNodeId = setGraphSelection ? key : null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.Network,
            ItemKey = key,
            HeaderTitle = Loc.Instance.InspectorDetailNetworkTitle,
            Title = title,
            HeaderIcon = IconKind.Globe,
            IconState = net.IsBlocked ? StatusIconState.Error : StatusIconState.Neutral,
            Metadata = fields,
            MonospaceLabel = Loc.Instance.InspectorDetailEndpointLabel,
            MonospaceText = monoSb.ToString(),
            CanLocateProcessInTree = net.ProcessId > 0,
            CanLocateProcessInGraph = !setGraphSelection && net.ProcessId > 0,
            TargetProcessId = net.ProcessId > 0 ? net.ProcessId : null,
            TargetProcessStartKey = net.ProcessStartKey,
            TargetProcessName = net.ProcessName,
            UnifiedSeq = unified?.UnifiedSeq,
            FallbackEvidenceTable = unified?.AnchorTable ?? "network_events",
            FallbackEvidenceSeq = unified?.AnchorSeq > 0 ? unified.AnchorSeq : net.Sequence,
            LinkedRecordCount = Math.Max(1, unified?.LinkedRecordCount ?? 1),
            Sources = unified?.Sources ?? UnifiedSourceMask.Etw,
        };

        UpdateRowSelectionFlags();
    }

    private void OpenApiDetail(TelemetryApiEvent api, UnifiedBehaviorEventDto? unified = null)
    {
        string key = unified is not null
            ? (string.Equals(unified.AnchorTable, "api_events", StringComparison.OrdinalIgnoreCase) && unified.AnchorSeq > 0
                ? $"api:{unified.AnchorSeq}"
                : $"unified:{unified.UnifiedSeq}")
            : $"api:{api.Sequence}";
        _selectedDetailSourceRecord = unified is not null ? (object)unified : api;

        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColTime, api.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColSourceProcess, FormatSourceProcess(api.ProcessName, api.ProcessId, api.Source)),
        ];

        string? apiProcessPath = ResolveProcessImagePath(api.ProcessId);
        if (!string.IsNullOrWhiteSpace(apiProcessPath))
        {
            fields.Add(new(Loc.Instance.InspectorDetailProcessPathLabel, apiProcessPath, IsMonospace: true));
        }

        fields.Add(new(
            Loc.Instance.InspectorDetailThreadIdLabel,
            api.ThreadId > 0 ? api.ThreadId.ToString(CultureInfo.InvariantCulture) : "—",
            IsMonospace: true));
        fields.Add(new(Loc.Instance.InspectorColApiCategory, InspectorSignalTaxonomy.FormatCategoryLabel(api.Category, api.ModuleName, api.ApiName)));
        fields.Add(new(Loc.Instance.InspectorColApiName, api.ApiName, IsMonospace: true));
        fields.Add(new(
            Loc.Instance.InspectorDetailModuleLabel,
            string.IsNullOrWhiteSpace(api.ModuleName) ? "—" : api.ModuleName,
            IsMonospace: !string.IsNullOrWhiteSpace(api.ModuleName)));
        fields.Add(new(
            Loc.Instance.InspectorDetailCallerLabel,
            string.IsNullOrWhiteSpace(api.CallerModule) ? "—" : api.CallerModule,
            IsMonospace: !string.IsNullOrWhiteSpace(api.CallerModule)));
        fields.Add(new(
            Loc.Instance.InspectorDetailCallerTierLabel,
            FormatCallerTrustTier(api.CallerTrustTier)));
        fields.Add(new(
            Loc.Instance.InspectorColApiResult,
            FormatApiReturnStatus(api.ReturnStatus),
            IsMonospace: true));

        InspectorSignalTaxonomy.ParsedApiArguments parsedArgs = InspectorSignalTaxonomy.ParseStructuredArguments(
            api.ArgumentsSummary);

        bool hasArgs = !string.IsNullOrWhiteSpace(api.ArgumentsSummary);
        bool hasDetail = !string.IsNullOrWhiteSpace(api.Detail);
        string? monoLabel = null;
        string? monoText = null;
        string? previewLabel = null;
        string? previewText = null;

        if (parsedArgs.Pairs.Count > 0 || !string.IsNullOrWhiteSpace(parsedArgs.PreviewText))
        {
            if (!string.IsNullOrWhiteSpace(parsedArgs.PreviewText))
            {
                previewLabel = Loc.Instance.InspectorDetailPreviewSection;
                previewText = parsedArgs.PreviewText;
            }

            if (hasDetail)
            {
                monoLabel = Loc.Instance.InspectorDetailApiDetailLabel;
                monoText = api.Detail;
            }
        }
        else if (hasArgs && hasDetail)
        {
            monoLabel = Loc.Instance.InspectorDetailApiArgsAndDetailLabel;
            monoText = $"{api.ArgumentsSummary}\n\n{api.Detail}";
        }
        else if (hasArgs)
        {
            monoLabel = Loc.Instance.InspectorColApiArguments;
            monoText = api.ArgumentsSummary;
        }
        else if (hasDetail)
        {
            monoLabel = Loc.Instance.InspectorDetailApiDetailLabel;
            monoText = api.Detail;
        }

        string title = string.IsNullOrWhiteSpace(api.ModuleName)
            ? api.ApiName
            : $"{api.ModuleName}!{api.ApiName}";

        StatusIconState iconState = InspectorSignalTaxonomy.IsCriticalApiEvent(api)
            ? StatusIconState.Error
            : api.CallerTrustTier >= 2
                ? StatusIconState.Warning
                : IsApiFailedReturnStatus(api.ReturnStatus)
                    ? StatusIconState.Error
                    : StatusIconState.Neutral;

        SelectedGraphNodeId = null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.Api,
            ItemKey = key,
            HeaderTitle = Loc.Instance.InspectorDetailApiTitle,
            Title = title,
            HeaderIcon = IconKind.Code,
            IconState = iconState,
            Metadata = fields,
            ParsedArguments = parsedArgs.Pairs,
            PreviewLabel = previewLabel,
            PreviewText = previewText,
            MonospaceLabel = monoLabel,
            MonospaceText = monoText,
            CanLocateProcessInTree = api.ProcessId > 0,
            CanLocateProcessInGraph = api.ProcessId > 0,
            TargetProcessId = api.ProcessId > 0 ? api.ProcessId : null,
            TargetProcessStartKey = api.ProcessStartKey,
            TargetProcessName = api.ProcessName,
            UnifiedSeq = unified?.UnifiedSeq,
            FallbackEvidenceTable = unified?.AnchorTable ?? "api_events",
            FallbackEvidenceSeq = unified?.AnchorSeq > 0 ? unified.AnchorSeq : api.Sequence,
            LinkedRecordCount = Math.Max(1, unified?.LinkedRecordCount ?? 1),
            Sources = unified?.Sources ?? UnifiedSourceMask.Api,
        };

        UpdateRowSelectionFlags();
    }

    private void OpenSignalDetail(TelemetrySecuritySignal sig)
    {
        string key = $"sig:{sig.Sequence}";
        _selectedDetailSourceRecord = sig;
        InspectorSignalTaxonomy.SignalPresentation pres = InspectorSignalTaxonomy.ClassifySignal(sig);

        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColTime, sig.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColSignalSeverity, FormatSeverityLabel(sig.Severity)),
            new(Loc.Instance.InspectorColSignalCode, sig.SignalCode, IsMonospace: true),
            new(Loc.Instance.InspectorColSignalCategory, string.IsNullOrWhiteSpace(sig.Category) ? "—" : sig.Category),
            new(Loc.Instance.InspectorColSignalTrust, sig.TrustLevel == TelemetryTrustLevel.HostVerified ? Loc.Instance.InspectorTrustHostVerified : Loc.Instance.InspectorTrustGuestReported),
            new(Loc.Instance.InspectorColSourceProcess, FormatSourceProcess(sig.ProcessName, sig.ProcessId, sig.Source)),
        ];

        string? procPath = ResolveProcessImagePath(sig.ProcessId);
        if (!string.IsNullOrWhiteSpace(procPath))
        {
            fields.Add(new(Loc.Instance.InspectorDetailProcessPathLabel, procPath, IsMonospace: true));
        }

        IReadOnlyList<string> attckIds = !string.IsNullOrWhiteSpace(pres.AttackId) ? [pres.AttackId] : [];
        IReadOnlyList<string> evidence = !string.IsNullOrWhiteSpace(sig.Detail) ? [sig.Detail] : [];

        SelectedGraphNodeId = null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.Signal,
            ItemKey = key,
            HeaderTitle = Loc.Instance.InspectorDetailSignalTitle,
            Title = !string.IsNullOrWhiteSpace(pres.Label) ? pres.Label : sig.SignalCode,
            HeaderIcon = IconKind.Shield,
            IconState = sig.Severity >= TelemetrySignalSeverity.High
                ? StatusIconState.Error
                : sig.Severity == TelemetrySignalSeverity.Medium
                    ? StatusIconState.Warning
                    : StatusIconState.Neutral,
            Metadata = fields,
            DetectionRuleId = sig.SignalCode,
            DetectionAttckIds = attckIds,
            DetectionEvidenceItems = evidence,
            MonospaceLabel = !string.IsNullOrWhiteSpace(sig.Summary) ? Loc.Instance.InspectorColSignalSummary : null,
            MonospaceText = sig.Summary,
            CanViewProcessApiCalls = sig.ProcessId > 0,
            CanLocateProcessInTree = sig.ProcessId > 0,
            CanLocateProcessInGraph = sig.ProcessId > 0,
            TargetProcessId = sig.ProcessId > 0 ? sig.ProcessId : null,
            TargetProcessStartKey = sig.ProcessStartKey,
            TargetProcessName = sig.ProcessName,
        };

        UpdateRowSelectionFlags();
    }

    private void OpenFindingDetail(DetectionFindingDto finding)
    {
        _selectedDetailSourceRecord = finding;
        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColSignalSeverity, FormatSeverityLabel(finding.Severity)),
            new(Loc.Instance.InspectorDetailRuleLayerLabel, FormatRuleLayerLabel(finding.Layer)),
            new(Loc.Instance.InspectorColSignalTrust, finding.TrustLevel == TelemetryTrustLevel.HostVerified ? Loc.Instance.InspectorTrustHostVerified : Loc.Instance.InspectorTrustGuestReported),
            new(Loc.Instance.InspectorColTime, finding.FirstUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColSourceProcess, FormatSourceProcess(finding.LeadActor, finding.LeadPid)),
        ];

        SelectedGraphNodeId = null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.Finding,
            ItemKey = $"finding:{finding.FindingId}",
            HeaderTitle = Loc.Instance.InspectorDetailFindingTitle,
            Title = finding.Title,
            HeaderIcon = IconKind.Shield,
            IconState = finding.Severity >= TelemetrySignalSeverity.High
                ? StatusIconState.Error
                : finding.Severity == TelemetrySignalSeverity.Medium
                    ? StatusIconState.Warning
                    : StatusIconState.Neutral,
            Metadata = fields,
            DetectionRuleId = finding.RuleId,
            DetectionRuleLayer = FormatRuleLayerLabel(finding.Layer),
            DetectionGroupTitle = finding.GroupTitle,
            DetectionDescription = finding.Detail,
            DetectionBenignContext = finding.BenignContext,
            DetectionMaliciousContext = finding.MaliciousContext,
            DetectionAttckIds = finding.AttckIds ?? [],
            DetectionEvidenceItems = finding.EvidenceSummaries ?? [],
            CanViewProcessApiCalls = finding.LeadPid > 0,
            CanLocateProcessInTree = finding.LeadPid > 0,
            CanLocateProcessInGraph = finding.LeadPid > 0,
            TargetProcessId = finding.LeadPid > 0 ? finding.LeadPid : null,
            TargetProcessName = finding.LeadActor,
        };

        UpdateRowSelectionFlags();
    }

    private void OpenSliceDriverDetail(DetectionSliceDriverDto driver, DetectionFindingDto? matchedFinding)
    {
        if (matchedFinding is not null)
        {
            OpenFindingDetail(matchedFinding);
            return;
        }

        _selectedDetailSourceRecord = driver;
        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColSignalSeverity, FormatSeverityLabel(driver.Severity)),
            new(Loc.Instance.InspectorDetailRuleLayerLabel, FormatRuleLayerLabel(driver.Layer)),
            new(Loc.Instance.InspectorAnalysisSafetyScore, string.Create(CultureInfo.InvariantCulture, $"-{Math.Round(driver.WeightDelta):0}"), IsMonospace: true),
        ];

        SelectedGraphNodeId = null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.Finding,
            ItemKey = $"driver:{driver.RuleId}",
            HeaderTitle = Loc.Instance.InspectorDetailFindingTitle,
            Title = !string.IsNullOrWhiteSpace(driver.Title) ? driver.Title : driver.RuleId,
            HeaderIcon = IconKind.Shield,
            IconState = driver.Severity >= TelemetrySignalSeverity.High
                ? StatusIconState.Error
                : driver.Severity == TelemetrySignalSeverity.Medium
                    ? StatusIconState.Warning
                    : StatusIconState.Neutral,
            Metadata = fields,
            DetectionRuleId = driver.RuleId,
            DetectionRuleLayer = FormatRuleLayerLabel(driver.Layer),
        };

        UpdateRowSelectionFlags();
    }

    private void OpenAttckHitDetailCore(DetectionAttckHitDto hit)
    {
        _selectedDetailSourceRecord = hit;
        List<string> evidence = [];
        if (hit.FindingIds is not null)
        {
            for (int i = 0; i < hit.FindingIds.Count; i++)
            {
                if (_analysisFindingsById.TryGetValue(hit.FindingIds[i], out DetectionFindingDto? f))
                {
                    evidence.Add(string.IsNullOrWhiteSpace(f.Detail) ? $"{f.Title} ({f.RuleId})" : $"{f.Title}: {f.Detail}");
                }
            }
        }

        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorDetailAttckLabel, hit.TechniqueId, IsMonospace: true),
            new(Loc.Instance.InspectorColSignalCategory, string.IsNullOrWhiteSpace(hit.Tactic) ? "—" : hit.Tactic),
            new(Loc.Instance.InspectorColSignalSeverity, FormatSeverityLabel(hit.MaxSeverity)),
            new(Loc.Instance.InspectorReportKpiFindings, hit.FindingCount.ToString(CultureInfo.InvariantCulture), IsMonospace: true),
        ];

        SelectedGraphNodeId = null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.Finding,
            ItemKey = $"attck:{hit.TechniqueId}",
            HeaderTitle = Loc.Instance.InspectorAnalysisAttckTitle,
            Title = string.IsNullOrWhiteSpace(hit.Tactic) ? hit.TechniqueId : $"{hit.TechniqueId} ({hit.Tactic})",
            HeaderIcon = IconKind.Shield,
            IconState = hit.MaxSeverity >= TelemetrySignalSeverity.High
                ? StatusIconState.Error
                : hit.MaxSeverity == TelemetrySignalSeverity.Medium
                    ? StatusIconState.Warning
                    : StatusIconState.Neutral,
            Metadata = fields,
            DetectionAttckIds = [hit.TechniqueId],
            DetectionEvidenceItems = evidence,
        };

        UpdateRowSelectionFlags();
    }

    private void OpenTimelineEventDetail(TimelineEventDto ev)
    {
        string key = $"tl:{ev.Sequence}";
        _selectedDetailSourceRecord = ev;
        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColSeq, ev.Sequence.ToString(CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColTime, ev.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture), IsMonospace: true),
            new(Loc.Instance.InspectorColSignalCategory, FormatTimelineCategoryLabel(ev.Category)),
            new(Loc.Instance.InspectorColAction, ev.Action),
            new(Loc.Instance.InspectorColSourceProcess, FormatSourceProcess(ev.ProcessName, ev.ProcessId, ev.Source)),
        ];

        string? procPath = ResolveProcessImagePath(ev.ProcessId);
        if (!string.IsNullOrWhiteSpace(procPath))
        {
            fields.Add(new(Loc.Instance.InspectorDetailProcessPathLabel, procPath, IsMonospace: true));
        }

        var monoSb = new StringBuilder(ev.Target);
        if (!string.IsNullOrWhiteSpace(ev.Detail))
        {
            monoSb.AppendLine();
            monoSb.AppendLine();
            monoSb.Append(ev.Detail);
        }

        SelectedGraphNodeId = null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.TimelineEvent,
            ItemKey = key,
            HeaderTitle = Loc.Instance.InspectorDetailTimelineEventTitle,
            Title = !string.IsNullOrWhiteSpace(ev.Action) ? $"{ev.Action}: {ev.Target}" : ev.Target,
            HeaderIcon = IconKind.Clock,
            IconState = ev.Severity >= TelemetrySignalSeverity.High
                ? StatusIconState.Error
                : ev.Severity == TelemetrySignalSeverity.Medium
                    ? StatusIconState.Warning
                    : StatusIconState.Neutral,
            Metadata = fields,
            MonospaceLabel = Loc.Instance.InspectorDetailApiDetailLabel,
            MonospaceText = monoSb.ToString(),
            CanViewProcessApiCalls = ev.ProcessId > 0,
            CanLocateProcessInTree = ev.ProcessId > 0,
            CanLocateProcessInGraph = ev.ProcessId > 0,
            TargetProcessId = ev.ProcessId > 0 ? ev.ProcessId : null,
            TargetProcessStartKey = ev.ProcessStartKey,
            TargetProcessName = ev.ProcessName,
        };

        UpdateRowSelectionFlags();
    }

    public async Task LocateGraphNodeInEventsAsync(BehaviorGraphNode node)
    {
        SelectGraphNode(node);
        await ViewSelectedDetailInTableAsync();
    }

    public async Task CopyGraphNodeDetailAsync(BehaviorGraphNode node)
    {
        SelectGraphNode(node);
        await CopySelectedDetailAsync();
    }

    private void RebuildSelectedDetailIfOpen()
    {
        if (SelectedDetail is null || _selectedDetailSourceRecord is null)
        {
            return;
        }

        bool isGraph = SelectedTab == InspectorTab.Graph;
        switch (_selectedDetailSourceRecord)
        {
            case TelemetryProcessRecord proc:
                OpenProcessDetail(proc, setGraphSelection: isGraph);
                break;

            case TelemetryArtifactRecord artifact:
                OpenArtifactDetail(artifact);
                break;

            case UnifiedBehaviorEventDto unified:
                switch (unified.Domain)
                {
                    case UnifiedBehaviorDomain.Files:
                        OpenFileDetail(new InspectorFileRow(unified).Record, setGraphSelection: isGraph, unified);
                        break;

                    case UnifiedBehaviorDomain.Registry:
                        OpenRegistryDetail(new InspectorRegistryRow(unified).Record, setGraphSelection: isGraph, unified);
                        break;

                    case UnifiedBehaviorDomain.Network:
                        OpenNetworkDetail(new InspectorNetworkRow(unified).Record, setGraphSelection: isGraph, unified);
                        break;

                    default:
                        OpenApiDetail(new InspectorApiRow(unified).Record, unified);
                        break;
                }

                break;

            case TelemetryFileEvent file:
                OpenFileDetail(file, setGraphSelection: isGraph);
                break;

            case TelemetryRegistryEvent reg:
                OpenRegistryDetail(reg, setGraphSelection: isGraph);
                break;

            case TelemetryNetworkEvent net:
                OpenNetworkDetail(net, setGraphSelection: isGraph);
                break;

            case TelemetryApiEvent api:
                OpenApiDetail(api);
                break;

            case TelemetrySecuritySignal sig:
                OpenSignalDetail(sig);
                break;

            case DetectionFindingDto finding:
                OpenFindingDetail(finding);
                break;

            case DetectionSliceDriverDto driver:
                _analysisFindingsByRuleId.TryGetValue(driver.RuleId, out DetectionFindingDto? matched);
                OpenSliceDriverDetail(driver, matched);
                break;

            case DetectionAttckHitDto hit:
                OpenAttckHitDetailCore(hit);
                break;

            case TimelineEventDto tlEv:
                OpenTimelineEventDetail(tlEv);
                break;
        }
    }

    private IInspectorSelectableRow? _activeHighlightedRow;

    private void SetActiveHighlightedRow(IInspectorSelectableRow? row)
    {
        if (ReferenceEquals(_activeHighlightedRow, row))
        {
            if (row is not null && !row.IsSelected)
            {
                row.IsSelected = true;
            }

            return;
        }

        if (_activeHighlightedRow is not null)
        {
            _activeHighlightedRow.IsSelected = false;
        }

        _activeHighlightedRow = row;
        if (row is not null)
        {
            row.IsSelected = true;
        }
    }

    private void SyncActiveHighlightedRowAfterReplace<TRow>(TRow? selected)
        where TRow : class, IInspectorSelectableRow
    {
        if (selected is not null)
        {
            SetActiveHighlightedRow(selected);
        }
        else if (_activeHighlightedRow is TRow)
        {
            SetActiveHighlightedRow(null);
        }
    }

    private void UpdateRowSelectionFlags()
    {
        string? key = SelectedDetail?.ItemKey ?? _highlightedRowKey;
        if (string.IsNullOrEmpty(key))
        {
            SetActiveHighlightedRow(null);
            return;
        }

        SetActiveHighlightedRow(FindRowByKey(key));
    }

    private IInspectorSelectableRow? FindRowByKey(string key)
    {
        if (key.StartsWith("proc:", StringComparison.Ordinal))
        {
            if (SelectedProcessRow is { } sel && string.Equals(sel.NodeKey, key, StringComparison.Ordinal))
            {
                return sel;
            }

            for (int i = 0; i < PagedProcesses.Count; i++)
            {
                if (string.Equals(PagedProcesses[i].NodeKey, key, StringComparison.Ordinal))
                {
                    return PagedProcesses[i];
                }
            }

            return null;
        }

        if (key.StartsWith("artifact:", StringComparison.Ordinal))
        {
            if (SelectedArtifactRow is { } sel && string.Equals(sel.ItemKey, key, StringComparison.Ordinal))
            {
                return sel;
            }

            for (int i = 0; i < PagedArtifacts.Count; i++)
            {
                if (string.Equals(PagedArtifacts[i].ItemKey, key, StringComparison.Ordinal))
                {
                    return PagedArtifacts[i];
                }
            }

            return null;
        }

        if (TryParsePrefixedSequence(key, "file:") is long fileSeq)
        {
            if (SelectedFileRow is { } sel && (sel.Sequence == fileSeq || string.Equals(sel.ItemKey, key, StringComparison.Ordinal)))
            {
                return sel;
            }

            for (int i = 0; i < PagedFiles.Count; i++)
            {
                if (PagedFiles[i].Sequence == fileSeq || string.Equals(PagedFiles[i].ItemKey, key, StringComparison.Ordinal))
                {
                    return PagedFiles[i];
                }
            }

            return null;
        }

        if (TryParsePrefixedSequence(key, "reg:") is long regSeq)
        {
            if (SelectedRegistryRow is { } sel && (sel.Sequence == regSeq || string.Equals(sel.ItemKey, key, StringComparison.Ordinal)))
            {
                return sel;
            }

            for (int i = 0; i < PagedRegistry.Count; i++)
            {
                if (PagedRegistry[i].Sequence == regSeq || string.Equals(PagedRegistry[i].ItemKey, key, StringComparison.Ordinal))
                {
                    return PagedRegistry[i];
                }
            }

            return null;
        }

        if (TryParsePrefixedSequence(key, "net:") is long netSeq)
        {
            if (SelectedNetworkRow is { } sel && (sel.Sequence == netSeq || string.Equals(sel.ItemKey, key, StringComparison.Ordinal)))
            {
                return sel;
            }

            for (int i = 0; i < PagedNetwork.Count; i++)
            {
                if (PagedNetwork[i].Sequence == netSeq || string.Equals(PagedNetwork[i].ItemKey, key, StringComparison.Ordinal))
                {
                    return PagedNetwork[i];
                }
            }

            return null;
        }

        if (TryParsePrefixedSequence(key, "api:") is long apiSeq)
        {
            if (SelectedApiRow is { } sel && (sel.Sequence == apiSeq || string.Equals(sel.ItemKey, key, StringComparison.Ordinal)))
            {
                return sel;
            }

            for (int i = 0; i < PagedApiEvents.Count; i++)
            {
                if (PagedApiEvents[i].Sequence == apiSeq || string.Equals(PagedApiEvents[i].ItemKey, key, StringComparison.Ordinal))
                {
                    return PagedApiEvents[i];
                }
            }

            return null;
        }

        if (TryParsePrefixedSequence(key, "sig:") is long sigSeq)
        {
            if (SelectedSignalRow is { } sel && sel.Sequence == sigSeq)
            {
                return sel;
            }

            for (int i = 0; i < PagedSignals.Count; i++)
            {
                if (PagedSignals[i].Sequence == sigSeq)
                {
                    return PagedSignals[i];
                }
            }

            return null;
        }

        if (TryParsePrefixedSequence(key, "tl:") is long tlSeq)
        {
            if (SelectedTimelineEventRow is { } sel && sel.Sequence == tlSeq)
            {
                return sel;
            }

            for (int i = 0; i < TimelineEvents.Count; i++)
            {
                if (TimelineEvents[i].Sequence == tlSeq)
                {
                    return TimelineEvents[i];
                }
            }

            return null;
        }

        if (key.StartsWith("unified:", StringComparison.Ordinal))
        {
            if (SelectedFileRow is { } fSel && string.Equals(fSel.ItemKey, key, StringComparison.Ordinal))
            {
                return fSel;
            }

            if (SelectedRegistryRow is { } rSel && string.Equals(rSel.ItemKey, key, StringComparison.Ordinal))
            {
                return rSel;
            }

            if (SelectedNetworkRow is { } nSel && string.Equals(nSel.ItemKey, key, StringComparison.Ordinal))
            {
                return nSel;
            }

            if (SelectedApiRow is { } aSel && string.Equals(aSel.ItemKey, key, StringComparison.Ordinal))
            {
                return aSel;
            }

            for (int i = 0; i < PagedFiles.Count; i++)
            {
                if (string.Equals(PagedFiles[i].ItemKey, key, StringComparison.Ordinal))
                {
                    return PagedFiles[i];
                }
            }

            for (int i = 0; i < PagedRegistry.Count; i++)
            {
                if (string.Equals(PagedRegistry[i].ItemKey, key, StringComparison.Ordinal))
                {
                    return PagedRegistry[i];
                }
            }

            for (int i = 0; i < PagedNetwork.Count; i++)
            {
                if (string.Equals(PagedNetwork[i].ItemKey, key, StringComparison.Ordinal))
                {
                    return PagedNetwork[i];
                }
            }

            for (int i = 0; i < PagedApiEvents.Count; i++)
            {
                if (string.Equals(PagedApiEvents[i].ItemKey, key, StringComparison.Ordinal))
                {
                    return PagedApiEvents[i];
                }
            }
        }

        return null;
    }

    private static long? TryParsePrefixedSequence(string? key, string prefix)
    {
        if (string.IsNullOrEmpty(key)
            || !key.StartsWith(prefix, StringComparison.Ordinal))
        {
            return null;
        }

        return long.TryParse(
            key.AsSpan(prefix.Length),
            NumberStyles.Integer,
            CultureInfo.InvariantCulture,
            out long parsed)
            ? parsed
            : null;
    }

    internal IReadOnlyList<TelemetrySecuritySignal> GetSignalsForProcess(TelemetryProcessRecord proc)
    {
        IReadOnlyList<TelemetrySecuritySignal>? allSignals = _summary?.SecuritySignals;
        if (allSignals is null || allSignals.Count == 0)
        {
            return [];
        }

        List<TelemetrySecuritySignal>? matched = null;
        for (int i = 0; i < allSignals.Count; i++)
        {
            TelemetrySecuritySignal sig = allSignals[i];
            bool match = (proc.ProcessStartKey != 0 && sig.ProcessStartKey != 0)
                ? sig.ProcessStartKey == proc.ProcessStartKey
                : (proc.ProcessId > 0 && sig.ProcessId == proc.ProcessId);
            if (match)
            {
                matched ??= [];
                matched.Add(sig);
            }
        }

        return matched ?? (IReadOnlyList<TelemetrySecuritySignal>)[];
    }

    private static BehaviorGraphNode CreateGraphNode(
        string id,
        BehaviorGraphNodeKind kind,
        string label,
        string? subLabel,
        bool isRoot,
        bool isWarning,
        bool isDanger,
        object payload,
        int seed,
        int signalCount = 0)
    {
        int s = Math.Abs(seed == 0 ? 17 : seed);
        return new BehaviorGraphNode
        {
            Id = id,
            Kind = kind,
            Label = label,
            SubLabel = subLabel,
            IsRoot = isRoot,
            IsWarning = isWarning,
            IsDanger = isDanger,
            SignalCount = signalCount,
            Payload = payload,
            FloatPhaseX = (s % 628) / 100.0,
            FloatPhaseY = ((s * 7) % 628) / 100.0,
            FloatSpeedX = 0.65 + ((s % 50) / 100.0),
            FloatSpeedY = 0.55 + (((s * 3) % 50) / 100.0),
        };
    }

    private static bool TryResolveOwnerProcess(
        Dictionary<int, string> procNodeIdByPid,
        int pid,
        string? fallbackRootId,
        out string ownerId)
    {
        if (procNodeIdByPid.TryGetValue(pid, out string? found))
        {
            ownerId = found;
            return true;
        }

        if (!string.IsNullOrWhiteSpace(fallbackRootId))
        {
            ownerId = fallbackRootId;
            return true;
        }

        ownerId = string.Empty;
        return false;
    }

    private static string ExtractLastPathSegment(string keyPath)
    {
        if (string.IsNullOrWhiteSpace(keyPath))
        {
            return string.Empty;
        }

        int idx = keyPath.LastIndexOf('\\');
        return idx >= 0 && idx < keyPath.Length - 1
            ? keyPath[(idx + 1)..]
            : keyPath;
    }
}
