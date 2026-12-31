using System.Globalization;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Core.StaticAnalysis;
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

                IReadOnlyList<DetectionFindingDto> procFindings = GetFindingsForProcess(proc);
                int alertSignalCount = 0;
                bool hasDangerSignal = false;
                bool hasWarnSignal = false;
                for (int f = 0; f < procFindings.Count; f++)
                {
                    DetectionFindingDto finding = procFindings[f];
                    if (finding.Severity == TelemetrySignalSeverity.Info)
                    {
                        continue;
                    }

                    alertSignalCount++;
                    if (finding.Severity >= TelemetrySignalSeverity.High)
                    {
                        hasDangerSignal = true;
                    }
                    else if (finding.Severity == TelemetrySignalSeverity.Medium)
                    {
                        hasWarnSignal = true;
                    }
                }

                string graphSubLabel = string.Create(CultureInfo.InvariantCulture, $"PID {proc.ProcessId}");
                if (proc.StaticProfile is { } sp
                    && TryFormatProcessSignatureBadge(sp, out string sigLabel, out _, out bool isTrusted, out bool isSigDanger, out bool isSigWarn))
                {
                    if (isSigDanger)
                    {
                        hasDangerSignal = true;
                        if (alertSignalCount == 0)
                        {
                            alertSignalCount = 1;
                        }
                    }
                    else if (isSigWarn)
                    {
                        hasWarnSignal = true;
                        if (alertSignalCount == 0)
                        {
                            alertSignalCount = 1;
                        }
                    }

                    if (isTrusted || isSigDanger || isSigWarn)
                    {
                        string compact = string.Create(CultureInfo.InvariantCulture, $"{sigLabel} ({proc.ProcessId})");
                        graphSubLabel = compact.Length <= 20 ? compact : graphSubLabel;
                    }
                }

                int nodeSeed = proc.ProcessStartKey != 0
                    ? HashCode.Combine(proc.ProcessId, proc.ProcessStartKey)
                    : HashCode.Combine(proc.ProcessId, proc.StartedAtUtc.UtcTicks);

                nodes.Add(CreateGraphNode(
                    id: id,
                    kind: BehaviorGraphNodeKind.Process,
                    label: proc.ImageName,
                    subLabel: graphSubLabel,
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

        AppendStaticProfileMetadataFields(fields, proc.StaticProfile);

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

        IReadOnlyList<DetectionFindingDto> procFindings = GetFindingsForProcess(proc);
        List<InspectorDetailDetectionItem> detectionItems = [];
        bool hasDangerFinding = false;
        bool hasWarnFinding = false;
        for (int i = 0; i < procFindings.Count; i++)
        {
            DetectionFindingDto f = procFindings[i];
            if (f.Severity == TelemetrySignalSeverity.Info)
            {
                continue;
            }

            bool isDanger = f.Severity >= TelemetrySignalSeverity.High;
            bool isWarn = f.Severity == TelemetrySignalSeverity.Medium;
            hasDangerFinding |= isDanger;
            hasWarnFinding |= isWarn;
            string packId = ResolveCanonicalPackId(f.RuleId, f.Layer, f.PackId);
            detectionItems.Add(new InspectorDetailDetectionItem(
                Finding: f,
                Title: f.Title,
                PackLabel: FormatRulePackShortLabel(packId),
                AttckId: f.AttckIds is { Count: > 0 } ids ? ids[0] : string.Empty,
                IsDanger: isDanger,
                IsWarn: isWarn));
        }

        bool hasSigDanger = proc.StaticProfile is { } sp
            && TryFormatProcessSignatureBadge(sp, out _, out _, out _, out bool sd, out bool sw)
            && sd;
        bool hasSigWarn = !hasSigDanger
            && proc.StaticProfile is { } sp2
            && TryFormatProcessSignatureBadge(sp2, out _, out _, out _, out _, out bool sw2)
            && sw2;

        StatusIconState processIconState = (hasDangerFinding || hasSigDanger)
            ? StatusIconState.Error
            : (hasWarnFinding || hasSigWarn)
                ? StatusIconState.Warning
                : proc.IsAlive
                    ? StatusIconState.Active
                    : StatusIconState.Neutral;

        ExtractStaticProfilePresentation(
            proc.StaticProfile,
            out List<InspectorStaticAnomalyBadge> staticAnomalies,
            out List<InspectorStaticCapabilityItem> staticCapabilities);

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
            StaticAnomalies = staticAnomalies,
            StaticCapabilities = staticCapabilities,
            Detections = detectionItems,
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
        AppendStaticProfileMetadataFields(fields, artifact.StaticProfile);

        ExtractStaticProfilePresentation(
            artifact.StaticProfile,
            out List<InspectorStaticAnomalyBadge> staticAnomalies,
            out List<InspectorStaticCapabilityItem> staticCapabilities);

        var monoSb = new StringBuilder(artifact.NormalizedPath);
        string? effectiveSha = !string.IsNullOrWhiteSpace(artifact.Sha256)
            ? artifact.Sha256
            : artifact.StaticProfile?.Sha256;
        if (!string.IsNullOrWhiteSpace(effectiveSha))
        {
            monoSb.AppendLine();
            monoSb.AppendLine();
            monoSb.Append("SHA-256: ").Append(effectiveSha);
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
            StaticAnomalies = staticAnomalies,
            StaticCapabilities = staticCapabilities,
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
        string packId = ResolveCanonicalPackId(finding.RuleId, finding.Layer, finding.PackId);
        string packLabel = FormatRulePackLabel(packId);
        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColSignalSeverity, FormatSeverityLabel(finding.Severity)),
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
            HeaderIcon = FormatRulePackIcon(packId),
            IconState = finding.Severity >= TelemetrySignalSeverity.High
                ? StatusIconState.Error
                : finding.Severity == TelemetrySignalSeverity.Medium
                    ? StatusIconState.Warning
                    : StatusIconState.Neutral,
            Metadata = fields,
            DetectionRuleId = finding.RuleId,
            DetectionRuleLayer = packLabel,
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
        string packId = ResolveCanonicalPackId(driver.RuleId, driver.Layer, driver.PackId);
        string packLabel = FormatRulePackLabel(packId);
        bool isModelDriver = string.Equals(packId, DetectionSliceDriverPacks.DecisionModel, StringComparison.OrdinalIgnoreCase);
        string deltaValue = InspectorAnalysisDriverRow.FormatDriverDeltaText(driver.WeightDelta, isModelDriver);
        string resolvedTitle = isModelDriver && string.Equals(driver.RuleId, "Model.Probabilities", StringComparison.OrdinalIgnoreCase)
            ? InspectorAnalysisDriverRow.FormatLocalizedModelProbabilitySummary(driver.Title)
            : (!string.IsNullOrWhiteSpace(driver.Title) ? driver.Title : driver.RuleId);
        List<InspectorDetailField> fields =
        [
            new(Loc.Instance.InspectorColSignalSeverity, FormatSeverityLabel(driver.Severity)),
            new(Loc.Instance.InspectorAnalysisSafetyScore, deltaValue, IsMonospace: true),
        ];

        SelectedGraphNodeId = null;
        SelectedDetail = new InspectorDetailViewModel
        {
            Kind = BehaviorGraphNodeKind.Finding,
            ItemKey = $"driver:{driver.RuleId}",
            HeaderTitle = Loc.Instance.InspectorDetailFindingTitle,
            Title = resolvedTitle,
            HeaderIcon = FormatRulePackIcon(packId),
            IconState = driver.Severity >= TelemetrySignalSeverity.High
                ? StatusIconState.Error
                : driver.Severity == TelemetrySignalSeverity.Medium
                    ? StatusIconState.Warning
                    : StatusIconState.Neutral,
            Metadata = fields,
            DetectionRuleId = driver.RuleId,
            DetectionRuleLayer = packLabel,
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

    public async Task LocateGraphNodeInEventsAsync(BehaviorGraphNode node)
    {
        SelectGraphNode(node);
        await ViewSelectedDetailInTableAsync();
    }

    public async Task CopyGraphNodeDetailAsync(BehaviorGraphNode node)
    {
        ArgumentNullException.ThrowIfNull(node);

        string text = node.Payload switch
        {
            TelemetryProcessRecord proc => !string.IsNullOrWhiteSpace(proc.CommandLine)
                ? $"{proc.ImageName} (PID {proc.ProcessId})\n{proc.CommandLine}"
                : !string.IsNullOrWhiteSpace(proc.ImagePath)
                    ? $"{proc.ImageName} (PID {proc.ProcessId})\n{proc.ImagePath}"
                    : $"{proc.ImageName} (PID {proc.ProcessId})",
            TelemetryFileEvent file => $"{file.Action}: {file.Path}",
            TelemetryRegistryEvent reg => !string.IsNullOrWhiteSpace(reg.ValueName)
                ? $"{reg.Action}: {reg.KeyPath}\\{reg.ValueName}"
                : $"{reg.Action}: {reg.KeyPath}",
            TelemetryNetworkEvent net => !string.IsNullOrWhiteSpace(net.DomainName)
                ? $"{net.Protocol} {net.DomainName} ({net.RemoteEndpoint}:{net.RemotePort})"
                : $"{net.Protocol} {net.RemoteEndpoint}:{net.RemotePort}",
            _ => !string.IsNullOrWhiteSpace(node.SubLabel)
                ? $"{node.Label}\n{node.SubLabel}"
                : node.Label,
        };
        await CopyTextWithToastAsync(text, node.Label);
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

        if (key.StartsWith("finding:", StringComparison.Ordinal))
        {
            if (SelectedDetectionListRow is { } detSel && string.Equals(detSel.RowKey, key, StringComparison.Ordinal))
            {
                return detSel;
            }

            for (int i = 0; i < DetectionListRows.Count; i++)
            {
                if (string.Equals(DetectionListRows[i].RowKey, key, StringComparison.Ordinal))
                {
                    return DetectionListRows[i];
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

    [RelayCommand]
    private void OpenDrawerDetectionFinding(InspectorDetailDetectionItem? item)
    {
        if (item is null)
        {
            return;
        }

        OpenFindingDetail(item.Finding);
    }

    private static void AppendStaticProfileMetadataFields(
        List<InspectorDetailField> fields,
        TelemetryStaticProfileDto? sp)
    {
        if (sp is null)
        {
            return;
        }

        // Signature row (always truthful: publisher / unsigned / tampered / revoked / untrusted root — never "mixed trust")
        var sigAnomalies = (HostAuthenticodeAnomalies)sp.SignatureAnomalies;
        bool hasSignificantSigAnomaly = (sigAnomalies & HostAuthenticodeAnomalyMasks.SecuritySignificantMask) != 0;
        bool hasSigInfo = !string.IsNullOrWhiteSpace(sp.SignatureTrustTier)
            && !string.Equals(sp.SignatureTrustTier, "Unknown", StringComparison.OrdinalIgnoreCase);
        if (hasSigInfo || hasSignificantSigAnomaly)
        {
            if ((sigAnomalies & HostAuthenticodeAnomalies.ToctouMismatch) != 0)
            {
                fields.Add(new InspectorDetailField(
                    Loc.Instance.InspectorDetailSignatureLabel,
                    Loc.Instance.InspectorSigMemoryTampered,
                    Icon: IconKind.AlertTriangle,
                    IsDanger: true,
                    Tooltip: Loc.Instance.InspectorDetailSignatureTooltipTampered));
            }
            else if ((sigAnomalies & HostAuthenticodeAnomalyMasks.TamperMask) != 0
                || string.Equals(sp.SignatureTrustTier, "Tampered", StringComparison.OrdinalIgnoreCase))
            {
                fields.Add(new InspectorDetailField(
                    Loc.Instance.InspectorDetailSignatureLabel,
                    Loc.Instance.InspectorSigTampered,
                    Icon: IconKind.AlertTriangle,
                    IsDanger: true,
                    Tooltip: Loc.Instance.InspectorDetailSignatureTooltipTampered));
            }
            else if ((sigAnomalies & HostAuthenticodeAnomalies.RevokedCert) != 0
                || string.Equals(sp.SignatureTrustTier, "Revoked", StringComparison.OrdinalIgnoreCase))
            {
                fields.Add(new InspectorDetailField(
                    Loc.Instance.InspectorDetailSignatureLabel,
                    Loc.Instance.InspectorSigRevoked,
                    Icon: IconKind.AlertTriangle,
                    IsDanger: true,
                    Tooltip: Loc.Instance.InspectorDetailSignatureTooltipTampered));
            }
            else if ((sigAnomalies & HostAuthenticodeAnomalies.UntrustedChain) != 0
                || string.Equals(sp.SignatureTrustTier, "UntrustedRoot", StringComparison.OrdinalIgnoreCase))
            {
                fields.Add(new InspectorDetailField(
                    Loc.Instance.InspectorDetailSignatureLabel,
                    Loc.Instance.InspectorSigUntrustedRoot,
                    Icon: IconKind.AlertTriangle,
                    IsWarn: true,
                    Tooltip: Loc.Instance.InspectorDetailSignatureTooltipTampered));
            }
            else if (sp.SignatureValid)
            {
                string orgDisplay = !string.IsNullOrWhiteSpace(sp.VerifiedPublisherOrg)
                    ? sp.VerifiedPublisherOrg.Trim()
                    : Loc.Instance.InspectorSigTrusted;
                fields.Add(new InspectorDetailField(
                    Loc.Instance.InspectorDetailSignatureLabel,
                    orgDisplay,
                    Icon: IconKind.Shield,
                    IsAccent: true,
                    Tooltip: Loc.Instance.InspectorDetailSignatureTooltipVerified));
            }
            else
            {
                fields.Add(new InspectorDetailField(
                    Loc.Instance.InspectorDetailSignatureLabel,
                    Loc.Instance.InspectorSigUnsigned,
                    Icon: IconKind.Shield,
                    IsMuted: true,
                    Tooltip: Loc.Instance.InspectorDetailSignatureTooltipUnsigned));
            }
        }

        // Flat inline static attributes right below Signature (only emit non-empty real values, zero "—" placeholders).
        string? formatDisplay = FormatStaticFormatLabel(sp.FormatKind, sp.Architecture);
        if (!string.IsNullOrWhiteSpace(formatDisplay))
        {
            fields.Add(new InspectorDetailField(
                Loc.Instance.InspectorDetailStaticFormatLabel,
                formatDisplay,
                IsMonospace: true));
        }

        string? runtimeDisplay = FormatRuntimeOrInstallerLabel(sp);
        if (!string.IsNullOrWhiteSpace(runtimeDisplay))
        {
            fields.Add(new InspectorDetailField(
                Loc.Instance.InspectorDetailRuntimeLabel,
                runtimeDisplay));
        }

        if (sp.MaxEntropy > 0.01)
        {
            bool isEntropyDanger = sp.MaxEntropy >= 7.4;
            bool isEntropyWarn = !isEntropyDanger && sp.MaxEntropy >= 7.0;
            fields.Add(new InspectorDetailField(
                Loc.Instance.InspectorDetailStaticEntropyLabel,
                sp.MaxEntropy.ToString("0.00", CultureInfo.InvariantCulture),
                IsMonospace: true,
                IsDanger: isEntropyDanger,
                IsWarn: isEntropyWarn));
        }

        if (sp.ImportCount > 0)
        {
            // Guest Tag 13 bounded IAT scanner caps at 512 APIs (SourceKind == 1 == GuestHint).
            string importsDisplay = sp.SourceKind == 1 && sp.ImportCount >= 512
                ? "512+"
                : sp.ImportCount.ToString(CultureInfo.InvariantCulture);
            fields.Add(new InspectorDetailField(
                Loc.Instance.InspectorDetailStaticImportsLabel,
                importsDisplay,
                IsMonospace: true));
        }
    }

    private static string? FormatRuntimeOrInstallerLabel(TelemetryStaticProfileDto sp)
    {
        if (!string.IsNullOrWhiteSpace(sp.PackerOrRuntimeTag))
        {
            return sp.PackerOrRuntimeTag.Trim();
        }

        if (!string.IsNullOrWhiteSpace(sp.InstallerMarker)
            && !string.Equals(sp.InstallerMarker, "None", StringComparison.OrdinalIgnoreCase))
        {
            return sp.InstallerMarker switch
            {
                "Nsis" => "NSIS Installer",
                "Inno" or "InnoSetup" => "Inno Setup",
                "Wix" or "WixBurn" => "WiX Burn",
                "InstallShield" => "InstallShield",
                "DotNet" => ".NET",
                "Go" => "Go",
                "Electron" => "Electron",
                "PyInstaller" => "PyInstaller",
                "Squirrel" => "Squirrel",
                _ => sp.InstallerMarker,
            };
        }

        return null;
    }

    private static void ExtractStaticProfilePresentation(
        TelemetryStaticProfileDto? sp,
        out List<InspectorStaticAnomalyBadge> anomalies,
        out List<InspectorStaticCapabilityItem> capabilities)
    {
        anomalies = [];
        capabilities = [];

        if (sp is null)
        {
            return;
        }

        var flags = (StaticStructuralAnomalies)sp.StructuralFlags;
        if ((flags & StaticStructuralAnomalies.PackedHighEntropy) != 0)
        {
            anomalies.Add(new(Loc.Instance.InspectorStaticAnomalyPacked, IsDanger: false, IsWarn: true));
        }

        if ((flags & StaticStructuralAnomalies.RwxSection) != 0)
        {
            anomalies.Add(new(Loc.Instance.InspectorStaticAnomalyRwx, IsDanger: true, IsWarn: false));
        }

        // Only surface TLS callbacks when paired with packed/RWX/suspicious-section/sparse-import structure
        // (clean Go/C++/CRT binaries routinely contain benign TLS initializers).
        if ((flags & StaticStructuralAnomalies.TlsCallbacks) != 0
            && (flags & (StaticStructuralAnomalies.PackedHighEntropy
                | StaticStructuralAnomalies.RwxSection
                | StaticStructuralAnomalies.SuspiciousSectionName
                | StaticStructuralAnomalies.SparseImports)) != 0)
        {
            anomalies.Add(new(Loc.Instance.InspectorStaticAnomalyTls, IsDanger: false, IsWarn: true));
        }

        if ((flags & StaticStructuralAnomalies.LargeHighEntropyOverlay) != 0)
        {
            anomalies.Add(new(Loc.Instance.InspectorStaticAnomalyOverlay, IsDanger: false, IsWarn: true));
        }

        if ((flags & StaticStructuralAnomalies.Tier2DirectSyscall) != 0)
        {
            anomalies.Add(new(Loc.Instance.InspectorStaticAnomalyDirectSyscall, IsDanger: true, IsWarn: false));
        }

        if ((flags & StaticStructuralAnomalies.Tier2PebAccess) != 0)
        {
            anomalies.Add(new(Loc.Instance.InspectorStaticAnomalyPebWalk, IsDanger: true, IsWarn: false));
        }

        if ((flags & StaticStructuralAnomalies.ScriptAmsiOrEtwBypass) != 0)
        {
            anomalies.Add(new(Loc.Instance.InspectorStaticAnomalyScriptBypass, IsDanger: true, IsWarn: false));
        }

        if ((flags & StaticStructuralAnomalies.OfficeMacroPresent) != 0)
        {
            anomalies.Add(new(Loc.Instance.InspectorStaticAnomalyMacro, IsDanger: false, IsWarn: true));
        }

        if ((flags & StaticStructuralAnomalies.LnkIconMasquerade) != 0)
        {
            anomalies.Add(new(Loc.Instance.InspectorStaticAnomalyLnkMasquerade, IsDanger: true, IsWarn: false));
        }

        if (sp.IsLolBin)
        {
            anomalies.Add(new(Loc.Instance.InspectorSigLolBinTag, IsDanger: false, IsWarn: true));
        }

        if (sp.Capabilities is { Count: > 0 } caps)
        {
            int limit = Math.Min(caps.Count, 12);
            for (int i = 0; i < limit; i++)
            {
                TelemetryStaticCapabilityDto cap = caps[i];
                string attck = cap.AttckIds is { Count: > 0 } ids ? ids[0] : string.Empty;
                capabilities.Add(new InspectorStaticCapabilityItem(
                    Icon: MapCapabilityNamespaceIcon(cap.Namespace, cap.IsHighSpecificityMalicious),
                    Title: cap.Title,
                    AttckId: attck,
                    IsHighRisk: cap.IsHighSpecificityMalicious));
            }
        }
        else if (sp.CapabilityBits != 0UL)
        {
            IReadOnlyList<string> compact = StaticCapabilityProfile.FormatCompactCapabilityTags(
                (StaticCapabilityBits)sp.CapabilityBits,
                flags,
                maxTags: 8);
            for (int i = 0; i < compact.Count; i++)
            {
                string rawTag = compact[i].StartsWith("cap:", StringComparison.OrdinalIgnoreCase)
                    ? compact[i][4..]
                    : compact[i];
                string readable = rawTag.Replace('_', ' ');
                if (readable.Length > 0)
                {
                    readable = char.ToUpperInvariant(readable[0]) + readable[1..];
                }

                bool highRisk = rawTag is "direct_syscall" or "peb_walk" or "api_hash_loop"
                    or "xor_decrypt_loop" or "amsi_etw_bypass" or "process_injection"
                    or "lsass_access" or "shadow_inhibit" or "credential_access" or "keylog_hooks";
                capabilities.Add(new InspectorStaticCapabilityItem(
                    Icon: highRisk ? IconKind.AlertTriangle : IconKind.Code,
                    Title: readable,
                    AttckId: string.Empty,
                    IsHighRisk: highRisk));
            }
        }
    }

    private static string? FormatStaticFormatLabel(string? formatKind, string? architecture)
    {
        string arch = !string.IsNullOrWhiteSpace(architecture) && !architecture.Equals("unknown", StringComparison.OrdinalIgnoreCase)
            ? architecture.Trim()
            : string.Empty;
        return formatKind switch
        {
            "PeNative" => arch.ToLowerInvariant() switch
            {
                "x86" => "PE32",
                "x64" => "PE64",
                "arm64" => "PE ARM64",
                _ => "PE",
            },
            "PeDotNet" => "PE .NET",
            "PeGo" => "PE Go",
            "RawShellcode" => "Shellcode",
            "PowerShell" => "PowerShell",
            "Batch" => "Batch",
            "VbScript" => "VBScript",
            "JScript" => "JScript",
            "HtaWsf" => "HTA/WSF",
            "LnkShortcut" => "LNK",
            "MsiPackage" => "MSI",
            "OfficeDocument" => "Office",
            "PdfDocument" => "PDF",
            _ => arch.Length > 0 ? arch : null,
        };
    }

    private static IconKind MapCapabilityNamespaceIcon(string? ns, bool isHighRisk)
    {
        if (string.IsNullOrWhiteSpace(ns))
        {
            return isHighRisk ? IconKind.AlertTriangle : IconKind.Code;
        }

        if (ns.StartsWith("communication", StringComparison.OrdinalIgnoreCase)
            || ns.StartsWith("c2", StringComparison.OrdinalIgnoreCase))
        {
            return IconKind.Globe;
        }

        if (ns.StartsWith("persistence", StringComparison.OrdinalIgnoreCase)
            || ns.StartsWith("host-interaction/registry", StringComparison.OrdinalIgnoreCase))
        {
            return IconKind.Lock;
        }

        if (ns.StartsWith("anti-analysis", StringComparison.OrdinalIgnoreCase)
            || ns.StartsWith("defense-evasion", StringComparison.OrdinalIgnoreCase))
        {
            return IconKind.Shield;
        }

        if (ns.StartsWith("collection", StringComparison.OrdinalIgnoreCase)
            || ns.StartsWith("credential", StringComparison.OrdinalIgnoreCase))
        {
            return IconKind.Eye;
        }

        if (ns.StartsWith("host-interaction/process", StringComparison.OrdinalIgnoreCase)
            || ns.StartsWith("load-code", StringComparison.OrdinalIgnoreCase))
        {
            return IconKind.Cpu;
        }

        if (ns.StartsWith("host-interaction/file", StringComparison.OrdinalIgnoreCase))
        {
            return IconKind.File;
        }

        return isHighRisk ? IconKind.AlertTriangle : IconKind.Code;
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
