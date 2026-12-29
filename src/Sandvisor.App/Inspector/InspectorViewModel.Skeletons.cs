namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    private DelayedSkeletonGate _overviewSkeletonGate = null!;
    private DelayedSkeletonGate _summarySkeletonGate = null!;
    private DelayedSkeletonGate _analysisSkeletonGate = null!;
    private DelayedSkeletonGate _reportSkeletonGate = null!;
    private DelayedSkeletonGate _timelineFullSkeletonGate = null!;
    private DelayedSkeletonGate _timelineEventsSkeletonGate = null!;
    private DelayedSkeletonGate _tableSkeletonGate = null!;
    private DelayedSkeletonGate _drawerEvidenceSkeletonGate = null!;

    private void InitializeSkeletonGates()
    {
        _overviewSkeletonGate = new DelayedSkeletonGate(NotifyOverviewSkeletonChanged);
        _summarySkeletonGate = new DelayedSkeletonGate(NotifySummarySkeletonChanged);
        _analysisSkeletonGate = new DelayedSkeletonGate(NotifyAnalysisSkeletonChanged);
        _reportSkeletonGate = new DelayedSkeletonGate(NotifyReportSkeletonChanged);
        _timelineFullSkeletonGate = new DelayedSkeletonGate(NotifyTimelineSkeletonChanged);
        _timelineEventsSkeletonGate = new DelayedSkeletonGate(NotifyTimelineSkeletonChanged);
        _tableSkeletonGate = new DelayedSkeletonGate(NotifyTableSkeletonChanged);
        _drawerEvidenceSkeletonGate = new DelayedSkeletonGate(NotifyDrawerEvidenceSkeletonChanged);
    }

    internal void SetSkeletonTimingsForTesting(TimeSpan showDelay, TimeSpan minHoldDuration)
    {
        DelayedSkeletonGate[] gates =
        [
            _overviewSkeletonGate,
            _summarySkeletonGate,
            _analysisSkeletonGate,
            _reportSkeletonGate,
            _timelineFullSkeletonGate,
            _timelineEventsSkeletonGate,
            _tableSkeletonGate,
            _drawerEvidenceSkeletonGate,
        ];

        for (int i = 0; i < gates.Length; i++)
        {
            gates[i].ShowDelay = showDelay;
            gates[i].MinHoldDuration = minHoldDuration;
        }
    }

    private void ResetAllSkeletonGates()
    {
        _overviewSkeletonGate.Reset();
        _summarySkeletonGate.Reset();
        _analysisSkeletonGate.Reset();
        _reportSkeletonGate.Reset();
        _timelineFullSkeletonGate.Reset();
        _timelineEventsSkeletonGate.Reset();
        _tableSkeletonGate.Reset();
        _drawerEvidenceSkeletonGate.Reset();
    }

    private void ResetDetailSkeletonGates()
    {
        _summarySkeletonGate.Reset();
        _analysisSkeletonGate.Reset();
        _reportSkeletonGate.Reset();
        _timelineFullSkeletonGate.Reset();
        _timelineEventsSkeletonGate.Reset();
        _tableSkeletonGate.Reset();
        _drawerEvidenceSkeletonGate.Reset();
    }

    private void DisposeSkeletonGates()
    {
        _overviewSkeletonGate.Dispose();
        _summarySkeletonGate.Dispose();
        _analysisSkeletonGate.Dispose();
        _reportSkeletonGate.Dispose();
        _timelineFullSkeletonGate.Dispose();
        _timelineEventsSkeletonGate.Dispose();
        _tableSkeletonGate.Dispose();
        _drawerEvidenceSkeletonGate.Dispose();
    }

    // ---------- Overview & Empty Sandboxes ----------

    public bool IsOverviewPending => _overviewSkeletonGate.IsPending;

    public bool ShowOverviewSkeleton => IsOverviewMode && _overviewSkeletonGate.IsSkeletonVisible;

    public bool ShowEmptySandboxesState => HasNoSandboxes && !IsOverviewPending;

    // ---------- Summary / Graph ----------

    public bool IsSummaryPending => _summarySkeletonGate.IsPending;

    public bool ShowGraphSkeleton => _summarySkeletonGate.IsSkeletonVisible && HasNoGraphNodes;

    public bool ShowGraphEmptyState => HasNoGraphNodes && !IsSummaryPending;

    // ---------- Live Analysis ----------

    public bool IsAnalysisPending => IsSummaryPending || _analysisSkeletonGate.IsPending;

    public bool ShowAnalysisSkeleton => HasSelectedSandbox
        && IsMonitoringEnabled
        && !ShowAnalysisLegacyUnscored
        && (_summarySkeletonGate.IsSkeletonVisible || _analysisSkeletonGate.IsSkeletonVisible);

    // ---------- Report ----------

    public bool IsReportPending => IsSummaryPending || _reportSkeletonGate.IsPending;

    public bool ShowReportSkeleton => HasSelectedSandbox
        && (_summarySkeletonGate.IsSkeletonVisible || _reportSkeletonGate.IsSkeletonVisible);

    // ---------- Timeline ----------

    public bool IsTimelineFullPending => IsSummaryPending || _timelineFullSkeletonGate.IsPending;

    public bool ShowTimelineFullSkeleton => _summarySkeletonGate.IsSkeletonVisible || _timelineFullSkeletonGate.IsSkeletonVisible;

    public bool ShowTimelineWorkspace => !ShowTimelineFullSkeleton;

    public bool IsTimelineEventsPending => IsTimelineFullPending || _timelineEventsSkeletonGate.IsPending;

    public bool ShowTimelineEventsSkeleton => !ShowTimelineFullSkeleton && _timelineEventsSkeletonGate.IsSkeletonVisible;

    public bool ShowTimelineEventsList => HasTimelineEvents && !ShowTimelineFullSkeleton && !ShowTimelineEventsSkeleton;

    public bool ShowTimelineEmptyState => HasNoTimelineEvents && !IsTimelineEventsPending;

    // ---------- Artifacts & Events 6 Tables ----------

    public bool IsActiveTablePending => IsSummaryPending || _tableSkeletonGate.IsPending;

    public bool ShowActiveTableSkeleton => _summarySkeletonGate.IsSkeletonVisible || _tableSkeletonGate.IsSkeletonVisible;

    public bool ShowPagedProcessesList => HasPagedProcesses && !ShowActiveTableSkeleton;

    public bool ShowNoPagedProcesses => HasNoPagedProcesses && !IsActiveTablePending;

    public bool ShowPagedArtifactsList => HasPagedArtifacts && !ShowActiveTableSkeleton;

    public bool ShowNoPagedArtifacts => HasNoPagedArtifacts && !IsActiveTablePending;

    public bool ShowPagedFilesList => HasPagedFiles && !ShowActiveTableSkeleton;

    public bool ShowNoPagedFiles => HasNoPagedFiles && !IsActiveTablePending;

    public bool ShowPagedRegistryList => HasPagedRegistry && !ShowActiveTableSkeleton;

    public bool ShowNoPagedRegistry => HasNoPagedRegistry && !IsActiveTablePending;

    public bool ShowPagedNetworkList => HasPagedNetwork && !ShowActiveTableSkeleton;

    public bool ShowNoPagedNetwork => HasNoPagedNetwork && !IsActiveTablePending;

    public bool ShowPagedApiEventsList => HasPagedApiEvents && !ShowActiveTableSkeleton;

    public bool ShowNoPagedApiEvents => HasNoPagedApiEvents && !IsActiveTablePending;

    public bool ShowPagedSignalsList => HasPagedSignals && !ShowActiveTableSkeleton;

    public bool ShowNoPagedSignals => HasNoPagedSignals && !IsActiveTablePending;

    // ---------- Detail Drawer Raw Records ----------

    public bool IsDrawerEvidencePending => _drawerEvidenceSkeletonGate.IsPending;

    public bool ShowDrawerEvidenceSkeleton => _drawerEvidenceSkeletonGate.IsSkeletonVisible;

    public bool ShowDrawerEvidenceList => HasDrawerEvidenceItems && !ShowDrawerEvidenceSkeleton;

    // ---------- Notification Helpers ----------

    private void NotifyOverviewSkeletonChanged()
    {
        OnPropertyChanged(nameof(IsOverviewPending));
        OnPropertyChanged(nameof(ShowOverviewSkeleton));
        OnPropertyChanged(nameof(ShowOverviewStage));
        OnPropertyChanged(nameof(ShowEmptySandboxesState));
    }

    private void NotifySummarySkeletonChanged()
    {
        OnPropertyChanged(nameof(IsSummaryPending));
        OnPropertyChanged(nameof(ShowGraphSkeleton));
        OnPropertyChanged(nameof(ShowGraphEmptyState));
        NotifyAnalysisSkeletonChanged();
        NotifyReportSkeletonChanged();
        NotifyTimelineSkeletonChanged();
        NotifyTableSkeletonChanged();
    }

    private void NotifyAnalysisSkeletonChanged()
    {
        OnPropertyChanged(nameof(IsAnalysisPending));
        OnPropertyChanged(nameof(ShowAnalysisSkeleton));
        OnPropertyChanged(nameof(ShowAnalysisActive));
        OnPropertyChanged(nameof(ShowAnalysisWaitingData));
    }

    private void NotifyReportSkeletonChanged()
    {
        OnPropertyChanged(nameof(IsReportPending));
        OnPropertyChanged(nameof(ShowReportSkeleton));
        OnPropertyChanged(nameof(ShowReportReady));
        OnPropertyChanged(nameof(ShowReportWaitingInterim));
        OnPropertyChanged(nameof(ShowReportWaitingPersistent));
    }

    private void NotifyTimelineSkeletonChanged()
    {
        OnPropertyChanged(nameof(IsTimelineFullPending));
        OnPropertyChanged(nameof(ShowTimelineFullSkeleton));
        OnPropertyChanged(nameof(ShowTimelineWorkspace));
        OnPropertyChanged(nameof(IsTimelineEventsPending));
        OnPropertyChanged(nameof(ShowTimelineEventsSkeleton));
        OnPropertyChanged(nameof(ShowTimelineEventsList));
        OnPropertyChanged(nameof(ShowTimelineEmptyState));
    }

    private void NotifyTableSkeletonChanged()
    {
        OnPropertyChanged(nameof(IsActiveTablePending));
        OnPropertyChanged(nameof(ShowActiveTableSkeleton));
        OnPropertyChanged(nameof(ShowPagedProcessesList));
        OnPropertyChanged(nameof(ShowNoPagedProcesses));
        OnPropertyChanged(nameof(ShowPagedArtifactsList));
        OnPropertyChanged(nameof(ShowNoPagedArtifacts));
        OnPropertyChanged(nameof(ShowPagedFilesList));
        OnPropertyChanged(nameof(ShowNoPagedFiles));
        OnPropertyChanged(nameof(ShowPagedRegistryList));
        OnPropertyChanged(nameof(ShowNoPagedRegistry));
        OnPropertyChanged(nameof(ShowPagedNetworkList));
        OnPropertyChanged(nameof(ShowNoPagedNetwork));
        OnPropertyChanged(nameof(ShowPagedApiEventsList));
        OnPropertyChanged(nameof(ShowNoPagedApiEvents));
        OnPropertyChanged(nameof(ShowPagedSignalsList));
        OnPropertyChanged(nameof(ShowNoPagedSignals));
    }

    private void NotifyDrawerEvidenceSkeletonChanged()
    {
        OnPropertyChanged(nameof(IsDrawerEvidencePending));
        OnPropertyChanged(nameof(ShowDrawerEvidenceSkeleton));
        OnPropertyChanged(nameof(ShowDrawerEvidenceList));
        OnPropertyChanged(nameof(ShowDrawerEvidenceEmpty));
    }
}
