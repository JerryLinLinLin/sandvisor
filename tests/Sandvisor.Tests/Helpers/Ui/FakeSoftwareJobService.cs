using Sandvisor.App.Services;
using Sandvisor.Core.Models;

namespace Sandvisor.Tests.Helpers.Ui;

/// <summary>
/// Answers the software job requests of a <see cref="RecordingBackendClient"/> like the service does. The test moves
/// the job from phase to phase.
/// </summary>
internal sealed class FakeSoftwareJobService
{
    public const string FailureDetail = "下载失败，请检查网络";

    private readonly RecordingBackendClient _backend;
    private int _jobCount;

    public FakeSoftwareJobService(RecordingBackendClient backend)
    {
        _backend = backend;
        backend.CustomHandler = async (request, _) =>
        {
            // The real service never answers within the call either.
            await Task.Yield();
            return Handle(request);
        };
    }

    public TemplateSoftwareJobState? Job { get; set; }

    /// <summary>
    /// Gets or sets the error that the next changes of the running job are refused with.
    /// </summary>
    public string? ChangeError { get; set; }

    /// <summary>
    /// Gets or sets the error that new jobs are refused with.
    /// </summary>
    public string? StartError { get; set; }

    /// <summary>
    /// Gets or sets whether new templates stay in progress.
    /// </summary>
    public bool IsTemplateBuildPaused { get; set; }

    public List<StartTemplateSoftwareJobRequest> Starts { get; } = [];

    public List<ModifyTemplateSoftwareJobRequest> Changes { get; } = [];

    public static TemplateSoftwareJobState CreateJob(
        SoftwareTemplateRecord template,
        TemplateSoftwareJobPhase phase,
        TemplateSoftwareJobItemStatus first,
        TemplateSoftwareJobItemStatus second) => new(
            OperationId: "swjob-shared",
            TemplateId: template.Id,
            TemplateName: template.Name,
            Phase: phase,
            IsRunning: true,
            IsCompleted: false,
            AutoSeal: true,
            OpenRdpAfter: false,
            PendingReboot: false,
            WinGetReady: true,
            Items:
            [
                new("Mozilla.Firefox", "Firefox", TemplateSoftwareOperationKind.Install, first, IconKey: "firefox"),
                new("7zip.7zip", "7-Zip", TemplateSoftwareOperationKind.Install, second, IconKey: "7zip"),
            ]);

    public void SetPhase(TemplateSoftwareJobPhase phase, params TemplateSoftwareJobItemStatus[] statuses)
    {
        Job = Job! with
        {
            Phase = phase,
            Items =
            [
                .. Job.Items.Select((item, index) => index < statuses.Length
                    ? item with
                    {
                        Status = statuses[index],
                        Detail = statuses[index] == TemplateSoftwareJobItemStatus.Failed ? FailureDetail : null,
                    }
                    : item),
            ],
        };
    }

    /// <summary>
    /// Ends the job: the installed apps are in the template, and the template is locked if the job was to do that.
    /// </summary>
    public void Complete(params TemplateSoftwareJobItemStatus[] statuses)
    {
        bool wasStopped = Job!.Phase == TemplateSoftwareJobPhase.StoppingQueue;
        SetPhase(Job.Phase, statuses);
        int failed = Job.Items.Count(static item => item.Status == TemplateSoftwareJobItemStatus.Failed);
        int installed = Job.Items.Count(static item => item.IsInstalled);
        Job = Job with
        {
            Phase = wasStopped
                ? TemplateSoftwareJobPhase.Canceled
                : failed == 0
                    ? TemplateSoftwareJobPhase.Completed
                    : installed == 0 ? TemplateSoftwareJobPhase.Failed : TemplateSoftwareJobPhase.CompletedWithErrors,
            IsRunning = false,
            IsCompleted = true,
            AutoSealed = Job.AutoSeal,
        };
        TemplateSoftwareJobState finished = Job;
        _backend.UpdateState(state => state with
        {
            Templates =
            [
                .. state.Templates.Select(template => template.Id == finished.TemplateId
                    ? template with
                    {
                        IsSealedReadOnly = finished.AutoSealed,
                        SoftwareInventory =
                        [
                            .. (template.SoftwareInventory ?? []).Where(entry => !finished.Items.Any(item => item.WingetId == entry.WingetId)),
                            .. finished.Items.Where(static item => item.IsInstalled).Select(static item => new TemplateSoftwareEntry(
                                item.DisplayName,
                                item.WingetId,
                                "1.0.0",
                                Source: TemplateSoftwareSource.Store,
                                LaunchTarget: new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, $@"C:\Program Files\{item.WingetId}\app.exe"),
                                IsLaunchableGuiApp: true)),
                        ],
                    }
                    : template),
            ],
        });
    }

    private IpcResponse? Handle(IpcRequest request)
    {
        switch (request.Command)
        {
            case IpcCommands.GetStatus:
                return new IpcResponse(
                    request.RequestId,
                    Success: true,
                    State: _backend.CurrentState,
                    RunningSandboxes: [.. _backend.RunningSandboxes],
                    StandbyStatus: new WarmStandbyStatus(false, false, null, null, null, 0),
                    HostGpus: _backend.HostGpus,
                    TemplateSoftwareJob: Job,
                    IsHostEnvironmentReady: true,
                    IsHostOsSupported: true);

            case IpcCommands.StartTemplateSoftwareJob:
                StartTemplateSoftwareJobRequest start = request.StartTemplateSoftwareJob!;
                Starts.Add(start);
                if (StartError is not null)
                {
                    return new IpcResponse(request.RequestId, Success: false, ErrorMessage: StartError);
                }

                Job = new TemplateSoftwareJobState(
                    OperationId: $"swjob-{++_jobCount}",
                    TemplateId: start.TemplateId,
                    TemplateName: _backend.CurrentState.Templates.Single(template => template.Id == start.TemplateId).Name,
                    Phase: TemplateSoftwareJobPhase.RunningQueue,
                    IsRunning: true,
                    IsCompleted: false,
                    AutoSeal: start.AutoSeal,
                    OpenRdpAfter: start.OpenRdpAfter,
                    PendingReboot: false,
                    WinGetReady: true,
                    Items:
                    [
                        .. start.Operations.Select(static (operation, index) => new TemplateSoftwareJobItemState(
                            operation.WingetId,
                            operation.DisplayName,
                            operation.Kind,
                            index == 0 ? TemplateSoftwareJobItemStatus.Installing : TemplateSoftwareJobItemStatus.Queued,
                            IconKey: operation.IconKey)),
                    ]);
                return new IpcResponse(request.RequestId, Success: true, TemplateSoftwareJob: Job);

            case IpcCommands.ModifyTemplateSoftwareJob:
                ModifyTemplateSoftwareJobRequest change = request.ModifyTemplateSoftwareJob!;
                Changes.Add(change);
                if (ChangeError is not null)
                {
                    return new IpcResponse(request.RequestId, Success: false, ErrorMessage: ChangeError, TemplateSoftwareJob: Job);
                }

                Job = change.Action switch
                {
                    TemplateSoftwareJobActions.SetAutoSeal => Job! with { AutoSeal = change.AutoSeal!.Value },
                    TemplateSoftwareJobActions.CancelAll => Job! with
                    {
                        Phase = TemplateSoftwareJobPhase.StoppingQueue,
                        Items =
                        [
                            .. Job.Items.Select(static item => item.IsPending
                                ? item with { Status = TemplateSoftwareJobItemStatus.Canceled, DetailKey = "SoftwareJob.ItemCanceled" }
                                : item),
                        ],
                    },
                    _ => Job,
                };
                return new IpcResponse(request.RequestId, Success: true, TemplateSoftwareJob: Job);

            case IpcCommands.GetTemplateSoftwareJobProgress:
                return new IpcResponse(request.RequestId, Success: true, TemplateSoftwareJob: Job);

            case IpcCommands.GetTemplateBuildProgress when IsTemplateBuildPaused:
                return new IpcResponse(
                    request.RequestId,
                    Success: true,
                    TemplateBuildProgress: new BuildProgressInfo("op-build", "Creating", PercentComplete: 40, IsCompleted: false));

            default:
                return null;
        }
    }
}
