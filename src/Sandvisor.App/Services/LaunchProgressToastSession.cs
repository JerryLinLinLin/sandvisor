using Sandvisor.App.Localization;
using Sandvisor.Core.Localization;

namespace Sandvisor.App.Services;

/// <summary>
/// Shared zero-Avalonia Windows 11 native launch progress toast state machine used by both
/// <c>MainViewModel</c> (step-ratio, focus-aware foreground launches) and
/// <c>TrayDaemonHost</c> (percentage-based background context-menu launches).
/// </summary>
internal sealed class LaunchProgressToastSession : IDisposable
{
    private readonly INativeNotificationService? _notifications;
    private readonly string _tag;
    private readonly string _group;
    private readonly string _targetLabel;
    private readonly bool _hasFilesToCopy;
    private readonly bool _isTargetAlreadyRunning;
    private readonly string? _cancelOperationId;
    private readonly bool _suppressInitialWhenMainWindowFocused;
    private readonly bool _usePercentageStyle;
    private readonly Lock _sync = new();

    private int _totalSteps;
    private int _highestStepIndex;
    private uint _sequenceNumber;
    private string? _currentStepKey;
    private bool _hasShownInitialToast;
    private bool _isFinalized;

    public LaunchProgressToastSession(
        INativeNotificationService? notifications,
        string tag,
        string group,
        string targetLabel,
        bool hasFilesToCopy,
        bool isVpnNetwork,
        bool isTargetAlreadyRunning,
        string? cancelOperationId = null,
        bool suppressInitialWhenMainWindowFocused = true,
        bool usePercentageStyle = false)
    {
        _notifications = notifications;
        _tag = tag;
        _group = group;
        _targetLabel = targetLabel;
        _hasFilesToCopy = hasFilesToCopy;
        _isTargetAlreadyRunning = isTargetAlreadyRunning;
        _cancelOperationId = cancelOperationId;
        _suppressInitialWhenMainWindowFocused = suppressInitialWhenMainWindowFocused;
        _usePercentageStyle = usePercentageStyle;
        _totalSteps = isTargetAlreadyRunning && hasFilesToCopy
            ? 2
            : 2 + (hasFilesToCopy ? 1 : 0) + (isVpnNetwork ? 1 : 0);
    }

    public bool HasShownProgressToast
    {
        get
        {
            lock (_sync)
            {
                return _hasShownInitialToast;
            }
        }
    }

    public void Start()
    {
        if (_usePercentageStyle)
        {
            EmitPercentageUpdate("Home.LaunchStepPreparing", 0.25, "25%");
            return;
        }

        if (_isTargetAlreadyRunning && _hasFilesToCopy)
        {
            AdvanceToStep("Home.LaunchStepCopying", stepIndex: 1, reserveFinalStep: true);
        }
        else
        {
            AdvanceToStep("Home.LaunchStepPreparing", stepIndex: 1, reserveFinalStep: true);
        }
    }

    public void AdvanceToCopying()
    {
        if (_usePercentageStyle)
        {
            return;
        }

        int stepIndex = _isTargetAlreadyRunning ? 1 : 2;
        AdvanceToStep("Home.LaunchStepCopying", stepIndex, reserveFinalStep: true);
    }

    public void UpdateCopyProgress(double percent, string statusSummary, bool isIndeterminate)
    {
        lock (_sync)
        {
            if (_notifications is null || _isFinalized)
            {
                return;
            }

            double minFraction = _usePercentageStyle ? 0.25 : 0.20;
            double span = 0.85 - minFraction;
            double progressFraction = isIndeterminate
                ? 0.0
                : Math.Clamp(minFraction + (percent / 100.0 * span), minFraction, 0.85);
            string valueString = isIndeterminate ? string.Empty : $"{(int)Math.Round(percent)}%";
            if (_usePercentageStyle)
            {
                _currentStepKey = "Home.LaunchStepCopying";
            }

            if (!_hasShownInitialToast)
            {
                if (_suppressInitialWhenMainWindowFocused && _notifications.IsMainWindowFocused)
                {
                    return;
                }

                _hasShownInitialToast = true;
                _sequenceNumber = 1;
                _notifications.ShowProgress(
                    _tag,
                    _group,
                    AppStrings.Get("Notify.StartingTitle"),
                    _targetLabel,
                    statusSummary,
                    progressFraction,
                    valueString,
                    isIndeterminate: isIndeterminate,
                    cancelActionLabel: !string.IsNullOrWhiteSpace(_cancelOperationId)
                        ? SandvisorLocalizer.Get("Common.Cancel")
                        : null,
                    cancelOperationId: _cancelOperationId);
            }
            else
            {
                _sequenceNumber++;
                _notifications.UpdateProgress(
                    _tag,
                    _group,
                    _sequenceNumber,
                    statusSummary,
                    progressFraction,
                    valueString,
                    isIndeterminate: isIndeterminate);
            }
        }
    }

    public void AdvanceToConfiguringVpn()
    {
        if (_usePercentageStyle)
        {
            EmitPercentageUpdate("Home.LaunchStepVpn", 0.85, "85%");
            return;
        }

        int stepIndex = 2 + (_hasFilesToCopy ? 1 : 0);
        AdvanceToStep("Home.LaunchStepVpn", stepIndex, reserveFinalStep: true);
    }

    public void AdvanceToLaunching()
    {
        if (_usePercentageStyle)
        {
            EmitPercentageUpdate("Home.LaunchStepLaunching", 0.90, "90%");
            return;
        }

        lock (_sync)
        {
            AdvanceToStepLocked("Home.LaunchStepLaunching", _totalSteps, reserveFinalStep: false);
        }
    }

    public void Complete(string sandboxIdToOpen, string? warningMessage)
    {
        lock (_sync)
        {
            if (_notifications is null || _isFinalized)
            {
                return;
            }

            _isFinalized = true;
            if (!string.IsNullOrWhiteSpace(warningMessage))
            {
                string title = _usePercentageStyle
                    ? AppStrings.Get("Network.VpnWarningTitle")
                    : AppStrings.Get("Notify.StartedTitle");
                string body = _usePercentageStyle
                    ? warningMessage
                    : $"{_targetLabel} — {warningMessage}";

                _notifications.Show(
                    title,
                    body,
                    NativeNotificationSeverity.Warning,
                    sandboxIdToOpen: sandboxIdToOpen,
                    tag: _tag,
                    group: _group);
            }
            else
            {
                _notifications.Show(
                    AppStrings.Get("Notify.StartedTitle"),
                    _targetLabel,
                    NativeNotificationSeverity.Info,
                    sandboxIdToOpen: sandboxIdToOpen,
                    tag: _tag,
                    group: _group);
            }
        }
    }

    public void ShowCanceled(string canceledMessage)
    {
        lock (_sync)
        {
            if (_notifications is null || _isFinalized)
            {
                return;
            }

            _isFinalized = true;
            _notifications.Show(
                AppStrings.Get("Notify.StartingTitle"),
                canceledMessage,
                NativeNotificationSeverity.Info,
                tag: _tag,
                group: _group);
        }
    }

    public void Fail(string errorMessage, string? sandboxIdToOpen = null)
    {
        lock (_sync)
        {
            if (_notifications is null || _isFinalized)
            {
                return;
            }

            _isFinalized = true;
            _notifications.Show(
                AppStrings.Get("Notify.FailedTitle"),
                errorMessage,
                NativeNotificationSeverity.Error,
                sandboxIdToOpen: sandboxIdToOpen,
                tag: _tag,
                group: _group);
        }
    }

    public void Cancel()
    {
        lock (_sync)
        {
            if (_notifications is null || _isFinalized)
            {
                return;
            }

            _isFinalized = true;
            if (_hasShownInitialToast)
            {
                _notifications.Remove(_tag, _group);
            }
        }
    }

    public void Dispose()
    {
        Cancel();
    }

    private void EmitPercentageUpdate(string stepKey, double progressFraction, string valueString)
    {
        lock (_sync)
        {
            if (_notifications is null || _isFinalized)
            {
                return;
            }

            if (string.Equals(_currentStepKey, stepKey, StringComparison.Ordinal))
            {
                return;
            }

            _currentStepKey = stepKey;
            string statusText = AppStrings.Get(stepKey);

            if (!_hasShownInitialToast)
            {
                if (_suppressInitialWhenMainWindowFocused && _notifications.IsMainWindowFocused)
                {
                    return;
                }

                _hasShownInitialToast = true;
                _sequenceNumber = 1;
                _notifications.ShowProgress(
                    _tag,
                    _group,
                    AppStrings.Get("Notify.StartingTitle"),
                    _targetLabel,
                    statusText,
                    progressFraction,
                    valueString,
                    cancelActionLabel: !string.IsNullOrWhiteSpace(_cancelOperationId)
                        ? SandvisorLocalizer.Get("Common.Cancel")
                        : null,
                    cancelOperationId: _cancelOperationId);
            }
            else
            {
                _sequenceNumber++;
                _notifications.UpdateProgress(
                    _tag,
                    _group,
                    _sequenceNumber,
                    statusText,
                    progressFraction,
                    valueString,
                    isIndeterminate: false);
            }
        }
    }

    private void AdvanceToStep(string stepKey, int stepIndex, bool reserveFinalStep)
    {
        lock (_sync)
        {
            AdvanceToStepLocked(stepKey, stepIndex, reserveFinalStep);
        }
    }

    private void AdvanceToStepLocked(string stepKey, int stepIndex, bool reserveFinalStep)
    {
        if (_notifications is null || _isFinalized)
        {
            return;
        }

        if (string.Equals(_currentStepKey, stepKey, StringComparison.Ordinal))
        {
            return;
        }

        if (reserveFinalStep && stepIndex <= _highestStepIndex)
        {
            return;
        }

        int minimumTotal = reserveFinalStep ? stepIndex + 1 : stepIndex;
        if (_totalSteps < minimumTotal)
        {
            _totalSteps = minimumTotal;
        }

        if (stepIndex > _highestStepIndex)
        {
            _highestStepIndex = stepIndex;
        }

        _currentStepKey = stepKey;

        double progressValue = ComputeProgressFraction(stepIndex, _totalSteps);
        string valueString = $"{stepIndex}/{_totalSteps}";
        string statusText = AppStrings.Get(stepKey);

        if (!_hasShownInitialToast)
        {
            if (_suppressInitialWhenMainWindowFocused && _notifications.IsMainWindowFocused)
            {
                return;
            }

            _hasShownInitialToast = true;
            _sequenceNumber = 1;
            _notifications.ShowProgress(
                _tag,
                _group,
                AppStrings.Get("Notify.StartingTitle"),
                _targetLabel,
                statusText,
                progressValue,
                valueString,
                cancelActionLabel: !string.IsNullOrWhiteSpace(_cancelOperationId)
                    ? SandvisorLocalizer.Get("Common.Cancel")
                    : null,
                cancelOperationId: _cancelOperationId);
        }
        else
        {
            _sequenceNumber++;
            _notifications.UpdateProgress(
                _tag,
                _group,
                _sequenceNumber,
                statusText,
                progressValue,
                valueString);
        }
    }

    private static double ComputeProgressFraction(int stepIndex, int totalSteps)
    {
        if (totalSteps <= 1 || stepIndex >= totalSteps)
        {
            return 0.85;
        }

        return totalSteps switch
        {
            2 => 0.30,
            3 => stepIndex == 1 ? 0.20 : 0.55,
            4 => stepIndex switch
            {
                1 => 0.15,
                2 => 0.40,
                _ => 0.65,
            },
            _ => Math.Clamp((double)stepIndex / (totalSteps + 0.5), 0.15, 0.85),
        };
    }
}
