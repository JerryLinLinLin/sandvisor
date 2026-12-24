using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.Services;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Com;
using Windows.Win32.UI.Accessibility;
using Windows.Win32.UI.WindowsAndMessaging;

namespace Sandvisor.GuestAgent.Gui;

internal sealed record GuiUacWorkerOptions(
    string PipeName,
    int ParentProcessId = 0);

internal sealed record UacButtonCandidate(
    string? AutomationId,
    string? Name,
    int ControlId,
    bool Enabled,
    GuiRect Rect,
    nint ElementPtr);

internal sealed record UacClassificationResult(
    string PromptKind,
    string? Title,
    string? Message,
    string? ProgramName,
    string? Publisher,
    UacButtonCandidate? ApproveButton,
    UacButtonCandidate? DenyButton,
    bool CanApprove,
    bool CanDeny,
    bool RequiresCredentials);

/// <summary>
/// Short-lived, one-shot Session N worker (<c>--gui-uac</c>) launched by Session 0 with a
/// privilege-stripped <c>SYSTEM + TokenUIAccess=1</c> token strictly for explicit, verified
/// <c>consent.exe</c> UAC inspection and consent approval/denial. Never lingers across calls.
/// </summary>
internal static class GuestGuiUacWorkerHost
{
    private const int PipeConnectTimeoutMs = 5000;
    private const int HardSelfTimeoutMs = 12000;
    private const int UiaWalkMaxDepth = 10;
    private const int UiaWalkMaxNodes = 160;
    private const int UiaWalkBudgetMs = 2500;
    private const uint UiaConnectionTimeoutMs = 1500u;
    private const uint UiaTransactionTimeoutMs = 3000u;
    private const int DismissPollTimeoutMs = 1500;
    private const int DismissPollIntervalMs = 50;
    private const int MaxFieldChars = 256;
    private const int MaxMessageChars = 512;
    private const int TokenUserClass = 1;
    private const int IdOk = 1;
    private const int IdCancel = 2;
    private const int IdYes = 6;
    private const int IdNo = 7;
    private const int RpcEChangedMode = unchecked((int)0x80010106);
    private const string LocalSystemSid = "S-1-5-18";
    private const string CredentialDialogClassName = "Credential Dialog Xaml Host";
    private const string ClassicDialogClassName = "#32770";
    private const string DefaultDesktopName = "Default";
    private const string WinlogonDesktopName = "Winlogon";

    private static readonly HashSet<string> s_approveAutomationIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "YesButton",
        "CommandButton_6",
        "6",
    };

    private static readonly HashSet<string> s_okAutomationIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "OkButton",
        "CommandButton_1",
        "1",
    };

    private static readonly HashSet<string> s_primaryDenyAutomationIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "NoButton",
        "CommandButton_7",
        "7",
    };

    private static readonly HashSet<string> s_secondaryDenyAutomationIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "CancelButton",
        "CommandButton_2",
        "2",
    };

    private static readonly HashSet<string> s_fallbackDenyAutomationIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "CloseButton",
        "Close",
    };

    private static readonly HashSet<string> s_titleAutomationIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "UACTitle",
        "WindowTitle",
        "Title",
        "TitleText",
        "MainInstruction",
        "HeaderText",
    };

    private static readonly HashSet<string> s_programAutomationIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "ProgramName",
        "AppName",
        "TargetName",
        "ApplicationName",
    };

    private static readonly HashSet<string> s_publisherAutomationIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "PublisherNameLine",
        "Publisher",
        "PublisherName",
        "VerifiedPublisher",
    };

    // Positive Windows 11 CredUX.RegularPromptUserControl markers (verified in Windows.UI.Cred.pri XBF #4).
    private static readonly HashSet<string> s_consentMarkerExactIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "UACTitle",
        "ProgramName",
        "PublisherNameLine",
        "ProgramOriginLine",
        "ShowHideDetails",
        "UACSettingLink",
    };

    // Credential / biometric / smartcard / picker markers from RequestCredentialUserControl,
    // BioFeedbackUserControl, and PickerScreenUserControl in Windows.UI.Cred.pri.
    private static readonly HashSet<string> s_credentialMarkerExactIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "CredentialFieldsList",
        "PrimaryCredentials",
        "SecondaryCredentials",
        "CredentialRegionElement",
        "AuthenticationOptionsLink",
        "MoreOptionsButton",
        "SignInOptionslink",
        "PickerScreenControlElement",
    };

    private static readonly string[] s_credentialMarkerPrefixes =
    [
        "EditField",
        "PasswordField",
        "CredentialsList",
        "BioFeedback",
        "ChooseAnotherOption",
        "SaveCredCheckBox",
    ];

    internal static bool IsConsentMarkerAutomationId(string? automationId)
    {
        if (string.IsNullOrWhiteSpace(automationId))
        {
            return false;
        }

        string trimmed = automationId.Trim();
        return s_consentMarkerExactIds.Contains(trimmed)
            || trimmed.StartsWith("UACTrustBand", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsCredentialMarkerAutomationId(string? automationId)
    {
        if (string.IsNullOrWhiteSpace(automationId))
        {
            return false;
        }

        string trimmed = automationId.Trim();
        if (s_credentialMarkerExactIds.Contains(trimmed))
        {
            return true;
        }

        for (int i = 0; i < s_credentialMarkerPrefixes.Length; i++)
        {
            if (trimmed.StartsWith(s_credentialMarkerPrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static async Task<int> RunAsync(
        GuiUacWorkerOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        // Must be the very first Win32 call before any desktop/window/COM API locks DPI unawareness.
        _ = GuestGuiWindowManager.EnsurePerMonitorV2DpiAwareness();

        if (string.IsNullOrWhiteSpace(options.PipeName))
        {
            return 2;
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        linkedCts.CancelAfter(HardSelfTimeoutMs);
        Task? parentWatcherTask = StartParentWatcherIfConfigured(options.ParentProcessId, linkedCts);

        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".",
                options.PipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);

            await pipe.ConnectAsync(PipeConnectTimeoutMs, linkedCts.Token).ConfigureAwait(false);

            GuiHelperRequest? request = await IpcFraming.ReceiveAsync(
                pipe,
                GuiHelperJsonContext.Default.GuiHelperRequest,
                linkedCts.Token).ConfigureAwait(false);

            if (request is null)
            {
                return 1;
            }

            GuiHelperResponse response = ExecuteUacRequest(request, linkedCts.Token);

            await IpcFraming.SendAsync(
                pipe,
                response,
                GuiHelperJsonContext.Default.GuiHelperResponse,
                linkedCts.Token).ConfigureAwait(false);

            return response.Success ? 0 : 1;
        }
        catch (OperationCanceledException)
        {
            return 1;
        }
        catch (TimeoutException)
        {
            return 1;
        }
        catch (IOException)
        {
            return 1;
        }
        finally
        {
            await linkedCts.CancelAsync().ConfigureAwait(false);
            if (parentWatcherTask is not null)
            {
                try
                {
                    await parentWatcherTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
                catch (Win32Exception)
                {
                }
            }
        }
    }

    /// <summary>
    /// Discovers processes in <paramref name="sessionId"/> that strictly match canonical
    /// <c>%SystemRoot%\System32\consent.exe</c> running as <c>NT AUTHORITY\SYSTEM</c> (<c>S-1-5-18</c>).
    /// Pre-filters by snapshot exe name so the common no-UAC case performs zero handle opens.
    /// </summary>
    internal static unsafe IReadOnlyList<int> FindVerifiedConsentPidsInSession(uint sessionId)
    {
        string expectedConsentPath = Path.Combine(Environment.SystemDirectory, "consent.exe");
        var verifiedPids = new List<int>();

        using SafeKernelHandle snapshot = GuestSystemNative.CreateToolhelp32Snapshot(
            GuestSystemNative.Th32csSnapProcess,
            0u);
        if (snapshot.IsInvalid)
        {
            return verifiedPids;
        }

        GuestSystemNative.ProcessEntry32W entry = default;
        entry.DwSize = (uint)sizeof(GuestSystemNative.ProcessEntry32W);
        if (!GuestSystemNative.Process32FirstW(snapshot, ref entry))
        {
            return verifiedPids;
        }

        do
        {
            ReadOnlySpan<char> exeSpan = MemoryMarshal.CreateReadOnlySpanFromNullTerminated(entry.SzExeFile);
            if (!exeSpan.Equals("consent.exe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            uint pid = entry.Th32ProcessId;
            if (pid == 0
                || !GuestSystemNative.ProcessIdToSessionId(pid, out uint procSessionId)
                || procSessionId != sessionId)
            {
                continue;
            }

            if (IsVerifiedSystemConsentProcess(pid, expectedConsentPath))
            {
                verifiedPids.Add(checked((int)pid));
            }
        }
        while (GuestSystemNative.Process32NextW(snapshot, ref entry));

        return verifiedPids;
    }

    internal static unsafe bool IsVerifiedSystemConsentProcess(uint pid, string expectedConsentPath)
    {
        using SafeKernelHandle procHandle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            pid);
        if (procHandle.IsInvalid)
        {
            return false;
        }

        char* imageBuf = stackalloc char[512];
        uint imageLen = 512;
        if (!GuestSystemNative.QueryFullProcessImageNameW(procHandle, 0u, imageBuf, ref imageLen) || imageLen == 0)
        {
            return false;
        }

        string imagePath = new(imageBuf, 0, (int)imageLen);
        if (!string.Equals(imagePath, expectedConsentPath, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!GuestSystemNative.OpenProcessToken(procHandle, GuestSystemNative.TokenQuery, out SafeKernelHandle tokenHandle)
            || tokenHandle.IsInvalid)
        {
            tokenHandle.Dispose();
            return false;
        }

        using (tokenHandle)
        {
            string? userSid = TryExtractTokenUserSid(tokenHandle);
            return string.Equals(userSid, LocalSystemSid, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// Classifies a parsed UAC dialog strictly from locale-independent Windows 11 <c>CredUX.Frame</c>
    /// / classic <c>#32770</c> identifiers and credential/biometric control presence.
    /// In Windows 11 <c>Windows.UI.Cred.pri</c> (<c>CredUX.Frame</c> + <c>RegularPromptUserControl</c>),
    /// UAC Yes/No consent prompts expose <c>OkButton</c> + <c>CancelButton</c> paired with positive
    /// consent markers (<c>UACTitle</c>, <c>ProgramName</c>, <c>PublisherNameLine</c>, etc.) and zero
    /// credential/biometric/picker controls; <c>OkButton</c> is ONLY approved when those positive
    /// consent markers are present and no credential controls exist.
    /// </summary>
    internal static UacClassificationResult ClassifyUacDialog(
        string? windowTitle,
        IReadOnlyList<(string? AutomationId, string? Text)> textNodes,
        IReadOnlyList<UacButtonCandidate> buttons,
        bool hasCredentialInput,
        bool hasConsentMarker = false)
    {
        UacButtonCandidate? explicitApproveButton = null;
        UacButtonCandidate? okButton = null;
        UacButtonCandidate? primaryDeny = null;
        UacButtonCandidate? secondaryDeny = null;
        UacButtonCandidate? fallbackDeny = null;

        for (int i = 0; i < buttons.Count; i++)
        {
            UacButtonCandidate btn = buttons[i];
            if (!btn.Enabled)
            {
                continue;
            }

            string autoId = btn.AutomationId?.Trim() ?? string.Empty;
            if (explicitApproveButton is null && (s_approveAutomationIds.Contains(autoId) || btn.ControlId == IdYes))
            {
                explicitApproveButton = btn;
                continue;
            }

            if (okButton is null && (s_okAutomationIds.Contains(autoId) || btn.ControlId == IdOk))
            {
                okButton = btn;
                continue;
            }

            if (primaryDeny is null && (s_primaryDenyAutomationIds.Contains(autoId) || btn.ControlId == IdNo))
            {
                primaryDeny = btn;
                continue;
            }

            if (secondaryDeny is null && (s_secondaryDenyAutomationIds.Contains(autoId) || btn.ControlId == IdCancel))
            {
                secondaryDeny = btn;
                continue;
            }

            if (fallbackDeny is null && s_fallbackDenyAutomationIds.Contains(autoId))
            {
                fallbackDeny = btn;
            }
        }

        string? title = SanitizeField(windowTitle, MaxFieldChars);
        string? programName = null;
        string? publisher = null;
        var messageLines = new List<string>();
        var seenLines = new HashSet<string>(StringComparer.Ordinal);
        bool detectedConsentMarker = hasConsentMarker;
        bool detectedCredentialMarker = hasCredentialInput;

        for (int i = 0; i < textNodes.Count; i++)
        {
            string autoId = textNodes[i].AutomationId?.Trim() ?? string.Empty;
            if (IsConsentMarkerAutomationId(autoId))
            {
                detectedConsentMarker = true;
            }

            if (IsCredentialMarkerAutomationId(autoId))
            {
                detectedCredentialMarker = true;
            }

            string? text = SanitizeField(textNodes[i].Text, MaxFieldChars);
            if (string.IsNullOrEmpty(text))
            {
                continue;
            }

            if ((string.IsNullOrEmpty(title) || autoId.Equals("UACTitle", StringComparison.OrdinalIgnoreCase))
                && s_titleAutomationIds.Contains(autoId))
            {
                title = text;
            }

            if (programName is null && s_programAutomationIds.Contains(autoId))
            {
                programName = text;
            }

            if (publisher is null && s_publisherAutomationIds.Contains(autoId))
            {
                publisher = text;
            }

            if (seenLines.Add(text))
            {
                messageLines.Add(text);
            }
        }

        UacButtonCandidate? denyButton = primaryDeny ?? secondaryDeny ?? fallbackDeny;
        UacButtonCandidate? effectiveApproveButton = explicitApproveButton
            ?? (detectedConsentMarker && !detectedCredentialMarker && secondaryDeny is not null
                ? okButton
                : null);

        bool canApprove = effectiveApproveButton is not null && denyButton is not null && !detectedCredentialMarker;
        bool canDeny = denyButton is not null;

        bool requiresCredentials = detectedCredentialMarker
            || (!canApprove && okButton is not null && denyButton is not null);

        string promptKind = requiresCredentials
            ? GuiUacPromptKinds.Credentials
            : canApprove
                ? GuiUacPromptKinds.Consent
                : GuiUacPromptKinds.Unknown;

        string? message = messageLines.Count > 0
            ? SanitizeField(string.Join(" | ", messageLines), MaxMessageChars)
            : null;

        return new UacClassificationResult(
            PromptKind: promptKind,
            Title: title,
            Message: message,
            ProgramName: programName,
            Publisher: publisher,
            ApproveButton: canApprove ? effectiveApproveButton : null,
            DenyButton: denyButton,
            CanApprove: canApprove,
            CanDeny: canDeny,
            RequiresCredentials: requiresCredentials);
    }

    private static GuiHelperResponse ExecuteUacRequest(
        GuiHelperRequest helperRequest,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        GuiCommandRequest cmd = helperRequest.Command;
        string operation = cmd.UacOperation?.Trim().ToLowerInvariant() ?? string.Empty;
        if (operation is not (GuiUacOperations.Status or GuiUacOperations.Approve or GuiUacOperations.Deny))
        {
            return new GuiHelperResponse(
                helperRequest.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "UacOperation must be 'status', 'approve', or 'deny'.");
        }

        string expectedDesktop = string.IsNullOrWhiteSpace(helperRequest.ExpectedDesktopName)
            ? DefaultDesktopName
            : helperRequest.ExpectedDesktopName.Trim();

        _ = GuestGuiWindowManager.CheckInputDesktopIsDefault(out string activeDesktopName);
        if (activeDesktopName.Equals(WinlogonDesktopName, StringComparison.OrdinalIgnoreCase)
            && !expectedDesktop.Equals(WinlogonDesktopName, StringComparison.OrdinalIgnoreCase))
        {
            // Signal Session 0 to respawn --gui-uac natively on winsta0\Winlogon so COM/UIAutomationCore
            // and all worker threads attach to Winlogon without SetThreadDesktop/STA conflicts.
            return new GuiHelperResponse(
                helperRequest.RequestId,
                Success: false,
                DesktopMismatchWinlogon: true);
        }

        if (!activeDesktopName.Equals(expectedDesktop, StringComparison.OrdinalIgnoreCase))
        {
            if (expectedDesktop.Equals(WinlogonDesktopName, StringComparison.OrdinalIgnoreCase)
                && activeDesktopName.Equals(DefaultDesktopName, StringComparison.OrdinalIgnoreCase))
            {
                // The UAC prompt dismissed back to the unlocked Default desktop before the Winlogon retry ran.
                if (operation == GuiUacOperations.Status)
                {
                    return BuildSuccessResponse(
                        helperRequest,
                        activeDesktopName,
                        new GuiUacPromptInfo(Active: false, DesktopName: activeDesktopName),
                        usedMethod: null,
                        warnings: null,
                        sw);
                }

                return new GuiHelperResponse(
                    helperRequest.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.NotFound,
                    ErrorMessage: "No active UAC prompt window was found in the sandbox.");
            }

            return new GuiHelperResponse(
                helperRequest.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.DesktopLocked,
                ErrorMessage: $"Interactive input desktop is '{activeDesktopName}' (lock screen or screensaver). "
                    + "Unlock the sandbox desktop before inspecting or responding to UAC prompts.");
        }

        uint sessionId = helperRequest.SessionId > 0
            ? (uint)helperRequest.SessionId
            : (uint)Process.GetCurrentProcess().SessionId;

        GuiHelperResponse? staResponse = null;
        Exception? staException = null;

        var staThread = new Thread(() =>
        {
            try
            {
                staResponse = ExecuteOnStaThread(
                    helperRequest,
                    operation,
                    sessionId,
                    activeDesktopName,
                    sw,
                    cancellationToken);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                staException = ex;
            }
        })
        {
            IsBackground = true,
            Name = "GuestGuiUacSta",
        };
        staThread.SetApartmentState(ApartmentState.STA);
        staThread.Start();

        bool joined = staThread.Join(TimeSpan.FromSeconds(10));
        if (!joined)
        {
            return new GuiHelperResponse(
                helperRequest.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.Timeout,
                ErrorMessage: "UAC automation worker timed out inspecting or responding to the UAC prompt.");
        }

        if (staException is not null)
        {
            return new GuiHelperResponse(
                helperRequest.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InternalError,
                ErrorMessage: staException.Message);
        }

        return staResponse ?? new GuiHelperResponse(
            helperRequest.RequestId,
            Success: false,
            ErrorCode: IpcErrorCodes.InternalError,
            ErrorMessage: "UAC automation worker exited without producing a result.");
    }

    private static unsafe GuiHelperResponse ExecuteOnStaThread(
        GuiHelperRequest helperRequest,
        string operation,
        uint sessionId,
        string activeDesktopName,
        Stopwatch sw,
        CancellationToken cancellationToken)
    {
        GuiCommandRequest cmd = helperRequest.Command;
        IReadOnlyList<int> verifiedPidsList = FindVerifiedConsentPidsInSession(sessionId);
        var verifiedPids = new HashSet<int>(verifiedPidsList);

        List<ConsentWindowCandidate> windows = verifiedPids.Count > 0
            ? EnumerateVerifiedConsentWindows(verifiedPids)
            : [];

        if (windows.Count == 0)
        {
            if (operation == GuiUacOperations.Status)
            {
                return BuildSuccessResponse(
                    helperRequest,
                    activeDesktopName,
                    new GuiUacPromptInfo(Active: false, DesktopName: activeDesktopName),
                    usedMethod: null,
                    warnings: null,
                    sw);
            }

            return new GuiHelperResponse(
                helperRequest.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.NotFound,
                ErrorMessage: "No active UAC prompt window was found in the sandbox.");
        }

        ConsentWindowCandidate? selected = null;
        if (cmd.Hwnd is long requestedHwnd && requestedHwnd != 0)
        {
            for (int i = 0; i < windows.Count; i++)
            {
                if (windows[i].Hwnd.ToInt64() == requestedHwnd)
                {
                    selected = windows[i];
                    break;
                }
            }

            if (selected is null)
            {
                return new GuiHelperResponse(
                    helperRequest.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.Conflict,
                    ErrorMessage: string.Create(
                        CultureInfo.InvariantCulture,
                        $"Window handle 0x{requestedHwnd:X} does not match any active verified UAC prompt. Re-run 'sandvisor gui uac status' first."));
            }
        }
        else
        {
            selected = windows[0];
        }

        bool comInitHere = false;
        HRESULT coHr = PInvoke.CoInitializeEx(null, COINIT.COINIT_APARTMENTTHREADED);
        if (coHr.Succeeded)
        {
            comInitHere = true;
        }
        else if (coHr.Value != RpcEChangedMode)
        {
            Marshal.ThrowExceptionForHR(coHr.Value);
        }

        IUIAutomation2* uia2 = null;
        IUIAutomationTreeWalker* walker = null;
        IUIAutomationCacheRequest* cacheRequest = null;
        var ownedElements = new List<nint>();

        try
        {
            Guid clsid = typeof(CUIAutomation8).GUID;
            Guid iid = IUIAutomation2.IID_Guid;
            void* pUia = null;
            HRESULT hr = PInvoke.CoCreateInstance(&clsid, null, CLSCTX.CLSCTX_INPROC_SERVER, &iid, &pUia);
            if (hr.Succeeded && pUia is not null)
            {
                uia2 = (IUIAutomation2*)pUia;
                try
                {
                    uia2->ConnectionTimeout = UiaConnectionTimeoutMs;
                    uia2->TransactionTimeout = UiaTransactionTimeoutMs;
                }
                catch (COMException)
                {
                }

                walker = uia2->ControlViewWalker;
                cacheRequest = CreateUacCacheRequest(uia2);
            }

            UacClassificationResult classified = InspectConsentWindow(
                selected.Hwnd,
                selected.Title,
                uia2,
                walker,
                cacheRequest,
                ownedElements,
                cancellationToken);

            if (operation == GuiUacOperations.Status)
            {
                return BuildSuccessResponse(
                    helperRequest,
                    activeDesktopName,
                    BuildPromptInfo(selected, activeDesktopName, classified, dismissed: null),
                    usedMethod: "uia",
                    warnings: null,
                    sw);
            }

            if (operation == GuiUacOperations.Approve)
            {
                if (classified.RequiresCredentials)
                {
                    return new GuiHelperResponse(
                        helperRequest.RequestId,
                        Success: false,
                        ErrorCode: IpcErrorCodes.PreconditionFailed,
                        ErrorMessage: "Active UAC prompt requires credential entry and cannot be approved automatically.");
                }

                if (!classified.CanApprove || classified.ApproveButton is null)
                {
                    return new GuiHelperResponse(
                        helperRequest.RequestId,
                        Success: false,
                        ErrorCode: IpcErrorCodes.PreconditionFailed,
                        ErrorMessage: "Active UAC prompt does not expose a verified Yes/Approve consent button.");
                }

                (bool dismissed, string usedMethod, string? errCode, string? errMsg) = ExecuteConsentButtonAction(
                    selected.Hwnd,
                    selected.Pid,
                    classified.ApproveButton,
                    allowEscapeFallback: false,
                    cancellationToken);

                if (errCode is not null)
                {
                    return new GuiHelperResponse(
                        helperRequest.RequestId,
                        Success: false,
                        ErrorCode: errCode,
                        ErrorMessage: errMsg);
                }

                IReadOnlyList<string>? warnings = dismissed
                    ? null
                    : ["UAC prompt window remained open after approve action; run 'sandvisor gui uac status' to verify its current state."];

                return BuildSuccessResponse(
                    helperRequest,
                    activeDesktopName,
                    BuildPromptInfo(selected, activeDesktopName, classified, dismissed),
                    usedMethod,
                    warnings,
                    sw);
            }

            // Deny operation.
            (bool denyDismissed, string denyUsedMethod, string? denyErrCode, string? denyErrMsg) = ExecuteConsentButtonAction(
                selected.Hwnd,
                selected.Pid,
                classified.DenyButton,
                allowEscapeFallback: true,
                cancellationToken);

            if (denyErrCode is not null)
            {
                return new GuiHelperResponse(
                    helperRequest.RequestId,
                    Success: false,
                    ErrorCode: denyErrCode,
                    ErrorMessage: denyErrMsg);
            }

            IReadOnlyList<string>? denyWarnings = denyDismissed
                ? null
                : ["UAC prompt window remained open after deny action; run 'sandvisor gui uac status' to verify its current state."];

            return BuildSuccessResponse(
                helperRequest,
                activeDesktopName,
                BuildPromptInfo(selected, activeDesktopName, classified, denyDismissed),
                denyUsedMethod,
                denyWarnings,
                sw);
        }
        finally
        {
            for (int i = 0; i < ownedElements.Count; i++)
            {
                if (ownedElements[i] != nint.Zero)
                {
                    ((IUIAutomationElement*)ownedElements[i])->Release();
                }
            }

            if (cacheRequest is not null)
            {
                cacheRequest->Release();
            }

            if (walker is not null)
            {
                walker->Release();
            }

            if (uia2 is not null)
            {
                uia2->Release();
            }

            if (comInitHere)
            {
                PInvoke.CoUninitialize();
            }
        }
    }

    private static unsafe (bool Dismissed, string UsedMethod, string? ErrorCode, string? ErrorMessage) ExecuteConsentButtonAction(
        nint consentHwnd,
        int expectedPid,
        UacButtonCandidate? button,
        bool allowEscapeFallback,
        CancellationToken cancellationToken)
    {
        if (!IsVerifiedConsentWindowStillOpen(consentHwnd, expectedPid))
        {
            return (true, "already-closed", null, null);
        }

        if (button is not null && button.ElementPtr != nint.Zero)
        {
            var element = (IUIAutomationElement*)button.ElementPtr;
            if (TryInvokePattern(element))
            {
                if (WaitForWindowDismissed(consentHwnd, expectedPid, cancellationToken))
                {
                    return (true, "uia-invoke", null, null);
                }

                // Re-verify the exact same consent.exe HWND is still open before any click fallback,
                // preventing click-through onto an underlying window if dismissal completed asynchronously.
                if (!IsVerifiedConsentWindowStillOpen(consentHwnd, expectedPid))
                {
                    return (true, "uia-invoke", null, null);
                }
            }

            if (GuestGuiWindowManager.TryBringWindowToForeground(consentHwnd))
            {
                Thread.Sleep(25);
                if (!IsVerifiedConsentWindowStillOpen(consentHwnd, expectedPid))
                {
                    return (true, "already-closed", null, null);
                }

                if ((nint)PInvoke.GetForegroundWindow().Value == consentHwnd)
                {
                    if (TryGetLiveButtonCenter(element, consentHwnd, expectedPid, out GuiPoint pt))
                    {
                        GuestGuiInputEngine.Click(pt.X, pt.Y, GuiMouseButtons.Left, doubleClick: false);
                        bool dismissed = WaitForWindowDismissed(consentHwnd, expectedPid, cancellationToken);
                        if (dismissed || !allowEscapeFallback)
                        {
                            return (dismissed, "input-click", null, null);
                        }
                    }
                    else if (!allowEscapeFallback)
                    {
                        return (false, "uia-invoke", IpcErrorCodes.PreconditionFailed, "Unable to invoke or locate verified UAC Yes/Approve button.");
                    }
                }
                else if (!allowEscapeFallback)
                {
                    return (false, "input-click", IpcErrorCodes.FocusFailed, "UAC prompt window lost foreground focus before clicking safely.");
                }
            }
            else if (!allowEscapeFallback)
            {
                return (false, "input-click", IpcErrorCodes.FocusFailed, "Unable to focus verified UAC prompt window before clicking.");
            }
        }

        if (allowEscapeFallback)
        {
            if (!IsVerifiedConsentWindowStillOpen(consentHwnd, expectedPid))
            {
                return (true, "already-closed", null, null);
            }

            if (!GuestGuiWindowManager.TryBringWindowToForeground(consentHwnd))
            {
                return (false, "input-escape", IpcErrorCodes.FocusFailed, "Unable to focus verified UAC prompt window before sending Escape.");
            }

            Thread.Sleep(25);
            if (!IsVerifiedConsentWindowStillOpen(consentHwnd, expectedPid))
            {
                return (true, "already-closed", null, null);
            }

            if ((nint)PInvoke.GetForegroundWindow().Value != consentHwnd)
            {
                return (false, "input-escape", IpcErrorCodes.FocusFailed, "UAC prompt window lost foreground focus before Escape could be sent safely.");
            }

            GuestGuiInputEngine.SendKeyCombo("escape");
            bool dismissed = WaitForWindowDismissed(consentHwnd, expectedPid, cancellationToken);
            return (dismissed, "input-escape", null, null);
        }

        return (false, "none", IpcErrorCodes.PreconditionFailed, "No valid action path was available for the UAC prompt.");
    }

    private static bool IsVerifiedConsentWindowStillOpen(nint hwnd, int expectedPid)
    {
        var nativeHwnd = new HWND(hwnd);
        return hwnd != nint.Zero
            && PInvoke.IsWindow(nativeHwnd)
            && PInvoke.IsWindowVisible(nativeHwnd)
            && GuestGuiWindowManager.GetWindowPid(hwnd) == expectedPid;
    }

    private static bool WaitForWindowDismissed(nint hwnd, int expectedPid, CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < DismissPollTimeoutMs && !cancellationToken.IsCancellationRequested)
        {
            if (!IsVerifiedConsentWindowStillOpen(hwnd, expectedPid))
            {
                return true;
            }

            Thread.Sleep(DismissPollIntervalMs);
        }

        return !IsVerifiedConsentWindowStillOpen(hwnd, expectedPid);
    }

    private static unsafe bool TryGetLiveButtonCenter(
        IUIAutomationElement* element,
        nint consentHwnd,
        int expectedPid,
        out GuiPoint center)
    {
        center = default;
        if (!IsVerifiedConsentWindowStillOpen(consentHwnd, expectedPid))
        {
            return false;
        }

        try
        {
            if (element->CurrentIsEnabled == 0)
            {
                return false;
            }

            RECT rect = element->CurrentBoundingRectangle;
            int width = rect.right - rect.left;
            int height = rect.bottom - rect.top;
            if (width <= 0 || height <= 0)
            {
                return false;
            }

            GuiRect windowBounds = GuestGuiWindowManager.GetWindowBounds(consentHwnd);
            int cx = rect.left + (width / 2);
            int cy = rect.top + (height / 2);
            if (windowBounds.Width > 0 && windowBounds.Height > 0)
            {
                if (cx < windowBounds.X
                    || cy < windowBounds.Y
                    || cx >= windowBounds.X + windowBounds.Width
                    || cy >= windowBounds.Y + windowBounds.Height)
                {
                    return false;
                }
            }

            center = new GuiPoint(cx, cy);
            return true;
        }
        catch (COMException)
        {
            return false;
        }
    }

    private static unsafe UacClassificationResult InspectConsentWindow(
        nint hwnd,
        string windowTitle,
        IUIAutomation2* uia2,
        IUIAutomationTreeWalker* walker,
        IUIAutomationCacheRequest* cacheRequest,
        List<nint> ownedElements,
        CancellationToken cancellationToken)
    {
        var textNodes = new List<(string? AutomationId, string? Text)>();
        var buttons = new List<UacButtonCandidate>();
        bool hasCredentialInput = false;
        bool hasConsentMarker = false;

        if (uia2 is not null && walker is not null && cacheRequest is not null)
        {
            IUIAutomationElement* root = null;
            try
            {
                root = uia2->ElementFromHandleBuildCache(new HWND(hwnd), cacheRequest);
            }
            catch (COMException)
            {
                root = null;
            }

            if (root is not null)
            {
                var sw = Stopwatch.StartNew();
                int visited = 0;
                WalkUacElement(
                    root,
                    walker,
                    cacheRequest,
                    depth: 0,
                    sw,
                    ref visited,
                    textNodes,
                    buttons,
                    ref hasCredentialInput,
                    ref hasConsentMarker,
                    ownedElements,
                    cancellationToken);
            }
        }

        return ClassifyUacDialog(windowTitle, textNodes, buttons, hasCredentialInput, hasConsentMarker);
    }

    private static unsafe void WalkUacElement(
        IUIAutomationElement* element,
        IUIAutomationTreeWalker* walker,
        IUIAutomationCacheRequest* cacheRequest,
        int depth,
        Stopwatch sw,
        ref int visited,
        List<(string? AutomationId, string? Text)> textNodes,
        List<UacButtonCandidate> buttons,
        ref bool hasCredentialInput,
        ref bool hasConsentMarker,
        List<nint> ownedElements,
        CancellationToken cancellationToken)
    {
        bool retained = false;
        try
        {
            if (visited >= UiaWalkMaxNodes
                || sw.ElapsedMilliseconds >= UiaWalkBudgetMs
                || cancellationToken.IsCancellationRequested)
            {
                return;
            }

            visited++;

            UIA_CONTROLTYPE_ID controlType = TryGet(() => element->CachedControlType);
            string? name = ReadCachedBstr(element, isAutomationId: false);
            string? automationId = ReadCachedBstr(element, isAutomationId: true);
            bool enabled = TryGet(() => element->CachedIsEnabled) != 0;
            bool isPassword = ReadCachedBoolProperty(element, UIA_PROPERTY_ID.UIA_IsPasswordPropertyId);

            if (IsConsentMarkerAutomationId(automationId))
            {
                hasConsentMarker = true;
            }

            if (isPassword
                || (controlType == UIA_CONTROLTYPE_ID.UIA_EditControlTypeId && enabled)
                || controlType == UIA_CONTROLTYPE_ID.UIA_ListItemControlTypeId
                || IsCredentialMarkerAutomationId(automationId))
            {
                hasCredentialInput = true;
            }

            if (controlType == UIA_CONTROLTYPE_ID.UIA_TextControlTypeId && !string.IsNullOrWhiteSpace(name))
            {
                textNodes.Add((automationId, name));
            }
            else if (controlType == UIA_CONTROLTYPE_ID.UIA_ButtonControlTypeId)
            {
                RECT nativeRect = TryGet(() => element->CachedBoundingRectangle);
                var rect = new GuiRect(
                    nativeRect.left,
                    nativeRect.top,
                    Math.Max(0, nativeRect.right - nativeRect.left),
                    Math.Max(0, nativeRect.bottom - nativeRect.top));

                nint elemHwnd = TryGet(() => (nint)element->CachedNativeWindowHandle.Value);
                int ctrlId = elemHwnd != nint.Zero ? PInvoke.GetDlgCtrlID(new HWND(elemHwnd)) : 0;

                ownedElements.Add((nint)element);
                retained = true;
                buttons.Add(new UacButtonCandidate(
                    AutomationId: automationId,
                    Name: SanitizeField(name, MaxFieldChars),
                    ControlId: ctrlId,
                    Enabled: enabled,
                    Rect: rect,
                    ElementPtr: (nint)element));
            }

            if (depth >= UiaWalkMaxDepth)
            {
                return;
            }

            IUIAutomationElement* child = TryGetFirstChildBuildCache(walker, element, cacheRequest);
            while (child is not null)
            {
                if (visited >= UiaWalkMaxNodes
                    || sw.ElapsedMilliseconds >= UiaWalkBudgetMs
                    || cancellationToken.IsCancellationRequested)
                {
                    child->Release();
                    break;
                }

                IUIAutomationElement* nextSibling = TryGetNextSiblingBuildCache(walker, child, cacheRequest);
                try
                {
                    WalkUacElement(
                        child,
                        walker,
                        cacheRequest,
                        depth + 1,
                        sw,
                        ref visited,
                        textNodes,
                        buttons,
                        ref hasCredentialInput,
                        ref hasConsentMarker,
                        ownedElements,
                        cancellationToken);
                }
                catch
                {
                    if (nextSibling is not null)
                    {
                        nextSibling->Release();
                    }

                    throw;
                }

                child = nextSibling;
            }
        }
        finally
        {
            if (!retained && element is not null)
            {
                element->Release();
            }
        }
    }

    private static unsafe IUIAutomationCacheRequest* CreateUacCacheRequest(IUIAutomation2* uia)
    {
        IUIAutomationCacheRequest* req = uia->CreateCacheRequest();
        if (req is null)
        {
            return null;
        }

        try
        {
            req->TreeScope = TreeScope.TreeScope_Element;
            req->AddProperty(UIA_PROPERTY_ID.UIA_NamePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_AutomationIdPropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_ControlTypePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_BoundingRectanglePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_IsEnabledPropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_NativeWindowHandlePropertyId);
            req->AddProperty(UIA_PROPERTY_ID.UIA_IsPasswordPropertyId);
            return req;
        }
        catch
        {
            req->Release();
            return null;
        }
    }

    private static unsafe bool TryInvokePattern(IUIAutomationElement* element)
    {
        IUIAutomationInvokePattern* pattern = null;
        try
        {
            Guid iid = IUIAutomationInvokePattern.IID_Guid;
            pattern = (IUIAutomationInvokePattern*)element->GetCurrentPatternAs(UIA_PATTERN_ID.UIA_InvokePatternId, &iid);
            if (pattern is null)
            {
                return false;
            }

            pattern->Invoke();
            return true;
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            if (pattern is not null)
            {
                pattern->Release();
            }
        }
    }

    private static unsafe IUIAutomationElement* TryGetFirstChildBuildCache(
        IUIAutomationTreeWalker* walker,
        IUIAutomationElement* element,
        IUIAutomationCacheRequest* cacheRequest)
    {
        try
        {
            return walker->GetFirstChildElementBuildCache(element, cacheRequest);
        }
        catch (COMException)
        {
            return null;
        }
    }

    private static unsafe IUIAutomationElement* TryGetNextSiblingBuildCache(
        IUIAutomationTreeWalker* walker,
        IUIAutomationElement* element,
        IUIAutomationCacheRequest* cacheRequest)
    {
        try
        {
            return walker->GetNextSiblingElementBuildCache(element, cacheRequest);
        }
        catch (COMException)
        {
            return null;
        }
    }

    private static unsafe string? ReadCachedBstr(IUIAutomationElement* element, bool isAutomationId)
    {
        BSTR bstr = default;
        try
        {
            bstr = isAutomationId ? element->CachedAutomationId : element->CachedName;
            return bstr.Value is null ? null : bstr.ToString();
        }
        catch (COMException)
        {
            return null;
        }
        finally
        {
            if (bstr.Value is not null)
            {
                PInvoke.SysFreeString(bstr);
            }
        }
    }

    private static unsafe bool ReadCachedBoolProperty(IUIAutomationElement* element, UIA_PROPERTY_ID propertyId)
    {
        Windows.Win32.System.Variant.VARIANT value = default;
        try
        {
            value = element->GetCachedPropertyValue(propertyId);
            return value.Anonymous.Anonymous.vt == Windows.Win32.System.Variant.VARENUM.VT_BOOL
                && value.Anonymous.Anonymous.Anonymous.boolVal != 0;
        }
        catch (COMException)
        {
            return false;
        }
        finally
        {
            _ = PInvoke.VariantClear(&value);
        }
    }

    private static T TryGet<T>(Func<T> getter) where T : struct
    {
        try
        {
            return getter();
        }
        catch (COMException)
        {
            return default;
        }
    }

    private static unsafe List<ConsentWindowCandidate> EnumerateVerifiedConsentWindows(HashSet<int> verifiedPids)
    {
        var results = new List<ConsentWindowCandidate>();
        GCHandle stateHandle = GCHandle.Alloc((results, verifiedPids, new int[1]));
        try
        {
            _ = PInvoke.EnumWindows(&EnumConsentWindowsCallback, new LPARAM(GCHandle.ToIntPtr(stateHandle)));
        }
        finally
        {
            stateHandle.Free();
        }

        results.Sort(static (a, b) =>
        {
            int priorityCmp = a.Priority.CompareTo(b.Priority);
            return priorityCmp != 0 ? priorityCmp : a.ZIndex.CompareTo(b.ZIndex);
        });

        return results;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvStdcall)])]
    private static unsafe BOOL EnumConsentWindowsCallback(HWND hwnd, LPARAM lParam)
    {
        GCHandle handle = GCHandle.FromIntPtr(lParam.Value);
        if (handle.Target is not (List<ConsentWindowCandidate> results, HashSet<int> verifiedPids, int[] counter))
        {
            return false;
        }

        if (!PInvoke.IsWindowVisible(hwnd) || PInvoke.IsIconic(hwnd))
        {
            return true;
        }

        nint hwndInt = (nint)hwnd.Value;
        int pid = GuestGuiWindowManager.GetWindowPid(hwndInt);
        if (!verifiedPids.Contains(pid))
        {
            return true;
        }

        if (GuestGuiWindowManager.IsWindowCloaked(hwndInt))
        {
            return true;
        }

        GuiRect rect = GuestGuiWindowManager.GetWindowBounds(hwndInt);
        if (rect.Width <= 0 || rect.Height <= 0)
        {
            return true;
        }

        string className = GuestGuiWindowManager.GetWindowClassName(hwndInt);
        int priority = className.Equals(CredentialDialogClassName, StringComparison.OrdinalIgnoreCase)
            ? 0
            : className.Equals(ClassicDialogClassName, StringComparison.OrdinalIgnoreCase)
                ? 1
                : 2;
        string title = GuestGuiWindowManager.GetWindowTitle(hwndInt);
        int zIndex = counter[0]++;
        results.Add(new ConsentWindowCandidate(hwndInt, pid, className, title, priority, zIndex));
        return true;
    }

    private static GuiUacPromptInfo BuildPromptInfo(
        ConsentWindowCandidate window,
        string desktopName,
        UacClassificationResult classified,
        bool? dismissed)
    {
        return new GuiUacPromptInfo(
            Active: true,
            DesktopName: desktopName,
            Hwnd: window.Hwnd.ToInt64(),
            Pid: window.Pid,
            Title: classified.Title,
            PromptKind: classified.PromptKind,
            Message: classified.Message,
            ProgramName: classified.ProgramName,
            Publisher: classified.Publisher,
            ApproveButtonLabel: classified.ApproveButton?.Name,
            DenyButtonLabel: classified.DenyButton?.Name,
            CanApprove: classified.CanApprove,
            CanDeny: classified.CanDeny,
            RequiresCredentials: classified.RequiresCredentials,
            Dismissed: dismissed);
    }

    private static GuiHelperResponse BuildSuccessResponse(
        GuiHelperRequest req,
        string desktopName,
        GuiUacPromptInfo prompt,
        string? usedMethod,
        IReadOnlyList<string>? warnings,
        Stopwatch sw)
    {
        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: req.Command.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Uac,
                SessionState: desktopName.Equals(DefaultDesktopName, StringComparison.OrdinalIgnoreCase) ? "active" : "locked",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: true,
                DesktopName: desktopName,
                DpiScale: GuestGuiWindowManager.GetDpiScale(prompt.Hwnd != 0 ? (nint)prompt.Hwnd : nint.Zero),
                VirtualScreen: GuestGuiWindowManager.GetVirtualScreenRect(),
                UsedMethod: usedMethod,
                DurationMs: sw.ElapsedMilliseconds,
                Warnings: warnings,
                UacPromptActive: prompt.Active && prompt.Dismissed != true,
                UacPrompt: prompt));
    }

    private static unsafe string? TryExtractTokenUserSid(SafeKernelHandle tokenHandle)
    {
        _ = GuestSystemNative.GetTokenInformation(tokenHandle, TokenUserClass, null, 0, out uint needed);
        if (needed == 0 || needed > 4096)
        {
            return null;
        }

        byte[] buffer = new byte[needed];
        fixed (byte* bufPtr = buffer)
        {
            if (!GuestSystemNative.GetTokenInformation(tokenHandle, TokenUserClass, bufPtr, needed, out _))
            {
                return null;
            }

            void* sidPtr = *(void**)bufPtr;
            if (!GuestSystemNative.ConvertSidToStringSidW(sidPtr, out nint stringSidPtr) || stringSidPtr == nint.Zero)
            {
                return null;
            }

            try
            {
                return Marshal.PtrToStringUni(stringSidPtr);
            }
            finally
            {
                _ = GuestSystemNative.LocalFree(stringSidPtr);
            }
        }
    }

    private static string? SanitizeField(string? value, int maxChars)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string cleaned = value.Replace("\0", string.Empty, StringComparison.Ordinal).Trim();
        if (cleaned.Length == 0)
        {
            return null;
        }

        return cleaned.Length > maxChars ? cleaned[..maxChars] : cleaned;
    }

    private static Task? StartParentWatcherIfConfigured(int parentPid, CancellationTokenSource linkedCts)
    {
        if (parentPid <= 0)
        {
            return null;
        }

        return Task.Run(
            async () =>
            {
                try
                {
                    using Process parent = Process.GetProcessById(parentPid);
                    await parent.WaitForExitAsync(linkedCts.Token).ConfigureAwait(false);
                    await linkedCts.CancelAsync().ConfigureAwait(false);
                }
                catch (ArgumentException)
                {
                    await linkedCts.CancelAsync().ConfigureAwait(false);
                }
                catch (InvalidOperationException)
                {
                    await linkedCts.CancelAsync().ConfigureAwait(false);
                }
                catch (Win32Exception)
                {
                }
            },
            CancellationToken.None);
    }

    private sealed record ConsentWindowCandidate(
        nint Hwnd,
        int Pid,
        string ClassName,
        string Title,
        int Priority,
        int ZIndex);
}
