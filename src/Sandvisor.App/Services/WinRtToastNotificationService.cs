using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Security;
using System.Security.Principal;
using Microsoft.Win32;
using Sandvisor.Core.Shell;

namespace Sandvisor.App.Services;

/// <summary>
/// Native AOT-compatible Windows 11 App Notification (Toast) service backed directly by the
/// inbox <c>Windows.UI.Notifications</c> WinRT COM ABI with zero external SDK DLL dependencies.
/// Supports live data-bound <c>&lt;progress&gt;</c> updates, in-place replacement by tag/group,
/// and COM <c>INotificationActivationCallback</c> click activation.
/// </summary>
public sealed partial class WinRtToastNotificationService : INativeNotificationService, IDisposable
{
    private const int MaxTagOrGroupLength = 64;
    private const int MaxTrackedActiveToasts = 64;
    private const string EmbeddedToastIconResourceName = "Sandvisor.App.ToastIcon.png";

    private static readonly StrategyBasedComWrappers s_comWrappers = new();

    private readonly Func<bool> _isMainWindowFocusedProvider;
    private readonly Func<string, bool>? _isSandboxRailWindowFocusedProvider;
    private readonly Action<string?> _onNotificationActivated;
    private readonly Action<Sandvisor.Core.Models.ToastActivationPayload>? _onActionActivated;
    private readonly string _appUserModelId;
    private readonly Lock _registrationSync = new();
    private readonly Lock _activeToastsLock = new();
    private readonly Dictionary<ToastKey, ActiveToastEntry> _activeToasts = new();

    private ToastNotificationClassFactory? _classFactory;
    private uint _comRegistrationCookie;
    private nint _mtaUsageCookie;
    private long _nextActiveToastOrder;
    private bool _comActivatorRegistered;
    private bool _registryIdentityInitialized;
    private bool _loggedElevatedLimitation;
    private bool _loggedDisabledSetting;
    private int _disposed;

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    public WinRtToastNotificationService(
        Func<bool> isMainWindowFocusedProvider,
        Action<string?> onNotificationActivated,
        string? appUserModelId = null,
        Action<Sandvisor.Core.Models.ToastActivationPayload>? onActionActivated = null,
        Func<string, bool>? isSandboxRailWindowFocusedProvider = null)
    {
        ArgumentNullException.ThrowIfNull(isMainWindowFocusedProvider);
        ArgumentNullException.ThrowIfNull(onNotificationActivated);

        _isMainWindowFocusedProvider = isMainWindowFocusedProvider;
        _isSandboxRailWindowFocusedProvider = isSandboxRailWindowFocusedProvider;
        _onNotificationActivated = onNotificationActivated;
        _onActionActivated = onActionActivated;
        _appUserModelId = string.IsNullOrWhiteSpace(appUserModelId)
            ? WindowsToastIdentity.DesktopAppUserModelId
            : appUserModelId.Trim();

        EnsureIdentityRegistered();
    }

    public bool IsMainWindowFocused => !IsDisposed && _isMainWindowFocusedProvider();

    public bool IsRailWindowFocusedForSandbox(string sandboxId)
    {
        if (IsDisposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        return _isSandboxRailWindowFocusedProvider?.Invoke(sandboxId) == true;
    }

    public void Show(
        string title,
        string message,
        NativeNotificationSeverity severity = NativeNotificationSeverity.Info,
        string? sandboxIdToOpen = null,
        string? tag = null,
        string? group = null)
    {
        if (IsDisposed)
        {
            return;
        }

        string safeTitle = title ?? string.Empty;
        string safeMessage = string.IsNullOrEmpty(message) ? safeTitle : message;
        if (string.IsNullOrEmpty(safeTitle) && string.IsNullOrEmpty(safeMessage))
        {
            return;
        }

        string xml = ToastXmlBuilder.BuildStandardToastXml(safeTitle, safeMessage, severity, sandboxIdToOpen);
        TryShowToastXml(xml, tag, group, dataValues: null, sequenceNumber: 0);
    }

    public void ShowActionToast(
        string title,
        string message,
        string launchArguments,
        NativeNotificationSeverity severity = NativeNotificationSeverity.Info,
        string? tag = null,
        string? group = null)
    {
        if (IsDisposed)
        {
            return;
        }

        string safeTitle = title ?? string.Empty;
        string safeMessage = string.IsNullOrEmpty(message) ? safeTitle : message;
        if (string.IsNullOrEmpty(safeTitle) && string.IsNullOrEmpty(safeMessage))
        {
            return;
        }

        string xml = ToastXmlBuilder.BuildCustomActionToastXml(safeTitle, safeMessage, severity, launchArguments);
        TryShowToastXml(xml, tag, group, dataValues: null, sequenceNumber: 0);
    }

    public void ShowProgress(
        string tag,
        string group,
        string title,
        string targetLabel,
        string statusText,
        double progressValue,
        string? valueStringOverride = null,
        bool isIndeterminate = false,
        string? sandboxIdToOpen = null,
        string? cancelActionLabel = null,
        string? cancelOperationId = null)
    {
        if (IsDisposed || string.IsNullOrWhiteSpace(tag) || string.IsNullOrWhiteSpace(group))
        {
            return;
        }

        string xml = ToastXmlBuilder.BuildProgressToastXml(title, sandboxIdToOpen, cancelActionLabel, cancelOperationId);
        KeyValuePair<string, string>[] values =
        [
            new(ToastXmlBuilder.ProgressTitleKey, targetLabel ?? string.Empty),
            new(ToastXmlBuilder.ProgressValueKey, ToastXmlBuilder.FormatProgressValue(progressValue, isIndeterminate)),
            new(ToastXmlBuilder.ProgressValueStringKey, valueStringOverride ?? string.Empty),
            new(ToastXmlBuilder.ProgressStatusKey, statusText ?? string.Empty),
        ];

        TryShowToastXml(xml, tag, group, values, sequenceNumber: 1);
    }

    public void UpdateProgress(
        string tag,
        string group,
        uint sequenceNumber,
        string statusText,
        double progressValue,
        string? valueStringOverride = null,
        bool isIndeterminate = false)
    {
        if (IsDisposed || string.IsNullOrWhiteSpace(tag) || string.IsNullOrWhiteSpace(group))
        {
            return;
        }

        if (!EnsureIdentityRegistered())
        {
            return;
        }

        string normalizedTag = NormalizeIdentifier(tag);
        string normalizedGroup = NormalizeIdentifier(group);

        KeyValuePair<string, string>[] values =
        [
            new(ToastXmlBuilder.ProgressValueKey, ToastXmlBuilder.FormatProgressValue(progressValue, isIndeterminate)),
            new(ToastXmlBuilder.ProgressValueStringKey, valueStringOverride ?? string.Empty),
            new(ToastXmlBuilder.ProgressStatusKey, statusText ?? string.Empty),
        ];

        using var apartment = new ScopedWinRtApartment();
        int initHr = apartment.Initialize();
        if (initHr < 0)
        {
            AppDiagnostics.Warning("Notifications", $"RoInitialize failed during UpdateProgress (hr=0x{initHr:X8}).");
            return;
        }

        try
        {
            int notifierHr = TryCreateToastNotifier(out nint rawNotifierPtr);
            if (notifierHr < 0 || rawNotifierPtr == nint.Zero)
            {
                AppDiagnostics.Warning("Notifications", $"CreateToastNotifierWithId failed during UpdateProgress (hr=0x{notifierHr:X8}).");
                return;
            }

            using var notifierPtr = new ScopedComPtr(rawNotifierPtr);
            Guid notifier2Iid = WinRtNotificationInterop.IidToastNotifier2;
            int qiHr = Marshal.QueryInterface(notifierPtr.Pointer, in notifier2Iid, out nint rawNotifier2Ptr);
            if (qiHr < 0 || rawNotifier2Ptr == nint.Zero)
            {
                AppDiagnostics.Warning("Notifications", $"QI IToastNotifier2 failed (hr=0x{qiHr:X8}).");
                return;
            }

            using var notifier2Ptr = new ScopedComPtr(rawNotifier2Ptr);
            using var notifier2 = new ScopedComWrapper<IToastNotifier2>(s_comWrappers, notifier2Ptr.Pointer);
            if (notifier2.Instance is null)
            {
                return;
            }

            int dataHr = TryCreateNotificationData(values, sequenceNumber, out nint rawDataPtr);
            if (dataHr < 0 || rawDataPtr == nint.Zero)
            {
                AppDiagnostics.Warning("Notifications", $"CreateNotificationData failed during UpdateProgress (hr=0x{dataHr:X8}).");
                return;
            }

            using var dataPtr = new ScopedComPtr(rawDataPtr);
            using var tagHString = new ScopedHString(normalizedTag);
            using var groupHString = new ScopedHString(normalizedGroup);

            int updateHr = notifier2.Instance.UpdateWithTagAndGroup(
                dataPtr.Pointer,
                tagHString.Handle,
                groupHString.Handle,
                out int updateResult);

            if (updateHr < 0)
            {
                AppDiagnostics.Warning("Notifications", $"UpdateWithTagAndGroup failed (hr=0x{updateHr:X8}).");
            }
            else if (updateResult != WinRtNotificationInterop.NotificationUpdateResultSucceeded
                && updateResult != WinRtNotificationInterop.NotificationUpdateResultNotFound)
            {
                AppDiagnostics.Debug("Notifications", $"Toast progress update returned result={updateResult} for tag='{normalizedTag}'.");
            }
        }
        catch (COMException ex)
        {
            AppDiagnostics.Warning("Notifications", $"COM failure updating toast progress (hr=0x{ex.HResult:X8}).", ex);
        }
    }

    public void Remove(string tag, string group)
    {
        if (IsDisposed || string.IsNullOrWhiteSpace(tag) || string.IsNullOrWhiteSpace(group))
        {
            return;
        }

        using var apartment = new ScopedWinRtApartment();
        int initHr = apartment.Initialize();
        if (initHr < 0)
        {
            return;
        }

        string normalizedTag = NormalizeIdentifier(tag);
        string normalizedGroup = NormalizeIdentifier(group);
        ActiveToastEntry? activeEntry = TryTakeActiveToast(new ToastKey(normalizedGroup, normalizedTag));

        try
        {
            if (!EnsureIdentityRegistered())
            {
                return;
            }

            if (activeEntry is not null)
            {
                TryHideActiveToast(activeEntry, normalizedTag);
            }

            TryRemoveFromHistory(normalizedTag, normalizedGroup);
        }
        finally
        {
            activeEntry?.Release();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        List<ActiveToastEntry>? entriesToRelease = null;
        lock (_activeToastsLock)
        {
            if (_activeToasts.Count > 0)
            {
                entriesToRelease = [.. _activeToasts.Values];
                _activeToasts.Clear();
            }
        }

        if (entriesToRelease is not null)
        {
            using var apartment = new ScopedWinRtApartment();
            _ = apartment.Initialize();
            for (int i = 0; i < entriesToRelease.Count; i++)
            {
                entriesToRelease[i].Release();
            }
        }

        uint comCookie;
        nint mtaCookie;
        lock (_registrationSync)
        {
            comCookie = _comRegistrationCookie;
            _comRegistrationCookie = 0;
            _comActivatorRegistered = false;
            _classFactory = null;

            mtaCookie = _mtaUsageCookie;
            _mtaUsageCookie = nint.Zero;
        }

        if (comCookie != 0)
        {
            _ = WinRtNotificationInterop.CoRevokeClassObject(comCookie);
        }

        if (mtaCookie != nint.Zero)
        {
            _ = WinRtNotificationInterop.CoDecrementMTAUsage(mtaCookie);
        }
    }

    private bool EnsureIdentityRegistered()
    {
        if (IsDisposed)
        {
            return false;
        }

        if (IsCurrentProcessElevated())
        {
            if (!_loggedElevatedLimitation)
            {
                _loggedElevatedLimitation = true;
                AppDiagnostics.Warning(
                    "Notifications",
                    "Skipping Windows native toast notification because Sandvisor.App is running elevated as Administrator (Windows App Notifications require medium IL).");
            }

            return false;
        }

        lock (_registrationSync)
        {
            if (IsDisposed)
            {
                return false;
            }

            if (_mtaUsageCookie == nint.Zero)
            {
                int mtaHr = WinRtNotificationInterop.CoIncrementMTAUsage(out nint cookie);
                if (mtaHr >= 0 && cookie != nint.Zero)
                {
                    _mtaUsageCookie = cookie;
                }
                else
                {
                    AppDiagnostics.Warning("Notifications", $"CoIncrementMTAUsage failed (hr=0x{mtaHr:X8}).");
                }
            }

            if (!_registryIdentityInitialized)
            {
                try
                {
                    string? exePath = Environment.ProcessPath;
                    if (!string.IsNullOrWhiteSpace(exePath))
                    {
                        if (WindowsToastIdentity.IsRegisteredForExecutable(exePath, Registry.LocalMachine))
                        {
                            // Remove any stale per-user override so the authoritative HKLM installer registration wins.
                            WindowsToastIdentity.Unregister(Registry.CurrentUser);
                        }
                        else
                        {
                            string? iconPath = ResolveOrExtractToastIconPath(exePath);
                            WindowsToastIdentity.Register(exePath, iconPath, Registry.CurrentUser);
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
                {
                    AppDiagnostics.Warning("Notifications", "Failed to synchronize AppUserModelId registration for native toasts.", ex);
                }

                _registryIdentityInitialized = true;
            }

            if (!_comActivatorRegistered)
            {
                TryRegisterComActivatorLocked();
            }

            return true;
        }
    }

    private void TryRegisterComActivatorLocked()
    {
        if (_comActivatorRegistered)
        {
            return;
        }

        try
        {
            var factory = new ToastNotificationClassFactory(HandleActivationArguments);
            nint factoryUnknown = s_comWrappers.GetOrCreateComInterfaceForObject(
                factory,
                CreateComInterfaceFlags.None);

            try
            {
                Guid clsid = WindowsToastIdentity.ToastActivatorClsid;
                int hr = WinRtNotificationInterop.CoRegisterClassObject(
                    in clsid,
                    factoryUnknown,
                    WinRtNotificationInterop.ClsctxLocalServer,
                    WinRtNotificationInterop.RegclsMultipleUse,
                    out uint cookie);

                if (hr >= 0)
                {
                    _classFactory = factory;
                    _comRegistrationCookie = cookie;
                    _comActivatorRegistered = true;
                }
                else
                {
                    AppDiagnostics.Warning("Notifications", $"CoRegisterClassObject for toast activator failed (hr=0x{hr:X8}).");
                }
            }
            finally
            {
                Marshal.Release(factoryUnknown);
            }
        }
        catch (COMException ex)
        {
            AppDiagnostics.Warning("Notifications", $"Failed to register COM toast activator (hr=0x{ex.HResult:X8}).", ex);
        }
    }

    private void TryShowToastXml(
        string xml,
        string? tag,
        string? group,
        IReadOnlyList<KeyValuePair<string, string>>? dataValues,
        uint sequenceNumber)
    {
        if (!EnsureIdentityRegistered())
        {
            return;
        }

        using var apartment = new ScopedWinRtApartment();
        int initHr = apartment.Initialize();
        if (initHr < 0)
        {
            AppDiagnostics.Warning("Notifications", $"RoInitialize failed during Show (hr=0x{initHr:X8}).");
            return;
        }

        bool tracked = false;
        bool showSucceeded = false;
        string? normalizedTag = string.IsNullOrWhiteSpace(tag) ? null : NormalizeIdentifier(tag);
        string? normalizedGroup = string.IsNullOrWhiteSpace(group) ? null : NormalizeIdentifier(group);
        bool trackForHide = normalizedTag is not null;
        ToastKey trackedKey = trackForHide
            ? new ToastKey(normalizedGroup ?? string.Empty, normalizedTag!)
            : default;
        long trackedOrder = trackForHide ? Interlocked.Increment(ref _nextActiveToastOrder) : 0;

        try
        {
            int xmlHr = TryCreateXmlDocument(xml, out nint rawXmlDocPtr);
            if (xmlHr < 0 || rawXmlDocPtr == nint.Zero)
            {
                AppDiagnostics.Warning("Notifications", $"Failed to build WinRT XmlDocument for toast (hr=0x{xmlHr:X8}).");
                return;
            }

            using var xmlDocPtr = new ScopedComPtr(rawXmlDocPtr);

            int toastHr = TryCreateToastNotification(xmlDocPtr.Pointer, out nint rawToastPtr);
            if (toastHr < 0 || rawToastPtr == nint.Zero)
            {
                AppDiagnostics.Warning("Notifications", $"CreateToastNotification failed (hr=0x{toastHr:X8}).");
                return;
            }

            using var toastPtr = new ScopedComPtr(rawToastPtr);

            if (trackForHide || normalizedGroup is not null)
            {
                ApplyTagAndGroup(toastPtr.Pointer, normalizedTag, normalizedGroup);
            }

            if (dataValues is { Count: > 0 })
            {
                int dataHr = TryCreateNotificationData(dataValues, sequenceNumber, out nint rawDataPtr);
                if (dataHr >= 0 && rawDataPtr != nint.Zero)
                {
                    using var dataPtr = new ScopedComPtr(rawDataPtr);
                    ApplyNotificationData(toastPtr.Pointer, dataPtr.Pointer);
                }
                else
                {
                    AppDiagnostics.Warning("Notifications", $"CreateNotificationData failed during Show (hr=0x{dataHr:X8}).");
                }
            }

            AttachEventHandlers(toastPtr.Pointer, trackForHide ? trackedKey : null, trackedOrder);

            int notifierHr = TryCreateToastNotifier(out nint rawNotifierPtr);
            if (notifierHr < 0 || rawNotifierPtr == nint.Zero)
            {
                AppDiagnostics.Warning("Notifications", $"CreateToastNotifierWithId failed (hr=0x{notifierHr:X8}).");
                return;
            }

            using var notifierPtr = new ScopedComPtr(rawNotifierPtr);
            using var notifier = new ScopedComWrapper<IToastNotifier>(s_comWrappers, notifierPtr.Pointer);
            if (notifier.Instance is null)
            {
                return;
            }

            if (notifier.Instance.GetSetting(out int setting) >= 0
                && setting != WinRtNotificationInterop.NotificationSettingEnabled
                && !_loggedDisabledSetting)
            {
                _loggedDisabledSetting = true;
                AppDiagnostics.Warning("Notifications", $"Windows notification platform reported NotificationSetting={setting} for AUMID '{_appUserModelId}'.");
            }

            if (trackForHide)
            {
                tracked = TrackActiveToast(trackedKey, trackedOrder, toastPtr.Pointer, notifierPtr.Pointer);
            }

            int showHr = notifier.Instance.Show(toastPtr.Pointer);
            if (showHr >= 0)
            {
                showSucceeded = true;
            }
            else
            {
                AppDiagnostics.Warning("Notifications", $"IToastNotifier.Show failed (hr=0x{showHr:X8}).");
            }
        }
        catch (COMException ex)
        {
            AppDiagnostics.Warning("Notifications", $"COM failure showing toast notification (hr=0x{ex.HResult:X8}).", ex);
        }
        finally
        {
            if (tracked && !showSucceeded)
            {
                UntrackAndReleaseActiveToast(trackedKey, trackedOrder);
            }
        }
    }

    private void TryHideActiveToast(ActiveToastEntry entry, string normalizedTag)
    {
        nint notifierPtr = entry.NotifierPtr;
        nint toastPtr = entry.ToastPtr;
        if (notifierPtr == nint.Zero || toastPtr == nint.Zero)
        {
            return;
        }

        try
        {
            using var notifier = new ScopedComWrapper<IToastNotifier>(s_comWrappers, notifierPtr);
            if (notifier.Instance is null)
            {
                return;
            }

            int hideHr = notifier.Instance.Hide(toastPtr);
            if (hideHr < 0)
            {
                AppDiagnostics.Debug("Notifications", $"IToastNotifier.Hide returned hr=0x{hideHr:X8} for tag='{normalizedTag}'.");
            }
        }
        catch (COMException ex)
        {
            AppDiagnostics.Debug("Notifications", $"COM failure hiding active toast '{normalizedTag}': 0x{ex.HResult:X8}.");
        }
    }

    private void TryRemoveFromHistory(string normalizedTag, string normalizedGroup)
    {
        try
        {
            using var managerClassId = new ScopedHString(WinRtNotificationInterop.RuntimeClassToastNotificationManager);
            Guid statics2Iid = WinRtNotificationInterop.IidToastNotificationManagerStatics2;
            int factoryHr = WinRtNotificationInterop.RoGetActivationFactory(
                managerClassId.Handle,
                in statics2Iid,
                out nint rawStatics2Ptr);
            if (factoryHr < 0 || rawStatics2Ptr == nint.Zero)
            {
                return;
            }

            using var statics2Ptr = new ScopedComPtr(rawStatics2Ptr);
            using var statics2 = new ScopedComWrapper<IToastNotificationManagerStatics2>(s_comWrappers, statics2Ptr.Pointer);
            if (statics2.Instance is null)
            {
                return;
            }

            int historyHr = statics2.Instance.GetHistory(out nint rawHistoryPtr);
            if (historyHr < 0 || rawHistoryPtr == nint.Zero)
            {
                return;
            }

            using var historyPtr = new ScopedComPtr(rawHistoryPtr);
            using var history = new ScopedComWrapper<IToastNotificationHistory>(s_comWrappers, historyPtr.Pointer);
            if (history.Instance is null)
            {
                return;
            }

            using var tagHString = new ScopedHString(normalizedTag);
            using var groupHString = new ScopedHString(normalizedGroup);
            using var appIdHString = new ScopedHString(_appUserModelId);

            int removeHr = history.Instance.RemoveGroupedTagWithId(
                tagHString.Handle,
                groupHString.Handle,
                appIdHString.Handle);
            if (removeHr < 0)
            {
                AppDiagnostics.Debug("Notifications", $"RemoveGroupedTagWithId returned hr=0x{removeHr:X8} for tag='{normalizedTag}'.");
            }
        }
        catch (COMException ex)
        {
            AppDiagnostics.Debug("Notifications", $"COM failure removing toast '{normalizedTag}': 0x{ex.HResult:X8}.");
        }
    }

    private bool TrackActiveToast(ToastKey key, long order, nint toastPtr, nint notifierPtr)
    {
        Marshal.AddRef(toastPtr);
        Marshal.AddRef(notifierPtr);
        var entry = new ActiveToastEntry(order, toastPtr, notifierPtr);

        ActiveToastEntry? replaced = null;
        ActiveToastEntry? evicted = null;
        bool stored = false;

        try
        {
            lock (_activeToastsLock)
            {
                if (!IsDisposed)
                {
                    if (_activeToasts.TryGetValue(key, out ActiveToastEntry? existing))
                    {
                        replaced = existing;
                    }

                    _activeToasts[key] = entry;
                    stored = true;

                    if (_activeToasts.Count > MaxTrackedActiveToasts)
                    {
                        ToastKey oldestKey = default;
                        ActiveToastEntry? oldestEntry = null;
                        foreach (KeyValuePair<ToastKey, ActiveToastEntry> pair in _activeToasts)
                        {
                            if (oldestEntry is null || pair.Value.Order < oldestEntry.Order)
                            {
                                oldestKey = pair.Key;
                                oldestEntry = pair.Value;
                            }
                        }

                        if (oldestEntry is not null)
                        {
                            _activeToasts.Remove(oldestKey);
                            evicted = oldestEntry;
                        }
                    }
                }
            }
        }
        finally
        {
            if (!stored)
            {
                entry.Release();
            }
        }

        replaced?.Release();
        evicted?.Release();
        return stored;
    }

    private ActiveToastEntry? TryTakeActiveToast(ToastKey key)
    {
        lock (_activeToastsLock)
        {
            return _activeToasts.Remove(key, out ActiveToastEntry? existing) ? existing : null;
        }
    }

    private void UntrackAndReleaseActiveToast(ToastKey key, long order)
    {
        ActiveToastEntry? removed = null;
        lock (_activeToastsLock)
        {
            if (_activeToasts.TryGetValue(key, out ActiveToastEntry? current) && current.Order == order)
            {
                _activeToasts.Remove(key);
                removed = current;
            }
        }

        removed?.Release();
    }

    private int TryCreateToastNotifier(out nint notifierPtr)
    {
        notifierPtr = nint.Zero;
        using var classId = new ScopedHString(WinRtNotificationInterop.RuntimeClassToastNotificationManager);
        Guid staticsIid = WinRtNotificationInterop.IidToastNotificationManagerStatics;
        int hr = WinRtNotificationInterop.RoGetActivationFactory(classId.Handle, in staticsIid, out nint rawStaticsPtr);
        if (hr < 0 || rawStaticsPtr == nint.Zero)
        {
            return hr;
        }

        using var staticsPtr = new ScopedComPtr(rawStaticsPtr);
        using var statics = new ScopedComWrapper<IToastNotificationManagerStatics>(s_comWrappers, staticsPtr.Pointer);
        if (statics.Instance is null)
        {
            return WinRtNotificationInterop.EPointer;
        }

        using var appIdHString = new ScopedHString(_appUserModelId);
        return statics.Instance.CreateToastNotifierWithId(appIdHString.Handle, out notifierPtr);
    }

    internal static int TryCreateXmlDocument(string xml, out nint xmlDocPtr)
    {
        xmlDocPtr = nint.Zero;
        using var classId = new ScopedHString(WinRtNotificationInterop.RuntimeClassXmlDocument);
        int activateHr = WinRtNotificationInterop.RoActivateInstance(classId.Handle, out nint rawInspectablePtr);
        if (activateHr < 0 || rawInspectablePtr == nint.Zero)
        {
            return activateHr;
        }

        using var inspectablePtr = new ScopedComPtr(rawInspectablePtr);

        Guid xmlIoIid = WinRtNotificationInterop.IidXmlDocumentIO;
        int ioQiHr = Marshal.QueryInterface(inspectablePtr.Pointer, in xmlIoIid, out nint rawXmlIoPtr);
        if (ioQiHr < 0 || rawXmlIoPtr == nint.Zero)
        {
            return ioQiHr;
        }

        using var xmlIoPtr = new ScopedComPtr(rawXmlIoPtr);
        using var xmlIo = new ScopedComWrapper<IXmlDocumentIO>(s_comWrappers, xmlIoPtr.Pointer);
        if (xmlIo.Instance is null)
        {
            return WinRtNotificationInterop.EPointer;
        }

        using var xmlHString = new ScopedHString(xml);
        int loadHr = xmlIo.Instance.LoadXml(xmlHString.Handle);
        if (loadHr < 0)
        {
            return loadHr;
        }

        Guid xmlDocIid = WinRtNotificationInterop.IidXmlDocument;
        return Marshal.QueryInterface(inspectablePtr.Pointer, in xmlDocIid, out xmlDocPtr);
    }

    internal static int TryCreateToastNotification(nint xmlDocPtr, out nint toastPtr)
    {
        toastPtr = nint.Zero;
        using var classId = new ScopedHString(WinRtNotificationInterop.RuntimeClassToastNotification);
        Guid factoryIid = WinRtNotificationInterop.IidToastNotificationFactory;
        int factoryHr = WinRtNotificationInterop.RoGetActivationFactory(classId.Handle, in factoryIid, out nint rawFactoryPtr);
        if (factoryHr < 0 || rawFactoryPtr == nint.Zero)
        {
            return factoryHr;
        }

        using var factoryPtr = new ScopedComPtr(rawFactoryPtr);
        using var factory = new ScopedComWrapper<IToastNotificationFactory>(s_comWrappers, factoryPtr.Pointer);
        if (factory.Instance is null)
        {
            return WinRtNotificationInterop.EPointer;
        }

        return factory.Instance.CreateToastNotification(xmlDocPtr, out toastPtr);
    }

    private static int TryCreateNotificationData(
        IReadOnlyList<KeyValuePair<string, string>> values,
        uint sequenceNumber,
        out nint dataPtr)
    {
        dataPtr = nint.Zero;
        using var classId = new ScopedHString(WinRtNotificationInterop.RuntimeClassNotificationData);
        int activateHr = WinRtNotificationInterop.RoActivateInstance(classId.Handle, out nint rawInspectablePtr);
        if (activateHr < 0 || rawInspectablePtr == nint.Zero)
        {
            return activateHr;
        }

        using var inspectablePtr = new ScopedComPtr(rawInspectablePtr);
        Guid dataIid = WinRtNotificationInterop.IidNotificationData;
        int qiHr = Marshal.QueryInterface(inspectablePtr.Pointer, in dataIid, out nint rawDataPtr);
        if (qiHr < 0 || rawDataPtr == nint.Zero)
        {
            return qiHr;
        }

        bool succeeded = false;
        try
        {
            using var data = new ScopedComWrapper<INotificationData>(s_comWrappers, rawDataPtr);
            if (data.Instance is null)
            {
                return WinRtNotificationInterop.EPointer;
            }

            int seqHr = data.Instance.PutSequenceNumber(sequenceNumber);
            if (seqHr < 0)
            {
                return seqHr;
            }

            int mapHr = data.Instance.GetValues(out nint rawMapPtr);
            if (mapHr < 0 || rawMapPtr == nint.Zero)
            {
                return mapHr;
            }

            using var mapPtr = new ScopedComPtr(rawMapPtr);
            using var map = new ScopedComWrapper<IMapHString>(s_comWrappers, mapPtr.Pointer);
            if (map.Instance is null)
            {
                return WinRtNotificationInterop.EPointer;
            }

            for (int i = 0; i < values.Count; i++)
            {
                using var keyHString = new ScopedHString(values[i].Key);
                using var valueHString = new ScopedHString(values[i].Value);
                int insertHr = map.Instance.Insert(keyHString.Handle, valueHString.Handle, out _);
                if (insertHr < 0)
                {
                    return insertHr;
                }
            }

            dataPtr = rawDataPtr;
            succeeded = true;
            return WinRtNotificationInterop.SOk;
        }
        finally
        {
            if (!succeeded && rawDataPtr != nint.Zero)
            {
                Marshal.Release(rawDataPtr);
            }
        }
    }

    private static void ApplyTagAndGroup(nint toastPtr, string? tag, string? group)
    {
        Guid toast2Iid = WinRtNotificationInterop.IidToastNotification2;
        if (Marshal.QueryInterface(toastPtr, in toast2Iid, out nint rawToast2Ptr) < 0 || rawToast2Ptr == nint.Zero)
        {
            return;
        }

        using var toast2Ptr = new ScopedComPtr(rawToast2Ptr);
        using var toast2 = new ScopedComWrapper<IToastNotification2>(s_comWrappers, toast2Ptr.Pointer);
        if (toast2.Instance is null)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(tag))
        {
            using var tagHString = new ScopedHString(NormalizeIdentifier(tag));
            _ = toast2.Instance.PutTag(tagHString.Handle);
        }

        if (!string.IsNullOrWhiteSpace(group))
        {
            using var groupHString = new ScopedHString(NormalizeIdentifier(group));
            _ = toast2.Instance.PutGroup(groupHString.Handle);
        }
    }

    private static void ApplyNotificationData(nint toastPtr, nint dataPtr)
    {
        Guid toast4Iid = WinRtNotificationInterop.IidToastNotification4;
        if (Marshal.QueryInterface(toastPtr, in toast4Iid, out nint rawToast4Ptr) < 0 || rawToast4Ptr == nint.Zero)
        {
            return;
        }

        using var toast4Ptr = new ScopedComPtr(rawToast4Ptr);
        using var toast4 = new ScopedComWrapper<IToastNotification4>(s_comWrappers, toast4Ptr.Pointer);
        if (toast4.Instance is not null)
        {
            _ = toast4.Instance.PutData(dataPtr);
        }
    }

    private void AttachEventHandlers(nint toastPtr, ToastKey? trackedKey, long trackedOrder)
    {
        using var toast = new ScopedComWrapper<IToastNotification>(s_comWrappers, toastPtr);
        if (toast.Instance is null)
        {
            return;
        }

        if (trackedKey is { } key)
        {
            var dismissedHandler = new ToastDismissedHandler(() => UntrackAndReleaseActiveToast(key, trackedOrder));
            nint dismissedUnknown = s_comWrappers.GetOrCreateComInterfaceForObject(
                dismissedHandler,
                CreateComInterfaceFlags.None);
            try
            {
                Guid dismissedIid = WinRtNotificationInterop.IidToastDismissedEventHandler;
                if (Marshal.QueryInterface(dismissedUnknown, in dismissedIid, out nint rawDismissedPtr) >= 0
                    && rawDismissedPtr != nint.Zero)
                {
                    using var dismissedHandlerPtr = new ScopedComPtr(rawDismissedPtr);
                    _ = toast.Instance.AddDismissed(dismissedHandlerPtr.Pointer, out _);
                }
            }
            finally
            {
                Marshal.Release(dismissedUnknown);
            }
        }

        var failedHandler = new ToastFailedHandler();
        nint failedUnknown = s_comWrappers.GetOrCreateComInterfaceForObject(
            failedHandler,
            CreateComInterfaceFlags.None);
        try
        {
            Guid failedIid = WinRtNotificationInterop.IidToastFailedEventHandler;
            if (Marshal.QueryInterface(failedUnknown, in failedIid, out nint rawFailedPtr) >= 0
                && rawFailedPtr != nint.Zero)
            {
                using var failedHandlerPtr = new ScopedComPtr(rawFailedPtr);
                _ = toast.Instance.AddFailed(failedHandlerPtr.Pointer, out _);
            }
        }
        finally
        {
            Marshal.Release(failedUnknown);
        }

        if (!_comActivatorRegistered)
        {
            var activatedHandler = new ToastActivatedHandler(HandleActivationArguments);
            nint activatedUnknown = s_comWrappers.GetOrCreateComInterfaceForObject(
                activatedHandler,
                CreateComInterfaceFlags.None);
            try
            {
                Guid activatedIid = WinRtNotificationInterop.IidToastActivatedEventHandler;
                if (Marshal.QueryInterface(activatedUnknown, in activatedIid, out nint rawActivatedPtr) >= 0
                    && rawActivatedPtr != nint.Zero)
                {
                    using var activatedHandlerPtr = new ScopedComPtr(rawActivatedPtr);
                    _ = toast.Instance.AddActivated(activatedHandlerPtr.Pointer, out _);
                }
            }
            finally
            {
                Marshal.Release(activatedUnknown);
            }
        }
    }

    private void HandleActivationArguments(string? arguments)
    {
        if (IsDisposed)
        {
            return;
        }

        Sandvisor.Core.Models.ToastActivationPayload payload = ToastXmlBuilder.ParseActivationArguments(arguments);
        if (_onActionActivated is not null)
        {
            _onActionActivated(payload);
            return;
        }

        _onNotificationActivated(payload.SandboxId);
    }

    private static string NormalizeIdentifier(string value)
    {
        string trimmed = value.Trim();
        return trimmed.Length <= MaxTagOrGroupLength
            ? trimmed
            : trimmed[..MaxTagOrGroupLength];
    }

    private static bool IsCurrentProcessElevated()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    private static string? ResolveOrExtractToastIconPath(string executablePath)
    {
        string? existingAsset = WindowsToastIdentity.ResolveToastIconPath(executablePath);
        if (!string.IsNullOrWhiteSpace(existingAsset))
        {
            return existingAsset;
        }

        try
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData))
            {
                return null;
            }

            string cacheDir = Path.Combine(localAppData, "Sandvisor");
            Directory.CreateDirectory(cacheDir);
            string cachedIconPath = Path.Combine(cacheDir, "toast-icon.png");

            Assembly assembly = typeof(WinRtToastNotificationService).Assembly;
            using Stream? resourceStream = assembly.GetManifestResourceStream(EmbeddedToastIconResourceName);
            if (resourceStream is null)
            {
                return File.Exists(cachedIconPath) ? cachedIconPath : null;
            }

            if (!File.Exists(cachedIconPath) || new FileInfo(cachedIconPath).Length != resourceStream.Length)
            {
                using FileStream output = File.Create(cachedIconPath);
                resourceStream.CopyTo(output);
            }

            return cachedIconPath;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    [GeneratedComClass]
    private sealed partial class ToastNotificationClassFactory(Action<string?> onActivated) : IClassFactory, IAgileObject
    {
        public int CreateInstance(nint pUnkOuter, in Guid riid, out nint ppvObject)
        {
            ppvObject = nint.Zero;
            if (pUnkOuter != nint.Zero)
            {
                return WinRtNotificationInterop.ClassENoAggregation;
            }

            var activator = new ToastNotificationActivator(onActivated);
            nint unknown = s_comWrappers.GetOrCreateComInterfaceForObject(
                activator,
                CreateComInterfaceFlags.None);
            try
            {
                Guid requestedIid = riid;
                return Marshal.QueryInterface(unknown, in requestedIid, out ppvObject);
            }
            finally
            {
                Marshal.Release(unknown);
            }
        }

        public int LockServer(int fLock)
        {
            return WinRtNotificationInterop.SOk;
        }
    }

    [GeneratedComClass]
    private sealed partial class ToastNotificationActivator(Action<string?> onActivated) : INotificationActivationCallback, IAgileObject
    {
        public int Activate(nint appUserModelId, nint invokedArgs, nint data, uint count)
        {
            try
            {
                string? args = invokedArgs != nint.Zero ? Marshal.PtrToStringUni(invokedArgs) : null;
                onActivated(args);
                return WinRtNotificationInterop.SOk;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Warning("Notifications", "Toast COM activation callback failed.", ex);
                return WinRtNotificationInterop.SOk;
            }
        }
    }

    [GeneratedComClass]
    private sealed partial class ToastActivatedHandler(Action<string?> onActivated) : IToastActivatedEventHandler, IAgileObject
    {
        public int Invoke(nint sender, nint args)
        {
            try
            {
                string? launchArgs = null;
                if (args != nint.Zero)
                {
                    Guid activatedArgsIid = WinRtNotificationInterop.IidToastActivatedEventArgs;
                    if (Marshal.QueryInterface(args, in activatedArgsIid, out nint rawActivatedPtr) >= 0
                        && rawActivatedPtr != nint.Zero)
                    {
                        using var activatedPtr = new ScopedComPtr(rawActivatedPtr);
                        using var activated = new ScopedComWrapper<IToastActivatedEventArgs>(s_comWrappers, activatedPtr.Pointer);
                        if (activated.Instance is not null
                            && activated.Instance.GetArguments(out nint hstring) >= 0
                            && hstring != nint.Zero)
                        {
                            try
                            {
                                launchArgs = WinRtNotificationInterop.HStringToManagedString(hstring);
                            }
                            finally
                            {
                                _ = WinRtNotificationInterop.WindowsDeleteString(hstring);
                            }
                        }
                    }
                }

                onActivated(launchArgs);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Warning("Notifications", "In-process toast activation handler failed.", ex);
            }

            return WinRtNotificationInterop.SOk;
        }
    }

    private readonly record struct ToastKey(string Group, string Tag);

    private sealed class ActiveToastEntry(long order, nint toastPtr, nint notifierPtr)
    {
        private nint _toastPtr = toastPtr;
        private nint _notifierPtr = notifierPtr;

        public long Order { get; } = order;

        public nint ToastPtr => Volatile.Read(ref _toastPtr);

        public nint NotifierPtr => Volatile.Read(ref _notifierPtr);

        public void Release()
        {
            nint toast = Interlocked.Exchange(ref _toastPtr, nint.Zero);
            if (toast != nint.Zero)
            {
                Marshal.Release(toast);
            }

            nint notifier = Interlocked.Exchange(ref _notifierPtr, nint.Zero);
            if (notifier != nint.Zero)
            {
                Marshal.Release(notifier);
            }
        }
    }

    [GeneratedComClass]
    internal sealed partial class ToastDismissedHandler(Action onDismissed) : IToastDismissedEventHandler, IAgileObject
    {
        public int Invoke(nint sender, nint args)
        {
            try
            {
                onDismissed();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Debug("Notifications", $"Toast dismissed event handler failed: {ex.Message}");
            }

            return WinRtNotificationInterop.SOk;
        }
    }

    [GeneratedComClass]
    private sealed partial class ToastFailedHandler : IToastFailedEventHandler, IAgileObject
    {
        public int Invoke(nint sender, nint args)
        {
            try
            {
                if (args != nint.Zero)
                {
                    using var failedArgs = new ScopedComWrapper<IToastFailedEventArgs>(s_comWrappers, args);
                    if (failedArgs.Instance is not null && failedArgs.Instance.GetErrorCode(out int errorCode) >= 0)
                    {
                        AppDiagnostics.Warning("Notifications", $"Windows toast notification failed asynchronously (hr=0x{errorCode:X8}).");
                    }
                }
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                AppDiagnostics.Warning("Notifications", "Toast failed event handler threw an exception.", ex);
            }

            return WinRtNotificationInterop.SOk;
        }
    }
}
