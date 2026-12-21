using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace Sandvisor.App.Services;

/// <summary>
/// Zero-dependency Native AOT WinRT COM ABI bindings for Windows 11 <c>Windows.UI.Notifications</c>,
/// <c>Windows.Data.Xml.Dom</c>, and <c>INotificationActivationCallback</c>.
/// Interface IIDs and vtable orders match Windows SDK 10.0.26100.0 headers.
/// </summary>
internal static partial class WinRtNotificationInterop
{
    public const int SOk = 0;
    public const int SFalse = 1;
    public const int RpcEChangedMode = unchecked((int)0x80010106);
    public const int ClassENoAggregation = unchecked((int)0x80040110);
    public const int EPointer = unchecked((int)0x80004003);

    public const uint RoInitMultithreaded = 1;
    public const uint ClsctxLocalServer = 0x4;
    public const uint RegclsMultipleUse = 0x1;

    public const int NotificationSettingEnabled = 0;
    public const int NotificationUpdateResultSucceeded = 0;
    public const int NotificationUpdateResultNotFound = 2;

    public const string RuntimeClassXmlDocument = "Windows.Data.Xml.Dom.XmlDocument";
    public const string RuntimeClassToastNotificationManager = "Windows.UI.Notifications.ToastNotificationManager";
    public const string RuntimeClassToastNotification = "Windows.UI.Notifications.ToastNotification";
    public const string RuntimeClassNotificationData = "Windows.UI.Notifications.NotificationData";

    public static readonly Guid IidXmlDocument = new("F7F3A506-1E87-42D6-BCFB-B8C809FA5494");
    public static readonly Guid IidXmlDocumentIO = new("6CD0E74E-EE65-4489-9EBF-CA43E87BA637");
    public static readonly Guid IidToastNotificationManagerStatics = new("50AC103F-D235-4598-BBEF-98FE4D1A3AD4");
    public static readonly Guid IidToastNotificationManagerStatics2 = new("7AB93C52-0E48-4750-BA9D-1A4113981847");
    public static readonly Guid IidToastNotifier2 = new("354389C6-7C01-4BD5-9C20-604340CD2B74");
    public static readonly Guid IidToastNotificationFactory = new("04124B20-82C6-4229-B109-FD9ED4662B53");
    public static readonly Guid IidToastNotification2 = new("9DFB9FD1-143A-490E-90BF-B9FBA7132DE7");
    public static readonly Guid IidToastNotification4 = new("15154935-28EA-4727-88E9-C58680E2D118");
    public static readonly Guid IidNotificationData = new("9FFD2312-9D6A-4AAF-B6AC-FF17F0C1F280");
    public static readonly Guid IidToastActivatedEventArgs = new("E3BF92F3-C197-436F-8265-0625824F8DAC");
    public static readonly Guid IidToastActivatedEventHandler = new("AB54DE2D-97D9-5528-B6AD-105AFE156530");
    public static readonly Guid IidToastDismissedEventHandler = new("61C2402F-0ED0-5A18-AB69-59F4AA99A368");
    public static readonly Guid IidToastFailedEventHandler = new("95E3E803-C969-5E3A-9753-EA2AD22A9A33");

    [LibraryImport("combase.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int RoInitialize(uint initType);

    [LibraryImport("combase.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial void RoUninitialize();

    [LibraryImport("combase.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int CoIncrementMTAUsage(out nint pCookie);

    [LibraryImport("combase.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int CoDecrementMTAUsage(nint cookie);

    [LibraryImport("combase.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int RoGetActivationFactory(nint activatableClassId, in Guid iid, out nint factory);

    [LibraryImport("combase.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int RoActivateInstance(nint activatableClassId, out nint instance);

    [LibraryImport("combase.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int WindowsCreateString(string sourceString, uint length, out nint hstring);

    [LibraryImport("combase.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int WindowsDeleteString(nint hstring);

    [LibraryImport("combase.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static unsafe partial char* WindowsGetStringRawBuffer(nint hstring, out uint length);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int CoRegisterClassObject(
        in Guid rclsid,
        nint pUnk,
        uint dwClsContext,
        uint flags,
        out uint lpdwRegister);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial int CoRevokeClassObject(uint dwRegister);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    public static unsafe string HStringToManagedString(nint hstring)
    {
        if (hstring == nint.Zero)
        {
            return string.Empty;
        }

        char* buffer = WindowsGetStringRawBuffer(hstring, out uint length);
        return buffer is not null && length > 0
            ? new string(buffer, 0, (int)length)
            : string.Empty;
    }
}

internal ref struct ScopedHString
{
    private nint _handle;

    public ScopedHString(string? value)
    {
        _handle = nint.Zero;
        if (string.IsNullOrEmpty(value))
        {
            return;
        }

        int hr = WinRtNotificationInterop.WindowsCreateString(value, (uint)value.Length, out _handle);
        if (hr < 0)
        {
            Marshal.ThrowExceptionForHR(hr);
        }
    }

    public readonly nint Handle => _handle;

    public void Dispose()
    {
        if (_handle != nint.Zero)
        {
            _ = WinRtNotificationInterop.WindowsDeleteString(_handle);
            _handle = nint.Zero;
        }
    }
}

internal ref struct ScopedComPtr
{
    private nint _pointer;

    public ScopedComPtr(nint pointer)
    {
        _pointer = pointer;
    }

    public readonly nint Pointer => _pointer;

    public void Dispose()
    {
        if (_pointer != nint.Zero)
        {
            Marshal.Release(_pointer);
            _pointer = nint.Zero;
        }
    }
}

internal ref struct ScopedComWrapper<TInterface>
    where TInterface : class
{
    private ComObject? _comObject;

    public ScopedComWrapper(StrategyBasedComWrappers wrappers, nint rawPointer)
    {
        if (rawPointer == nint.Zero)
        {
            return;
        }

        object wrapped = wrappers.GetOrCreateObjectForComInstance(
            rawPointer,
            CreateObjectFlags.UniqueInstance);
        _comObject = wrapped as ComObject;
        Instance = wrapped as TInterface;
        if (Instance is null)
        {
            _comObject?.FinalRelease();
            _comObject = null;
        }
    }

    public TInterface? Instance { get; }

    public void Dispose()
    {
        _comObject?.FinalRelease();
        _comObject = null;
    }
}

internal ref struct ScopedWinRtApartment
{
    private bool _shouldUninitialize;

    public int Initialize()
    {
        int hr = WinRtNotificationInterop.RoInitialize(WinRtNotificationInterop.RoInitMultithreaded);
        if (hr is WinRtNotificationInterop.SOk or WinRtNotificationInterop.SFalse)
        {
            _shouldUninitialize = true;
            return WinRtNotificationInterop.SOk;
        }

        if (hr == WinRtNotificationInterop.RpcEChangedMode)
        {
            // Thread is already initialized as STA (e.g., Avalonia UI thread); WinRT calls are valid.
            _shouldUninitialize = false;
            return WinRtNotificationInterop.SOk;
        }

        return hr;
    }

    public void Dispose()
    {
        if (_shouldUninitialize)
        {
            WinRtNotificationInterop.RoUninitialize();
            _shouldUninitialize = false;
        }
    }
}

[GeneratedComInterface]
[Guid("AF86E2E0-B12D-4C6A-9C5A-D7AA65101E90")]
internal partial interface IInspectable
{
    [PreserveSig]
    int GetIids(out uint iidCount, out nint iids);

    [PreserveSig]
    int GetRuntimeClassName(out nint className);

    [PreserveSig]
    int GetTrustLevel(out int trustLevel);
}

[GeneratedComInterface]
[Guid("94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90")]
internal partial interface IAgileObject
{
}

[GeneratedComInterface]
[Guid("00000001-0000-0000-C000-000000000046")]
internal partial interface IClassFactory
{
    [PreserveSig]
    int CreateInstance(nint pUnkOuter, in Guid riid, out nint ppvObject);

    [PreserveSig]
    int LockServer(int fLock);
}

[GeneratedComInterface]
[Guid("53E31837-6600-4A81-9395-75CFFE746F94")]
internal partial interface INotificationActivationCallback
{
    [PreserveSig]
    int Activate(nint appUserModelId, nint invokedArgs, nint data, uint count);
}

[GeneratedComInterface]
[Guid("6CD0E74E-EE65-4489-9EBF-CA43E87BA637")]
internal partial interface IXmlDocumentIO : IInspectable
{
    [PreserveSig]
    int LoadXml(nint xml);

    [PreserveSig]
    int LoadXmlWithSettings(nint xml, nint loadSettings);

    [PreserveSig]
    int SaveToFileAsync(nint file, out nint asyncInfo);
}

[GeneratedComInterface]
[Guid("50AC103F-D235-4598-BBEF-98FE4D1A3AD4")]
internal partial interface IToastNotificationManagerStatics : IInspectable
{
    [PreserveSig]
    int CreateToastNotifier(out nint result);

    [PreserveSig]
    int CreateToastNotifierWithId(nint applicationId, out nint result);

    [PreserveSig]
    int GetTemplateContent(int type, out nint result);
}

[GeneratedComInterface]
[Guid("7AB93C52-0E48-4750-BA9D-1A4113981847")]
internal partial interface IToastNotificationManagerStatics2 : IInspectable
{
    [PreserveSig]
    int GetHistory(out nint value);
}

[GeneratedComInterface]
[Guid("5CADDC63-01D3-4C97-986F-0533483FEE14")]
internal partial interface IToastNotificationHistory : IInspectable
{
    [PreserveSig]
    int RemoveGroup(nint group);

    [PreserveSig]
    int RemoveGroupWithId(nint group, nint applicationId);

    [PreserveSig]
    int RemoveGroupedTagWithId(nint tag, nint group, nint applicationId);

    [PreserveSig]
    int RemoveGroupedTag(nint tag, nint group);

    [PreserveSig]
    int Remove(nint tag);

    [PreserveSig]
    int Clear();

    [PreserveSig]
    int ClearWithId(nint applicationId);
}

[GeneratedComInterface]
[Guid("75927B93-03F3-41EC-91D3-6E5BAC1B38E7")]
internal partial interface IToastNotifier : IInspectable
{
    [PreserveSig]
    int Show(nint notification);

    [PreserveSig]
    int Hide(nint notification);

    [PreserveSig]
    int GetSetting(out int value);

    [PreserveSig]
    int AddToSchedule(nint scheduledToast);

    [PreserveSig]
    int RemoveFromSchedule(nint scheduledToast);

    [PreserveSig]
    int GetScheduledToastNotifications(out nint result);
}

[GeneratedComInterface]
[Guid("354389C6-7C01-4BD5-9C20-604340CD2B74")]
internal partial interface IToastNotifier2 : IInspectable
{
    [PreserveSig]
    int UpdateWithTagAndGroup(nint data, nint tag, nint group, out int result);

    [PreserveSig]
    int UpdateWithTag(nint data, nint tag, out int result);
}

[GeneratedComInterface]
[Guid("04124B20-82C6-4229-B109-FD9ED4662B53")]
internal partial interface IToastNotificationFactory : IInspectable
{
    [PreserveSig]
    int CreateToastNotification(nint content, out nint value);
}

[GeneratedComInterface]
[Guid("997E2675-059E-4E60-8B06-1760917C8B80")]
internal partial interface IToastNotification : IInspectable
{
    [PreserveSig]
    int GetContent(out nint value);

    [PreserveSig]
    int PutExpirationTime(nint value);

    [PreserveSig]
    int GetExpirationTime(out nint value);

    [PreserveSig]
    int AddDismissed(nint handler, out long token);

    [PreserveSig]
    int RemoveDismissed(long token);

    [PreserveSig]
    int AddActivated(nint handler, out long token);

    [PreserveSig]
    int RemoveActivated(long token);

    [PreserveSig]
    int AddFailed(nint handler, out long token);

    [PreserveSig]
    int RemoveFailed(long token);
}

[GeneratedComInterface]
[Guid("9DFB9FD1-143A-490E-90BF-B9FBA7132DE7")]
internal partial interface IToastNotification2 : IInspectable
{
    [PreserveSig]
    int PutTag(nint value);

    [PreserveSig]
    int GetTag(out nint value);

    [PreserveSig]
    int PutGroup(nint value);

    [PreserveSig]
    int GetGroup(out nint value);

    [PreserveSig]
    int PutSuppressPopup(byte value);

    [PreserveSig]
    int GetSuppressPopup(out byte value);
}

[GeneratedComInterface]
[Guid("15154935-28EA-4727-88E9-C58680E2D118")]
internal partial interface IToastNotification4 : IInspectable
{
    [PreserveSig]
    int GetData(out nint value);

    [PreserveSig]
    int PutData(nint value);

    [PreserveSig]
    int GetPriority(out int value);

    [PreserveSig]
    int PutPriority(int value);
}

[GeneratedComInterface]
[Guid("9FFD2312-9D6A-4AAF-B6AC-FF17F0C1F280")]
internal partial interface INotificationData : IInspectable
{
    [PreserveSig]
    int GetValues(out nint value);

    [PreserveSig]
    int GetSequenceNumber(out uint value);

    [PreserveSig]
    int PutSequenceNumber(uint value);
}

[GeneratedComInterface]
[Guid("F6D1F700-49C2-52AE-8154-826F9908773C")]
internal partial interface IMapHString : IInspectable
{
    [PreserveSig]
    int Lookup(nint key, out nint result);

    [PreserveSig]
    int GetSize(out uint result);

    [PreserveSig]
    int HasKey(nint key, out byte result);

    [PreserveSig]
    int GetView(out nint result);

    [PreserveSig]
    int Insert(nint key, nint value, out byte replaced);

    [PreserveSig]
    int Remove(nint key);

    [PreserveSig]
    int Clear();
}

[GeneratedComInterface]
[Guid("E3BF92F3-C197-436F-8265-0625824F8DAC")]
internal partial interface IToastActivatedEventArgs : IInspectable
{
    [PreserveSig]
    int GetArguments(out nint value);
}

[GeneratedComInterface]
[Guid("35176862-CFD4-44F8-AD64-F500FD896C3B")]
internal partial interface IToastFailedEventArgs : IInspectable
{
    [PreserveSig]
    int GetErrorCode(out int value);
}

[GeneratedComInterface]
[Guid("AB54DE2D-97D9-5528-B6AD-105AFE156530")]
internal partial interface IToastActivatedEventHandler
{
    [PreserveSig]
    int Invoke(nint sender, nint args);
}

[GeneratedComInterface]
[Guid("61C2402F-0ED0-5A18-AB69-59F4AA99A368")]
internal partial interface IToastDismissedEventHandler
{
    [PreserveSig]
    int Invoke(nint sender, nint args);
}

[GeneratedComInterface]
[Guid("95E3E803-C969-5E3A-9753-EA2AD22A9A33")]
internal partial interface IToastFailedEventHandler
{
    [PreserveSig]
    int Invoke(nint sender, nint args);
}
