using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using MSTSCLib;
using Sandvisor.Core.Diagnostics;
using BinaryString = MsRdpEx.Interop.BinaryString;

namespace Sandvisor.App.Rail;

/// <summary>
/// Pure native Win32 hidden ActiveX host for headless Multi-Monitor RAIL sessions.
/// Hosts <c>mstscax.dll</c> (via <c>MsRdpEx.dll</c> <c>RdpOleHost</c>) inside an unshown,
/// DWM-cloaked <c>WS_POPUP</c> container HWND anchored at the primary monitor origin (0, 0)
/// without any Avalonia <c>Window</c> or <c>SetUiActive</c> activation so <c>mstscax.dll</c>
/// cannot pop visible host chrome or escape to monitor #1 when paired with
/// <c>ContainerHandledFullScreen = 1</c>, while <c>MonitorFromWindow(..., MONITOR_DEFAULTTONULL)</c>
/// resolves the active primary monitor for DPI scaling and dynamic display sync.
/// </summary>
public sealed partial class NativeHiddenRailHost : IDisposable
{
    private const string HostWindowClassName = "SandvisorNativeRailHostClass";
    private const string AxNameEnvironmentVariable = "MSRDPEX_AXNAME";
    private const string DefaultAxName = "mstsc";

    // Anchor the unshown, DWM-cloaked container at the Win32 primary monitor origin (0, 0)
    // so mstscax.dll's MonitorFromWindow(hwnd, MONITOR_DEFAULTTONULL) resolves the active
    // primary display for DPI scaling, physical dimensions, and single-monitor display sync.
    private const int HostWindowX = 0;
    private const int HostWindowY = 0;
    private const int HostWindowWidth = 200;
    private const int HostWindowHeight = 200;

    private const uint WsPopup = 0x80000000u;
    private const uint WsClipSiblings = 0x04000000u;
    private const uint WsClipChildren = 0x02000000u;
    private const uint WsExToolWindow = 0x00000080u;
    private const uint WsExNoActivate = 0x08000000u;
    private const uint DwmwaCloak = 13u;
    private const int ErrorClassAlreadyExists = 1410;

    private static readonly Guid s_clsidMsRdpExAx = new("A0C63C30-F08D-4AB4-907C-34905D770C7D");
    private static readonly Guid s_iidIUnknown = new("00000000-0000-0000-C000-000000000046");
    private static readonly Guid s_iidIClassFactory = new("00000001-0000-0000-C000-000000000046");

    private static readonly Lock s_classRegistrationLock = new();
    private static readonly Lock s_nativeActivationLock = new();

    private static bool s_classRegistered;
    private static nint s_msRdpExModule;
    private static string? s_loadedLibraryPath;
    private static unsafe delegate* unmanaged[Stdcall]<Guid*, Guid*, nint*, int> s_dllGetClassObject;
    private static unsafe delegate* unmanaged[Stdcall]<nint, nint, NativeRect*, nint*, int> s_rdpOleHostAttach;
    private static unsafe delegate* unmanaged[Stdcall]<nint, void> s_rdpOleHostRelease;

    private readonly RollingDiagnosticLogger? _diagnosticLogger;
    private readonly string _sandboxId;

    private nint _hostHwnd;
    private nint _oleHost;
    private ComObject? _ownedComObject;
    private IMsRdpClient10? _client;
    private bool _oleInitialized;
    private bool _disposed;

    public NativeHiddenRailHost(RollingDiagnosticLogger? diagnosticLogger = null, string? sandboxId = null)
    {
        _diagnosticLogger = diagnosticLogger;
        _sandboxId = string.IsNullOrWhiteSpace(sandboxId) ? "default" : sandboxId;
    }

    public nint HostWindowHandle => _hostHwnd;

    public IMsRdpClient10? Client => _client;

    public unsafe void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_hostHwnd != nint.Zero || _client is not null)
        {
            throw new InvalidOperationException("NativeHiddenRailHost has already been started.");
        }

        try
        {
            string libraryPath = ResolveMsRdpExLibraryPath();
            EnsureWindowClassRegistered();

            int oleHr = OleInitialize(nint.Zero);
            if (oleHr < 0)
            {
                Marshal.ThrowExceptionForHR(oleHr);
            }

            // Every successful OleInitialize (both S_OK and S_FALSE) increments this thread's OLE refcount
            // and must be balanced 1-to-1 by OleUninitialize on this same STA thread.
            _oleInitialized = true;

            _hostHwnd = CreateWindowExW(
                WsExToolWindow | WsExNoActivate,
                HostWindowClassName,
                $"Sandvisor Native RAIL Host ({_sandboxId})",
                WsPopup | WsClipChildren | WsClipSiblings,
                HostWindowX,
                HostWindowY,
                HostWindowWidth,
                HostWindowHeight,
                nint.Zero,
                nint.Zero,
                GetModuleHandleW(null),
                nint.Zero);

            if (_hostHwnd == nint.Zero)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create native hidden RAIL host window.");
            }

            int cloaked = 1;
            int cloakHr = DwmSetWindowAttribute(_hostHwnd, DwmwaCloak, ref cloaked, sizeof(int));
            _diagnosticLogger?.Debug(
                "NativeRailHost",
                $"Created hidden host HWND=0x{_hostHwnd:X} for sandbox='{_sandboxId}' at ({HostWindowX},{HostWindowY}) {HostWindowWidth}x{HostWindowHeight}, DWMWA_CLOAK hr=0x{cloakHr:X8}.");

            nint controlPtr;
            lock (s_nativeActivationLock)
            {
                EnsureNativeExportsLoaded(libraryPath);
                controlPtr = CreateRdpControlInstanceLocked();
            }

            try
            {
                var bounds = new NativeRect
                {
                    Left = 0,
                    Top = 0,
                    Right = HostWindowWidth,
                    Bottom = HostWindowHeight,
                };

                nint oleHost = nint.Zero;
                int attachHr = s_rdpOleHostAttach(controlPtr, _hostHwnd, &bounds, &oleHost);
                if (attachHr < 0)
                {
                    Marshal.ThrowExceptionForHR(attachHr);
                }

                _oleHost = oleHost;

                // Do NOT call MsRdpEx_RdpOleHost_SetUiActive(1); headless RAIL stays UI-inactive.
                // Use UniqueComInterfaceMarshaller so ComObject.FinalRelease() synchronously releases the
                // STA-affine control on this thread before DestroyWindow and OleUninitialize.
                object? rawClient = UniqueComInterfaceMarshaller<object>.ConvertToManaged((void*)controlPtr);
                if (rawClient is null)
                {
                    throw new InvalidOperationException("The ActiveX host returned an empty RDP control instance.");
                }

                _ownedComObject = rawClient as ComObject;
                _client = ProxyObject.Pack<IMsRdpClient10>(rawClient)
                    ?? throw new InvalidOperationException("The hosted control does not implement IMsRdpClient10.");
            }
            finally
            {
                UniqueComInterfaceMarshaller<object>.Free((void*)controlPtr);
            }

            _diagnosticLogger?.Debug(
                "NativeRailHost",
                $"Attached MsRdpEx RdpOleHost=0x{_oleHost:X} to HWND=0x{_hostHwnd:X} for sandbox='{_sandboxId}' (MsRdpEx='{libraryPath}').");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _diagnosticLogger?.Error(
                "NativeRailHost",
                $"Failed to start native hidden RAIL host for sandbox='{_sandboxId}'.",
                ex);
            DisposeNativeResources();
            throw;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        DisposeNativeResources();
    }

    internal static void DisableServerRedirectionPduProcessingFailClosed(
        IMsRdpExtendedSettings extended,
        RollingDiagnosticLogger? diagnosticLogger = null)
    {
        ArgumentNullException.ThrowIfNull(extended);

        try
        {
            object? corePropsObj = extended.GetProperty(new BinaryString("CoreProperties"));
            if (corePropsObj is null
                || !MSTSCLibExtensions.TryGetInterface(corePropsObj, out IMsRdpExtendedSettings? coreProperties)
                || coreProperties is null)
            {
                throw new InvalidOperationException(
                    "RDP CoreProperties interface is unavailable on mstscax; refusing to connect because Server Redirection PDU processing cannot be disabled.");
            }

            coreProperties.SetProperty(new BinaryString("EnableServerRedirectionPduProcessing"), false);
            object? readback = coreProperties.GetProperty(new BinaryString("EnableServerRedirectionPduProcessing"));
            bool stillEnabled = readback is null || Convert.ToBoolean(readback, CultureInfo.InvariantCulture);
            if (stillEnabled)
            {
                throw new InvalidOperationException(
                    "RDP CoreProperties.EnableServerRedirectionPduProcessing readback did not confirm false; refusing to connect.");
            }

            // Fail closed against unsolicited guest MULTITRANSPORT_REQUEST PDUs that would otherwise
            // cause mstscax to emit host RDPEUDP UDP datagrams over loopback.
            coreProperties.SetProperty(new BinaryString("UseMultiTransports"), false);
            object? multiTransportReadback = coreProperties.GetProperty(new BinaryString("UseMultiTransports"));
            bool multiTransportStillEnabled = multiTransportReadback is null
                || Convert.ToBoolean(multiTransportReadback, CultureInfo.InvariantCulture);
            if (multiTransportStillEnabled)
            {
                throw new InvalidOperationException(
                    "RDP CoreProperties.UseMultiTransports readback did not confirm false; refusing to connect.");
            }

            coreProperties.SetProperty(new BinaryString("DisableUDPTransport"), true);
            object? disableUdpReadback = coreProperties.GetProperty(new BinaryString("DisableUDPTransport"));
            bool udpDisabledConfirmed = disableUdpReadback is not null
                && Convert.ToBoolean(disableUdpReadback, CultureInfo.InvariantCulture);
            if (!udpDisabledConfirmed)
            {
                throw new InvalidOperationException(
                    "RDP CoreProperties.DisableUDPTransport readback did not confirm true; refusing to connect.");
            }
        }
        catch (Exception ex) when (ex is COMException or InvalidCastException or FormatException or NotSupportedException)
        {
            diagnosticLogger?.Error(
                "RailSession",
                "Failed to disable CoreProperties.EnableServerRedirectionPduProcessing on mstscax; refusing to connect.",
                ex);
            throw new InvalidOperationException(
                $"Failed to disable RDP Server Redirection PDU processing on mstscax: {ex.Message}",
                ex);
        }
    }

    private static string ResolveMsRdpExLibraryPath()
    {
        string baseDir = AppContext.BaseDirectory;
        string directPath = Path.Combine(baseDir, "MsRdpEx.dll");
        if (File.Exists(directPath))
        {
            return Path.GetFullPath(directPath);
        }

        string arch = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X86 => "x86",
            Architecture.X64 => "x64",
            Architecture.Arm64 => "arm64",
            _ => RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(),
        };

        string runtimePath = Path.Combine(baseDir, "runtimes", $"win-{arch}", "native", "MsRdpEx.dll");
        if (File.Exists(runtimePath))
        {
            return Path.GetFullPath(runtimePath);
        }

        throw new FileNotFoundException(
            $"MsRdpEx.dll is required to host the RDP ActiveX control. Checked '{directPath}' and '{runtimePath}'.",
            directPath);
    }

    private static void EnsureWindowClassRegistered()
    {
        lock (s_classRegistrationLock)
        {
            if (s_classRegistered)
            {
                return;
            }

            unsafe
            {
                fixed (char* classNamePtr = HostWindowClassName)
                {
                    var wc = new WndClassExW
                    {
                        Size = (uint)sizeof(WndClassExW),
                        WndProc = &HostWndProc,
                        Instance = GetModuleHandleW(null),
                        ClassName = classNamePtr,
                    };

                    ushort atom = RegisterClassExW(in wc);
                    if (atom == 0)
                    {
                        int lastError = Marshal.GetLastWin32Error();
                        if (lastError != ErrorClassAlreadyExists)
                        {
                            throw new Win32Exception(lastError, "Failed to register SandvisorNativeRailHostClass.");
                        }
                    }
                }
            }

            s_classRegistered = true;
        }
    }

    private static unsafe void EnsureNativeExportsLoaded(string libraryPath)
    {
        string normalizedPath = Path.GetFullPath(libraryPath);
        if (s_msRdpExModule != nint.Zero)
        {
            if (!string.Equals(s_loadedLibraryPath, normalizedPath, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"MsRdpEx.dll is already loaded from '{s_loadedLibraryPath}' and cannot also be loaded from '{normalizedPath}'.");
            }

            return;
        }

        nint module = NativeLibrary.Load(normalizedPath);
        try
        {
            nint dllGetClassObjectPtr = NativeLibrary.GetExport(module, "DllGetClassObject");
            nint attachPtr = NativeLibrary.GetExport(module, "MsRdpEx_RdpOleHost_Attach");
            nint releasePtr = NativeLibrary.GetExport(module, "MsRdpEx_RdpOleHost_Release");

            s_dllGetClassObject = (delegate* unmanaged[Stdcall]<Guid*, Guid*, nint*, int>)dllGetClassObjectPtr;
            s_rdpOleHostAttach = (delegate* unmanaged[Stdcall]<nint, nint, NativeRect*, nint*, int>)attachPtr;
            s_rdpOleHostRelease = (delegate* unmanaged[Stdcall]<nint, void>)releasePtr;
            s_msRdpExModule = module;
            s_loadedLibraryPath = normalizedPath;
        }
        catch
        {
            NativeLibrary.Free(module);
            throw;
        }
    }

    private static unsafe nint CreateRdpControlInstanceLocked()
    {
        string? previousAxName = Environment.GetEnvironmentVariable(AxNameEnvironmentVariable);
        Environment.SetEnvironmentVariable(AxNameEnvironmentVariable, DefaultAxName);
        try
        {
            Guid clsid = s_clsidMsRdpExAx;
            Guid iidFactory = s_iidIClassFactory;
            nint classFactory = nint.Zero;
            int hr = s_dllGetClassObject(&clsid, &iidFactory, &classFactory);
            if (hr < 0)
            {
                Marshal.ThrowExceptionForHR(hr);
            }

            if (classFactory == nint.Zero)
            {
                throw new InvalidOperationException("MsRdpEx.dll DllGetClassObject returned a null IClassFactory pointer.");
            }

            try
            {
                Guid iidUnknown = s_iidIUnknown;
                nint controlPtr = nint.Zero;
                var createInstanceFn = (delegate* unmanaged[Stdcall]<nint, nint, Guid*, nint*, int>)(*(nint**)classFactory)[3];
                int createHr = createInstanceFn(classFactory, nint.Zero, &iidUnknown, &controlPtr);
                if (createHr < 0)
                {
                    Marshal.ThrowExceptionForHR(createHr);
                }

                if (controlPtr == nint.Zero)
                {
                    throw new InvalidOperationException("IClassFactory::CreateInstance returned a null control pointer.");
                }

                return controlPtr;
            }
            finally
            {
                var releaseFn = (delegate* unmanaged[Stdcall]<nint, uint>)(*(nint**)classFactory)[2];
                _ = releaseFn(classFactory);
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable(AxNameEnvironmentVariable, previousAxName);
        }
    }

    private unsafe void DisposeNativeResources()
    {
        nint oleHost = _oleHost;
        _oleHost = nint.Zero;
        if (oleHost != nint.Zero && s_rdpOleHostRelease is not null)
        {
            try
            {
                s_rdpOleHostRelease(oleHost);
            }
            catch (Exception ex) when (ex is SEHException or AccessViolationException or InvalidOperationException)
            {
                _diagnosticLogger?.Warning(
                    "NativeRailHost",
                    $"MsRdpEx_RdpOleHost_Release failed for sandbox='{_sandboxId}'.",
                    ex);
            }
        }

        _client = null;
        ComObject? ownedComObject = _ownedComObject;
        _ownedComObject = null;
        ownedComObject?.FinalRelease();

        nint hostHwnd = _hostHwnd;
        _hostHwnd = nint.Zero;
        if (hostHwnd != nint.Zero && IsWindow(hostHwnd))
        {
            _ = DestroyWindow(hostHwnd);
        }

        bool didOleUninitialize = false;
        if (_oleInitialized)
        {
            _oleInitialized = false;
            OleUninitialize();
            didOleUninitialize = true;
        }

        _diagnosticLogger?.Debug(
            "NativeRailHost",
            string.Create(
                CultureInfo.InvariantCulture,
                $"Disposed native hidden RAIL host for sandbox='{_sandboxId}' (oleHost=0x{oleHost:X}, hwnd=0x{hostHwnd:X}, oleUninit={didOleUninitialize})."));
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint HostWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct WndClassExW
    {
        public uint Size;
        public uint Style;
        public delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nint> WndProc;
        public int ClassExtra;
        public int WindowExtra;
        public nint Instance;
        public nint Icon;
        public nint Cursor;
        public nint Background;
        public char* MenuName;
        public char* ClassName;
        public nint IconSmall;
    }

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int OleInitialize(nint pvReserved);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void OleUninitialize();

    [LibraryImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DwmSetWindowAttribute(
        nint hwnd,
        uint dwAttribute,
        ref int pvAttribute,
        int cbAttribute);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateWindowExW(
        uint dwExStyle,
        string lpClassName,
        string lpWindowName,
        uint dwStyle,
        int x,
        int y,
        int nWidth,
        int nHeight,
        nint hWndParent,
        nint hMenu,
        nint hInstance,
        nint lpParam);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ushort RegisterClassExW(in WndClassExW lpwcx);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint hWnd);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetModuleHandleW(string? lpModuleName);
}
