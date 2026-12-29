using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;

namespace Sandvisor.App.Rail;

/// <summary>
/// Result summary returned after patching <c>mstscax.dll</c>'s Win32 import tables once per headless RAIL worker.
/// </summary>
internal readonly record struct RailFocusGateInstallResult(
    bool ModuleFound,
    int PatchedSlotCount,
    IReadOnlyList<string> PatchedSymbols,
    IReadOnlyList<string> MissingCoreSymbols);

/// <summary>
/// Surgical, self-process-only IAT Focus Gate for Windows 11 HiDef RAIL sessions hosted inside
/// <c>Sandvisor.App.exe --rail-worker</c>. Patches strictly <c>mstscax.dll</c>'s own <c>USER32.dll</c>
/// and OneCore <c>ntuser</c> API-set import / delay-import table pointers (never inline code pages,
/// never <c>kernel32</c>/<c>GetProcAddress</c>, zero RWX memory) so background AI GUI automation
/// operates live seamless RAIL windows with zero host focus stealing while preserving 100% native
/// human click, Taskbar, <c>Alt+Tab</c>, modal dialog, and UAC takeover.
/// </summary>
internal static unsafe partial class RailFocusGate
{
    private const string MstscaxModuleName = "mstscax.dll";
    private const string RailWindowClassName = "RAIL_WINDOW";
    private const string NativeRailHostClassName = "SandvisorNativeRailHostClass";
    private const string BorderOverlayClassName = "SandvisorBorderOverlayClass";

    private const uint GetModuleHandleExFlagFromAddress = 0x00000004u;
    private const uint GetModuleHandleExFlagPin = 0x00000001u;
    private const uint PageReadWrite = 0x04u;

    private const int GwlStyle = -16;
    private const int GwlExStyle = -20;

    private const uint WsVisible = 0x10000000u;
    private const uint WsDisabled = 0x08000000u;
    private const uint WsChild = 0x40000000u;
    private const uint WsExTopmost = 0x00000008u;
    private const uint WsExAppWindow = 0x00040000u;
    private const uint WsExNoActivate = 0x08000000u;

    private const uint SwpNoSize = 0x0001u;
    private const uint SwpNoMove = 0x0002u;
    private const uint SwpNoZOrder = 0x0004u;
    private const uint SwpNoActivate = 0x0010u;
    private const uint SwpShowWindow = 0x0040u;

    private const int SwHide = 0;
    private const int SwShowNormal = 1;
    private const int SwShowMinimized = 2;
    private const int SwShowMaximized = 3;
    private const int SwShowNoActivate = 4;
    private const int SwShow = 5;
    private const int SwMinimize = 6;
    private const int SwShowMinNoActive = 7;
    private const int SwShowNa = 8;
    private const int SwRestore = 9;
    private const int SwShowDefault = 10;

    private const uint WpfRestoreToMaximized = 0x0002u;
    private const uint AwActivate = 0x00020000u;

    private const uint GwHwndNext = 2u;
    private const uint GwHwndPrev = 3u;
    private const uint GwOwner = 4u;
    private const uint DwmwaCloaked = 14u;
    private const uint ThreadQueryLimitedInformation = 0x0800u;

    private const uint WmActivate = 0x0006u;
    private const uint WmActivateApp = 0x001Cu;
    private const uint WmSetCursor = 0x0020u;
    private const uint WmMouseActivate = 0x0021u;
    private const uint WmWindowPosChanging = 0x0046u;
    private const uint WmStyleChanging = 0x007Cu;
    private const uint WmStyleChanged = 0x007Du;
    private const uint WmNcDestroy = 0x0082u;
    private const uint WmSysCommand = 0x0112u;
    private const uint WmLButtonDown = 0x0201u;
    private const uint WmRButtonDown = 0x0204u;
    private const uint WmMButtonDown = 0x0207u;
    private const uint WmXButtonDown = 0x020Bu;

    private const int WaInactive = 0;
    private const int HtError = -2;
    private const uint ScMaximize = 0xF030u;
    private const uint ScRestore = 0xF120u;
    private const uint IsmexSend = 0x00000001u;
    private const uint IsmexNotify = 0x00000002u;

    private const long DirectClickIntentWindowMs = 250L;
    private const long DisabledModalIntentWindowMs = 500L;
    private const long TaskbarRestoreIntentWindowMs = 1500L;
    private const int MaxWindowWalkIterations = 4096;
    private static readonly nuint s_subclassId = 0x5356_4647u; // "SVFG"

    private static readonly nint s_hwndTop = nint.Zero;
    private static readonly nint s_hwndBottom = new(1);
    private static readonly nint s_hwndTopmost = new(-1);
    private static readonly nint s_hwndNoTopmost = new(-2);

    private static readonly string[] s_coreRequiredSymbols =
    [
        "CreateWindowExW",
        "ShowWindow",
        "SetWindowPos",
        "DeferWindowPos",
        "SetForegroundWindow",
        "SetWindowPlacement",
    ];

    private static readonly Lock s_installLock = new();
    private static readonly uint s_selfPid = (uint)Environment.ProcessId;
    private static readonly ConcurrentDictionary<nint, RailWindowState> s_railWindows = new();
    private static readonly ConcurrentDictionary<nint, HdwpBatchState> s_hdwpBatches = new();

    private static RailFocusGateInstallResult? s_installResult;
    private static FocusGateSharedSection? s_sharedSection;
    private static long s_localStartupLeaseExpiryTickCount64;
    private static long s_processModalIntentUntilTick64;
    private static int s_testOverrideMode; // 0 = normal, 1 = force-on, -1 = force-off

    [ThreadStatic]
    private static int t_inMstscaxManagedOp;

    [ThreadStatic]
    private static bool t_suppressStyleChange;

    [ThreadStatic]
    private static nint t_windowPosChangingAnchor;

    // Original USER32 function pointers captured once during IAT patching.
    private static delegate* unmanaged[Stdcall]<uint, char*, char*, uint, int, int, int, int, nint, nint, nint, nint, nint> s_origCreateWindowExW;
    private static delegate* unmanaged[Stdcall]<nint, int, int> s_origShowWindow;
    private static delegate* unmanaged[Stdcall]<nint, int, int> s_origShowWindowAsync;
    private static delegate* unmanaged[Stdcall]<nint, nint, int, int, int, int, uint, int> s_origSetWindowPos;
    private static delegate* unmanaged[Stdcall]<int, nint> s_origBeginDeferWindowPos;
    private static delegate* unmanaged[Stdcall]<nint, nint, nint, int, int, int, int, uint, nint> s_origDeferWindowPos;
    private static delegate* unmanaged[Stdcall]<nint, int> s_origEndDeferWindowPos;
    private static delegate* unmanaged[Stdcall]<nint, WindowPlacement*, int> s_origSetWindowPlacement;
    private static delegate* unmanaged[Stdcall]<nint, int> s_origSetForegroundWindow;
    private static delegate* unmanaged[Stdcall]<uint, int> s_origAllowSetForegroundWindow;
    private static delegate* unmanaged[Stdcall]<uint, uint, int, int> s_origAttachThreadInput;
    private static delegate* unmanaged[Stdcall]<nint, nint> s_origSetActiveWindow;
    private static delegate* unmanaged[Stdcall]<nint, nint> s_origSetFocus;
    private static delegate* unmanaged[Stdcall]<nint, int> s_origBringWindowToTop;
    private static delegate* unmanaged[Stdcall]<nint, int, void> s_origSwitchToThisWindow;
    private static delegate* unmanaged[Stdcall]<nint, int> s_origOpenIcon;
    private static delegate* unmanaged[Stdcall]<nint, int, int> s_origFlashWindow;
    private static delegate* unmanaged[Stdcall]<nint, int> s_origFlashWindowEx;
    private static delegate* unmanaged[Stdcall]<nint, uint, uint, int> s_origAnimateWindow;
    private static delegate* unmanaged[Stdcall]<nint, int, int, int> s_origSetWindowLongW;
    private static delegate* unmanaged[Stdcall]<nint, int, nint, nint> s_origSetWindowLongPtrW;

    private sealed class RailWindowState
    {
        public volatile bool WantsTopmost;
        public long UserIntentUntilTick64;
    }

    private readonly record struct DeferredWindowPosEntry(
        nint Hwnd,
        nint InsertAfter,
        int X,
        int Y,
        int Cx,
        int Cy,
        uint Flags,
        bool WasClamped);

    private sealed class HdwpBatchState
    {
        public nint LastClampedRailHwnd;
        public bool HadClampedAnchor;
        public List<DeferredWindowPosEntry>? Entries;
    }

    /// <summary>
    /// Attaches the read-only per-sandbox shared Focus Gate section (if provided by <c>Sandvisor.Service</c>)
    /// and optionally arms a Frame-0 local startup lease (for <c>--background</c> attaches).
    /// Must be called BEFORE <c>IMsRdpClient10.Connect()</c>.
    /// </summary>
    internal static void ConfigureSession(
        string? focusGateSectionName,
        bool startInBackground,
        RollingDiagnosticLogger? diagnosticLogger = null)
    {
        if (startInBackground)
        {
            ArmLocalStartupLease(TimeSpan.FromSeconds(FocusGateSharedSection.DefaultLeaseSeconds));
        }

        FocusGateSharedSection? opened = null;
        if (!string.IsNullOrWhiteSpace(focusGateSectionName))
        {
            try
            {
                opened = FocusGateSharedSection.OpenReadOnly(focusGateSectionName);
                diagnosticLogger?.Debug(
                    "RailFocusGate",
                    $"Mapped read-only Focus Gate shared section '{opened.SectionName}' (active={opened.IsFocusGateActive()}).");
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or UnauthorizedAccessException or InvalidDataException or ArgumentException)
            {
                diagnosticLogger?.Warning(
                    "RailFocusGate",
                    $"Failed to open Focus Gate shared section '{focusGateSectionName}'; falling back to local lease only: {ex.Message}");
            }
        }

        FocusGateSharedSection? previous = Interlocked.Exchange(ref s_sharedSection, opened);
        previous?.Dispose();
    }

    internal static void ArmLocalStartupLease(TimeSpan duration)
    {
        long durationMs = Math.Clamp((long)duration.TotalMilliseconds, 1000L, 3_600_000L);
        long candidate = unchecked(Environment.TickCount64 + durationMs);
        if (candidate == 0)
        {
            candidate = 1;
        }

        while (true)
        {
            long current = Volatile.Read(ref s_localStartupLeaseExpiryTickCount64);
            if (current != 0 && unchecked(current - candidate) >= 0)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref s_localStartupLeaseExpiryTickCount64, candidate, current) == current)
            {
                return;
            }
        }
    }

    /// <summary>
    /// Releases the mapped Focus Gate shared section and resets transient per-session state after
    /// <c>mstscax.dll</c> disconnects and tears down its RAIL windows.
    /// </summary>
    internal static void DetachSession()
    {
        Volatile.Write(ref s_localStartupLeaseExpiryTickCount64, 0L);
        Volatile.Write(ref s_processModalIntentUntilTick64, 0L);
        FocusGateSharedSection? previous = Interlocked.Exchange(ref s_sharedSection, null);
        previous?.Dispose();
        s_railWindows.Clear();
        s_hdwpBatches.Clear();
    }

    /// <summary>
    /// Patches <c>mstscax.dll</c>'s <c>USER32.dll</c> and <c>ntuser</c> API-set IAT and delay-IAT
    /// slots strictly once per process on the STA thread after <c>NativeHiddenRailHost.Start()</c>
    /// and strictly before <c>IMsRdpClient10.Connect()</c>.
    /// </summary>
    internal static RailFocusGateInstallResult InstallOnce(RollingDiagnosticLogger? diagnosticLogger = null)
    {
        lock (s_installLock)
        {
            if (s_installResult is RailFocusGateInstallResult existing)
            {
                return existing;
            }

            nint moduleBase = GetModuleHandleW(MstscaxModuleName);
            if (moduleBase == nint.Zero)
            {
                var notFound = new RailFocusGateInstallResult(
                    ModuleFound: false,
                    PatchedSlotCount: 0,
                    PatchedSymbols: [],
                    MissingCoreSymbols: [.. s_coreRequiredSymbols]);
                diagnosticLogger?.Warning(
                    "RailFocusGate",
                    "mstscax.dll is not loaded in process; Focus Gate IAT hooks were not installed.");
                return notFound;
            }

            // Pin mstscax.dll so it can never unload and reload unpatched in this worker's lifetime.
            _ = GetModuleHandleExW(
                GetModuleHandleExFlagFromAddress | GetModuleHandleExFlagPin,
                moduleBase,
                out _);

            RailFocusGateInstallResult result = PatchModuleImports(moduleBase);
            s_installResult = result;

            if (result.MissingCoreSymbols.Count > 0)
            {
                diagnosticLogger?.Warning(
                    "RailFocusGate",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Patched {result.PatchedSlotCount} mstscax.dll IAT slot(s), but missing core symbols: {string.Join(", ", result.MissingCoreSymbols)}."));
            }
            else
            {
                diagnosticLogger?.Info(
                    "RailFocusGate",
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"Installed mstscax.dll Focus Gate IAT hooks ({result.PatchedSlotCount} slot(s) patched across {result.PatchedSymbols.Count} symbol(s))."));
            }

            return result;
        }
    }

    internal static void SetTestOverrideForTests(bool? enabled)
    {
        int mode = enabled switch
        {
            true => 1,
            false => -1,
            null => 0,
        };
        Volatile.Write(ref s_testOverrideMode, mode);
    }

    internal static void ClearIntentForTests()
    {
        ClearAllUserIntents();
        s_railWindows.Clear();
        s_hdwpBatches.Clear();
    }

    internal static bool GetWantsTopmostForTest(nint hwnd) => GetWantsTopmost(hwnd);

    internal static bool IsPolicyActive()
    {
        int overrideMode = Volatile.Read(ref s_testOverrideMode);
        if (overrideMode > 0)
        {
            return true;
        }

        if (overrideMode < 0)
        {
            return false;
        }

        FocusGateSharedSection? section = Volatile.Read(ref s_sharedSection);
        if (section is not null && section.IsFocusGateActive())
        {
            return true;
        }

        long localLease = Volatile.Read(ref s_localStartupLeaseExpiryTickCount64);
        return localLease != 0 && unchecked(localLease - Environment.TickCount64) > 0;
    }

    internal static bool ShouldBlockActivation(nint targetHwnd)
    {
        if (!IsPolicyActive())
        {
            return false;
        }

        if (targetHwnd != nint.Zero && !IsGatedWorkerWindow(targetHwnd))
        {
            return false;
        }

        if (IsOurVisibleRailWindowForeground())
        {
            return false;
        }

        long now = Environment.TickCount64;
        long modalUntil = Volatile.Read(ref s_processModalIntentUntilTick64);
        if (modalUntil != 0 && unchecked(modalUntil - now) > 0)
        {
            return false;
        }

        if (targetHwnd != nint.Zero && s_railWindows.TryGetValue(targetHwnd, out RailWindowState? state))
        {
            long hwndUntil = Volatile.Read(ref state.UserIntentUntilTick64);
            if (hwndUntil != 0 && unchecked(hwndUntil - now) > 0)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Resolves a band-safe, non-topmost, non-cloaked host window anchor behind which gated RAIL
    /// windows can be placed without risking <c>WS_EX_TOPMOST</c> promotion, DWM-cloaked UWP
    /// ordering bugs, or jumping above normal host apps. Falls back deterministically to <c>HWND_BOTTOM</c>.
    /// </summary>
    internal static nint ResolveSafeHostAnchor()
    {
        nint shellWindow = GetShellWindow();
        nint fg = GetForegroundWindow();
        if (fg != nint.Zero)
        {
            // Walk owned host dialogs up to their root owner so we never wedge a RAIL window
            // between a host dialog (e.g., Find/Save) and its parent host window.
            nint root = fg;
            for (int depth = 0; depth < 16; depth++)
            {
                nint owner = GetWindow(root, GwOwner);
                if (owner == nint.Zero || owner == root || !IsWindow(owner))
                {
                    break;
                }

                root = owner;
            }

            if (IsEligibleHostAnchor(root, shellWindow))
            {
                return root;
            }
        }

        // Foreground was null, WS_EX_TOPMOST, higher-ZBID Shell/Taskbar, cloaked, or ours:
        // scan top-to-bottom for the highest visible normal non-topmost host window.
        nint candidate = GetTopWindow(nint.Zero);
        for (int i = 0; i < MaxWindowWalkIterations && candidate != nint.Zero; i++)
        {
            if (IsEligibleHostAnchor(candidate, shellWindow))
            {
                return candidate;
            }

            candidate = GetWindow(candidate, GwHwndNext);
        }

        return s_hwndBottom;
    }

    internal static bool IsEligibleHostAnchor(nint hwnd, nint shellWindow)
    {
        if (hwnd == nint.Zero || hwnd == shellWindow || !IsWindow(hwnd))
        {
            return false;
        }

        if (GetWindowProcessId(hwnd) == s_selfPid)
        {
            return false;
        }

        if (!IsWindowVisible(hwnd) || IsIconic(hwnd))
        {
            return false;
        }

        uint exStyle = unchecked((uint)GetWindowLongPtrW(hwnd, GwlExStyle).ToInt64());
        if ((exStyle & WsExTopmost) != 0)
        {
            return false;
        }

        if (IsWindowDwmCloaked(hwnd))
        {
            return false;
        }

        return true;
    }

    // Exposed internally so automated non-privileged integration tests can exercise real Win32 HWNDs directly.
    internal static int ApplyGatedShowWindowForTest(nint hwnd, int nCmdShow)
    {
        if (s_origShowWindow is null)
        {
            s_origShowWindow = (delegate* unmanaged[Stdcall]<nint, int, int>)GetRealUser32Export("ShowWindow");
        }

        if (s_origSetWindowPos is null)
        {
            s_origSetWindowPos = (delegate* unmanaged[Stdcall]<nint, nint, int, int, int, int, uint, int>)GetRealUser32Export("SetWindowPos");
        }

        if (s_origSetWindowLongPtrW is null)
        {
            s_origSetWindowLongPtrW = (delegate* unmanaged[Stdcall]<nint, int, nint, nint>)GetRealUser32Export("SetWindowLongPtrW");
        }

        delegate* unmanaged[Stdcall]<nint, int, int> hook = &HookShowWindow;
        return hook(hwnd, nCmdShow);
    }

    internal static int ApplyGatedSetWindowPosForTest(nint hwnd, nint insertAfter, int x, int y, int cx, int cy, uint flags)
    {
        if (s_origSetWindowPos is null)
        {
            s_origSetWindowPos = (delegate* unmanaged[Stdcall]<nint, nint, int, int, int, int, uint, int>)GetRealUser32Export("SetWindowPos");
        }

        delegate* unmanaged[Stdcall]<nint, nint, int, int, int, int, uint, int> hook = &HookSetWindowPos;
        return hook(hwnd, insertAfter, x, y, cx, cy, flags);
    }

    internal static int ApplyGatedSetForegroundWindowForTest(nint hwnd)
    {
        if (s_origSetForegroundWindow is null)
        {
            s_origSetForegroundWindow = (delegate* unmanaged[Stdcall]<nint, int>)GetRealUser32Export("SetForegroundWindow");
        }

        delegate* unmanaged[Stdcall]<nint, int> hook = &HookSetForegroundWindow;
        return hook(hwnd);
    }

    internal static bool AttachSubclassForTest(nint hwnd)
    {
        return TrackAndSubclassRailWindow(hwnd, wantsTopmost: false);
    }

    private static nint GetRealUser32Export(string name)
    {
        nint user32 = GetModuleHandleW("user32.dll");
        return user32 != nint.Zero && NativeLibrary.TryGetExport(user32, name, out nint addr)
            ? addr
            : nint.Zero;
    }

    private static RailFocusGateInstallResult PatchModuleImports(nint moduleBase)
    {
        var patchedSymbols = new HashSet<string>(StringComparer.Ordinal);
        int patchedSlots = 0;

        byte* basePtr = (byte*)moduleBase;
        var dosHeader = (ImageDosHeader*)basePtr;
        if (dosHeader->Magic != 0x5A4Du) // "MZ"
        {
            return new RailFocusGateInstallResult(true, 0, [], [.. s_coreRequiredSymbols]);
        }

        if (dosHeader->Lfanew <= 0 || dosHeader->Lfanew > 0x0100_0000)
        {
            return new RailFocusGateInstallResult(true, 0, [], [.. s_coreRequiredSymbols]);
        }

        var ntHeaders = (ImageNtHeaders64*)(basePtr + dosHeader->Lfanew);
        if (ntHeaders->Signature != 0x00004550u || ntHeaders->OptionalHeader.Magic != 0x020Bu) // PE\0\0 + PE32+
        {
            return new RailFocusGateInstallResult(true, 0, [], [.. s_coreRequiredSymbols]);
        }

        uint imageSize = ntHeaders->OptionalHeader.SizeOfImage;
        if (imageSize < 0x1000u)
        {
            return new RailFocusGateInstallResult(true, 0, [], [.. s_coreRequiredSymbols]);
        }

        // 1. Standard Import Directory (index 1)
        uint dirCount = Math.Min(ntHeaders->OptionalHeader.NumberOfRvaAndSizes, 16u);
        if (dirCount > 1u)
        {
            ImageDataDirectory importDir = ntHeaders->OptionalHeader.DataDirectory[1];
            if (importDir.VirtualAddress != 0 && IsRvaRangeInBounds(importDir.VirtualAddress, (uint)sizeof(ImageImportDescriptor), imageSize))
            {
                var descriptor = (ImageImportDescriptor*)(basePtr + importDir.VirtualAddress);
                for (int guard = 0; guard < 1024; guard++, descriptor++)
                {
                    if (!IsPointerInBounds((byte*)descriptor, (uint)sizeof(ImageImportDescriptor), basePtr, imageSize))
                    {
                        break;
                    }

                    if (descriptor->Name == 0 && descriptor->FirstThunk == 0)
                    {
                        break;
                    }

                    if (!IsUser32OrNtUserApiSet(basePtr, descriptor->Name, imageSize))
                    {
                        continue;
                    }

                    uint lookupRva = descriptor->OriginalFirstThunk != 0 ? descriptor->OriginalFirstThunk : descriptor->FirstThunk;
                    patchedSlots += PatchThunkArray(basePtr, imageSize, lookupRva, descriptor->FirstThunk, isDelayImport: false, patchedSymbols);
                }
            }
        }

        // 2. Delay-Load Import Directory (index 13)
        if (dirCount > 13u)
        {
            ImageDataDirectory delayDir = ntHeaders->OptionalHeader.DataDirectory[13];
            if (delayDir.VirtualAddress != 0 && IsRvaRangeInBounds(delayDir.VirtualAddress, (uint)sizeof(ImageDelayLoadDescriptor), imageSize))
            {
                var delay = (ImageDelayLoadDescriptor*)(basePtr + delayDir.VirtualAddress);
                for (int guard = 0; guard < 1024; guard++, delay++)
                {
                    if (!IsPointerInBounds((byte*)delay, (uint)sizeof(ImageDelayLoadDescriptor), basePtr, imageSize))
                    {
                        break;
                    }

                    if (delay->DllNameRva == 0 && delay->ImportAddressTableRva == 0)
                    {
                        break;
                    }

                    // Modern MSVC delay-load descriptors set Attributes bit 0 (dlattrRva = 1).
                    if ((delay->Attributes & 1u) == 0)
                    {
                        continue;
                    }

                    if (!IsUser32OrNtUserApiSet(basePtr, delay->DllNameRva, imageSize))
                    {
                        continue;
                    }

                    if (delay->ImportNameTableRva == 0 || delay->ImportAddressTableRva == 0)
                    {
                        continue;
                    }

                    patchedSlots += PatchThunkArray(basePtr, imageSize, delay->ImportNameTableRva, delay->ImportAddressTableRva, isDelayImport: true, patchedSymbols);
                }
            }
        }

        var missingCore = new List<string>();
        for (int i = 0; i < s_coreRequiredSymbols.Length; i++)
        {
            if (!patchedSymbols.Contains(s_coreRequiredSymbols[i]))
            {
                missingCore.Add(s_coreRequiredSymbols[i]);
            }
        }

        List<string> sortedPatched = [.. patchedSymbols];
        sortedPatched.Sort(StringComparer.Ordinal);
        return new RailFocusGateInstallResult(true, patchedSlots, sortedPatched, missingCore);
    }

    private static int PatchThunkArray(
        byte* basePtr,
        uint imageSize,
        uint nameTableRva,
        uint iatTableRva,
        bool isDelayImport,
        HashSet<string> patchedSymbols)
    {
        if (nameTableRva == 0 || iatTableRva == 0)
        {
            return 0;
        }

        if (!IsRvaRangeInBounds(nameTableRva, (uint)sizeof(ulong), imageSize)
            || !IsRvaRangeInBounds(iatTableRva, (uint)sizeof(ulong), imageSize))
        {
            return 0;
        }

        var pending = new List<(nint SlotAddress, nint HookPtr, string SymbolName)>();
        ulong* nameThunk = (ulong*)(basePtr + nameTableRva);
        ulong* iatThunk = (ulong*)(basePtr + iatTableRva);

        for (int guard = 0; guard < 4096; guard++, nameThunk++, iatThunk++)
        {
            if (!IsPointerInBounds((byte*)nameThunk, (uint)sizeof(ulong), basePtr, imageSize)
                || !IsPointerInBounds((byte*)iatThunk, (uint)sizeof(ulong), basePtr, imageSize))
            {
                break;
            }

            ulong nameEntry = *nameThunk;
            if (nameEntry == 0)
            {
                break;
            }

            // Skip ordinal imports (bit 63 set on PE32+).
            if ((nameEntry & 0x8000_0000_0000_0000UL) != 0)
            {
                continue;
            }

            if (nameEntry > imageSize - 4)
            {
                continue;
            }

            // IMAGE_IMPORT_BY_NAME: uint16 Hint + null-terminated ASCII Name
            byte* nameBytes = basePtr + (uint)nameEntry + 2;
            string? symbolName = ReadBoundedAsciiString(nameBytes, basePtr + imageSize, 128);
            if (symbolName is null)
            {
                continue;
            }

            if (TryResolveHookTarget(symbolName, out nint hookPtr))
            {
                pending.Add(((nint)iatThunk, hookPtr, symbolName));
            }
        }

        if (pending.Count == 0)
        {
            return 0;
        }

        // Flip page protection per distinct 4 KiB page so every page restores its own exact original protection.
        nuint pageMask = ~(nuint)0xFFFu;
        var pageGroups = new Dictionary<nuint, List<(nint SlotAddress, nint HookPtr, string SymbolName)>>();
        for (int i = 0; i < pending.Count; i++)
        {
            nuint pageBase = (nuint)pending[i].SlotAddress & pageMask;
            if (!pageGroups.TryGetValue(pageBase, out List<(nint SlotAddress, nint HookPtr, string SymbolName)>? group))
            {
                group = [];
                pageGroups[pageBase] = group;
            }

            group.Add(pending[i]);
        }

        int patchedCount = 0;
        foreach (KeyValuePair<nuint, List<(nint SlotAddress, nint HookPtr, string SymbolName)>> pageGroup in pageGroups)
        {
            List<(nint SlotAddress, nint HookPtr, string SymbolName)> slots = pageGroup.Value;
            nuint minAddr = nuint.MaxValue;
            nuint maxAddr = 0;
            for (int i = 0; i < slots.Count; i++)
            {
                nuint addr = (nuint)slots[i].SlotAddress;
                if (addr < minAddr)
                {
                    minAddr = addr;
                }

                nuint end = addr + (nuint)sizeof(ulong);
                if (end > maxAddr)
                {
                    maxAddr = end;
                }
            }

            nuint spanSize = maxAddr - minAddr;
            if (!VirtualProtect((nint)minAddr, spanSize, PageReadWrite, out uint oldProtect))
            {
                continue;
            }

            try
            {
                for (int i = 0; i < slots.Count; i++)
                {
                    (nint slotAddress, nint hookPtr, string symbolName) = slots[i];
                    ulong* slotPtr = (ulong*)slotAddress;
                    nint existingPtr = (nint)Volatile.Read(ref *slotPtr);
                    if (existingPtr == hookPtr)
                    {
                        patchedSymbols.Add(symbolName);
                        continue;
                    }

                    // For delay-load imports, never capture the unresolved __tailMerge helper stub (which would
                    // overwrite our IAT hook on first invocation); resolve the real user32.dll export directly.
                    nint originalToCapture = existingPtr;
                    if (isDelayImport)
                    {
                        nint resolved = GetRealUser32Export(symbolName);
                        if (resolved == nint.Zero)
                        {
                            continue;
                        }

                        originalToCapture = resolved;
                    }

                    if (originalToCapture == nint.Zero)
                    {
                        continue;
                    }

                    CaptureOriginalPointer(symbolName, originalToCapture);
                    _ = Interlocked.Exchange(ref *(nint*)slotPtr, hookPtr);
                    patchedSymbols.Add(symbolName);
                    patchedCount++;
                }
            }
            finally
            {
                _ = VirtualProtect((nint)minAddr, spanSize, oldProtect, out _);
            }
        }

        return patchedCount;
    }

    private static bool TryResolveHookTarget(string symbolName, out nint hookPtr)
    {
        hookPtr = symbolName switch
        {
            "CreateWindowExW" => (nint)(delegate* unmanaged[Stdcall]<uint, char*, char*, uint, int, int, int, int, nint, nint, nint, nint, nint>)&HookCreateWindowExW,
            "ShowWindow" => (nint)(delegate* unmanaged[Stdcall]<nint, int, int>)&HookShowWindow,
            "ShowWindowAsync" => (nint)(delegate* unmanaged[Stdcall]<nint, int, int>)&HookShowWindowAsync,
            "SetWindowPos" => (nint)(delegate* unmanaged[Stdcall]<nint, nint, int, int, int, int, uint, int>)&HookSetWindowPos,
            "BeginDeferWindowPos" => (nint)(delegate* unmanaged[Stdcall]<int, nint>)&HookBeginDeferWindowPos,
            "DeferWindowPos" => (nint)(delegate* unmanaged[Stdcall]<nint, nint, nint, int, int, int, int, uint, nint>)&HookDeferWindowPos,
            "EndDeferWindowPos" => (nint)(delegate* unmanaged[Stdcall]<nint, int>)&HookEndDeferWindowPos,
            "SetWindowPlacement" => (nint)(delegate* unmanaged[Stdcall]<nint, WindowPlacement*, int>)&HookSetWindowPlacement,
            "SetForegroundWindow" => (nint)(delegate* unmanaged[Stdcall]<nint, int>)&HookSetForegroundWindow,
            "AllowSetForegroundWindow" => (nint)(delegate* unmanaged[Stdcall]<uint, int>)&HookAllowSetForegroundWindow,
            "AttachThreadInput" => (nint)(delegate* unmanaged[Stdcall]<uint, uint, int, int>)&HookAttachThreadInput,
            "SetActiveWindow" => (nint)(delegate* unmanaged[Stdcall]<nint, nint>)&HookSetActiveWindow,
            "SetFocus" => (nint)(delegate* unmanaged[Stdcall]<nint, nint>)&HookSetFocus,
            "BringWindowToTop" => (nint)(delegate* unmanaged[Stdcall]<nint, int>)&HookBringWindowToTop,
            "SwitchToThisWindow" => (nint)(delegate* unmanaged[Stdcall]<nint, int, void>)&HookSwitchToThisWindow,
            "OpenIcon" => (nint)(delegate* unmanaged[Stdcall]<nint, int>)&HookOpenIcon,
            "FlashWindow" => (nint)(delegate* unmanaged[Stdcall]<nint, int, int>)&HookFlashWindow,
            "FlashWindowEx" => (nint)(delegate* unmanaged[Stdcall]<nint, int>)&HookFlashWindowEx,
            "AnimateWindow" => (nint)(delegate* unmanaged[Stdcall]<nint, uint, uint, int>)&HookAnimateWindow,
            "SetWindowLongW" => (nint)(delegate* unmanaged[Stdcall]<nint, int, int, int>)&HookSetWindowLongW,
            "SetWindowLongPtrW" => (nint)(delegate* unmanaged[Stdcall]<nint, int, nint, nint>)&HookSetWindowLongPtrW,
            _ => nint.Zero,
        };
        return hookPtr != nint.Zero;
    }

    private static void CaptureOriginalPointer(string symbolName, nint original)
    {
        if (original == nint.Zero)
        {
            return;
        }

        switch (symbolName)
        {
            case "CreateWindowExW":
                if (s_origCreateWindowExW is null)
                {
                    s_origCreateWindowExW = (delegate* unmanaged[Stdcall]<uint, char*, char*, uint, int, int, int, int, nint, nint, nint, nint, nint>)original;
                }

                break;
            case "ShowWindow":
                if (s_origShowWindow is null)
                {
                    s_origShowWindow = (delegate* unmanaged[Stdcall]<nint, int, int>)original;
                }

                break;
            case "ShowWindowAsync":
                if (s_origShowWindowAsync is null)
                {
                    s_origShowWindowAsync = (delegate* unmanaged[Stdcall]<nint, int, int>)original;
                }

                break;
            case "SetWindowPos":
                if (s_origSetWindowPos is null)
                {
                    s_origSetWindowPos = (delegate* unmanaged[Stdcall]<nint, nint, int, int, int, int, uint, int>)original;
                }

                break;
            case "BeginDeferWindowPos":
                if (s_origBeginDeferWindowPos is null)
                {
                    s_origBeginDeferWindowPos = (delegate* unmanaged[Stdcall]<int, nint>)original;
                }

                break;
            case "DeferWindowPos":
                if (s_origDeferWindowPos is null)
                {
                    s_origDeferWindowPos = (delegate* unmanaged[Stdcall]<nint, nint, nint, int, int, int, int, uint, nint>)original;
                }

                break;
            case "EndDeferWindowPos":
                if (s_origEndDeferWindowPos is null)
                {
                    s_origEndDeferWindowPos = (delegate* unmanaged[Stdcall]<nint, int>)original;
                }

                break;
            case "SetWindowPlacement":
                if (s_origSetWindowPlacement is null)
                {
                    s_origSetWindowPlacement = (delegate* unmanaged[Stdcall]<nint, WindowPlacement*, int>)original;
                }

                break;
            case "SetForegroundWindow":
                if (s_origSetForegroundWindow is null)
                {
                    s_origSetForegroundWindow = (delegate* unmanaged[Stdcall]<nint, int>)original;
                }

                break;
            case "AllowSetForegroundWindow":
                if (s_origAllowSetForegroundWindow is null)
                {
                    s_origAllowSetForegroundWindow = (delegate* unmanaged[Stdcall]<uint, int>)original;
                }

                break;
            case "AttachThreadInput":
                if (s_origAttachThreadInput is null)
                {
                    s_origAttachThreadInput = (delegate* unmanaged[Stdcall]<uint, uint, int, int>)original;
                }

                break;
            case "SetActiveWindow":
                if (s_origSetActiveWindow is null)
                {
                    s_origSetActiveWindow = (delegate* unmanaged[Stdcall]<nint, nint>)original;
                }

                break;
            case "SetFocus":
                if (s_origSetFocus is null)
                {
                    s_origSetFocus = (delegate* unmanaged[Stdcall]<nint, nint>)original;
                }

                break;
            case "BringWindowToTop":
                if (s_origBringWindowToTop is null)
                {
                    s_origBringWindowToTop = (delegate* unmanaged[Stdcall]<nint, int>)original;
                }

                break;
            case "SwitchToThisWindow":
                if (s_origSwitchToThisWindow is null)
                {
                    s_origSwitchToThisWindow = (delegate* unmanaged[Stdcall]<nint, int, void>)original;
                }

                break;
            case "OpenIcon":
                if (s_origOpenIcon is null)
                {
                    s_origOpenIcon = (delegate* unmanaged[Stdcall]<nint, int>)original;
                }

                break;
            case "FlashWindow":
                if (s_origFlashWindow is null)
                {
                    s_origFlashWindow = (delegate* unmanaged[Stdcall]<nint, int, int>)original;
                }

                break;
            case "FlashWindowEx":
                if (s_origFlashWindowEx is null)
                {
                    s_origFlashWindowEx = (delegate* unmanaged[Stdcall]<nint, int>)original;
                }

                break;
            case "AnimateWindow":
                if (s_origAnimateWindow is null)
                {
                    s_origAnimateWindow = (delegate* unmanaged[Stdcall]<nint, uint, uint, int>)original;
                }

                break;
            case "SetWindowLongW":
                if (s_origSetWindowLongW is null)
                {
                    s_origSetWindowLongW = (delegate* unmanaged[Stdcall]<nint, int, int, int>)original;
                }

                break;
            case "SetWindowLongPtrW":
                if (s_origSetWindowLongPtrW is null)
                {
                    s_origSetWindowLongPtrW = (delegate* unmanaged[Stdcall]<nint, int, nint, nint>)original;
                }

                break;
        }
    }

    private static bool IsUser32OrNtUserApiSet(byte* basePtr, uint dllNameRva, uint imageSize)
    {
        if (dllNameRva == 0 || dllNameRva >= imageSize)
        {
            return false;
        }

        string? dllName = ReadBoundedAsciiString(basePtr + dllNameRva, basePtr + imageSize, 128);
        if (string.IsNullOrWhiteSpace(dllName))
        {
            return false;
        }

        return dllName.Equals("USER32.dll", StringComparison.OrdinalIgnoreCase)
            || dllName.StartsWith("ext-ms-win-ntuser-", StringComparison.OrdinalIgnoreCase)
            || dllName.StartsWith("api-ms-win-ntuser-", StringComparison.OrdinalIgnoreCase)
            || dllName.StartsWith("api-ms-win-rtcore-ntuser-", StringComparison.OrdinalIgnoreCase);
    }

    private static string? ReadBoundedAsciiString(byte* start, byte* end, int maxLen)
    {
        int len = 0;
        byte* cur = start;
        while (cur < end && len < maxLen && *cur != 0)
        {
            cur++;
            len++;
        }

        if (len == 0 || cur >= end || *cur != 0)
        {
            return null;
        }

        return Encoding.ASCII.GetString(new ReadOnlySpan<byte>(start, len));
    }

    private static bool IsRvaRangeInBounds(uint rva, uint size, uint imageSize) =>
        rva < imageSize && size <= imageSize - rva;

    private static bool IsPointerInBounds(byte* ptr, uint size, byte* basePtr, uint imageSize)
    {
        if (ptr < basePtr)
        {
            return false;
        }

        ulong offset = (ulong)(ptr - basePtr);
        return offset < imageSize && size <= imageSize - offset;
    }

    // ---------- Unmanaged IAT Hook Implementations ----------

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint HookCreateWindowExW(
        uint exStyle,
        char* className,
        char* windowName,
        uint style,
        int x,
        int y,
        int width,
        int height,
        nint parent,
        nint menu,
        nint instance,
        nint param)
    {
        try
        {
            bool isTopLevel = (style & WsChild) == 0 && !IsMessageOnlyParent(parent);
            bool wantsTopmost = (exStyle & WsExTopmost) != 0;
            uint effectiveStyle = style;
            uint effectiveExStyle = exStyle;
            bool strippedVisible = false;

            if (isTopLevel && ShouldBlockActivation(nint.Zero))
            {
                if ((effectiveStyle & WsVisible) != 0)
                {
                    effectiveStyle &= ~WsVisible;
                    strippedVisible = true;
                }

                if (wantsTopmost)
                {
                    effectiveExStyle &= ~WsExTopmost;
                }

                // Prevent topmost inheritance if the owner window is still carrying WS_EX_TOPMOST.
                if (parent != nint.Zero
                    && GetWindowProcessId(parent) == s_selfPid
                    && (unchecked((uint)GetWindowLongPtrW(parent, GwlExStyle).ToInt64()) & WsExTopmost) != 0)
                {
                    nint safeAnchor = ResolveSafeHostAnchor();
                    _ = SafeSetWindowPosBehindAnchor(parent, safeAnchor, SwpNoMove | SwpNoSize | SwpNoActivate);
                }
            }

            t_inMstscaxManagedOp++;
            nint hwnd;
            try
            {
                hwnd = s_origCreateWindowExW(
                    effectiveExStyle,
                    className,
                    windowName,
                    effectiveStyle,
                    x,
                    y,
                    width,
                    height,
                    parent,
                    menu,
                    instance,
                    param);
            }
            finally
            {
                t_inMstscaxManagedOp--;
            }

            if (hwnd != nint.Zero && WindowHasClassName(hwnd, RailWindowClassName))
            {
                _ = TrackAndSubclassRailWindow(hwnd, wantsTopmost);
            }

            if (hwnd != nint.Zero && strippedVisible)
            {
                nint anchor = ResolveDesiredAnchorForWindow(hwnd, wantsTopmost);
                _ = SafeSetWindowPosBehindAnchor(hwnd, anchor, SwpNoMove | SwpNoSize | SwpNoActivate | SwpShowWindow);
            }

            return hwnd;
        }
        catch
        {
            return s_origCreateWindowExW != null
                ? s_origCreateWindowExW(exStyle, className, windowName, style, x, y, width, height, parent, menu, instance, param)
                : nint.Zero;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookShowWindow(nint hwnd, int nCmdShow)
    {
        try
        {
            if (!ShouldBlockActivation(hwnd))
            {
                return s_origShowWindow(hwnd, nCmdShow);
            }

            t_inMstscaxManagedOp++;
            try
            {
                bool isIconic = IsIconic(hwnd);
                bool restoreToMaximized = isIconic && HasRestoreToMaximizedFlag(hwnd);
                bool wantsMaximize = nCmdShow == SwShowMaximized
                    || (restoreToMaximized && nCmdShow is SwRestore or SwShowNoActivate or SwShowNormal or SwShowDefault);

                if (wantsMaximize)
                {
                    return ExecuteNonActivatingMaximize(hwnd, isIconic);
                }

                if (nCmdShow is SwMinimize or SwShowMinimized)
                {
                    return s_origShowWindow(hwnd, SwShowMinNoActive);
                }

                int effectiveCmd = nCmdShow switch
                {
                    SwShow => SwShowNa,
                    SwShowNormal or SwRestore or SwShowDefault => SwShowNoActivate,
                    _ => nCmdShow,
                };

                // Pre-position behind safe host anchor BEFORE showing to prevent any 1-frame flash above host FG.
                if (effectiveCmd is SwShowNoActivate or SwShowNa)
                {
                    nint anchor = ResolveDesiredAnchorForWindow(hwnd, GetWantsTopmost(hwnd));
                    if (!IsAlreadyProperlyOrderedBelowAnchor(hwnd, anchor))
                    {
                        _ = SafeSetWindowPosBehindAnchor(hwnd, anchor, SwpNoMove | SwpNoSize | SwpNoActivate);
                    }
                }

                return CallOriginalShowWindow(hwnd, effectiveCmd);
            }
            finally
            {
                t_inMstscaxManagedOp--;
            }
        }
        catch
        {
            return s_origShowWindow != null ? s_origShowWindow(hwnd, nCmdShow) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookShowWindowAsync(nint hwnd, int nCmdShow)
    {
        try
        {
            if (!ShouldBlockActivation(hwnd))
            {
                return s_origShowWindowAsync(hwnd, nCmdShow);
            }

            bool isIconic = IsIconic(hwnd);
            bool restoreToMaximized = isIconic && HasRestoreToMaximizedFlag(hwnd);
            bool wantsMaximize = nCmdShow == SwShowMaximized
                || (restoreToMaximized && nCmdShow is SwRestore or SwShowNoActivate or SwShowNormal or SwShowDefault);

            if (wantsMaximize && GetWindowThreadProcessId(hwnd, out _) == GetCurrentThreadId())
            {
                t_inMstscaxManagedOp++;
                try
                {
                    return ExecuteNonActivatingMaximize(hwnd, isIconic);
                }
                finally
                {
                    t_inMstscaxManagedOp--;
                }
            }

            int effectiveCmd = nCmdShow switch
            {
                SwShow => SwShowNa,
                SwShowNormal or SwRestore or SwShowDefault or SwShowMaximized => SwShowNoActivate,
                SwMinimize or SwShowMinimized => SwShowMinNoActive,
                _ => nCmdShow,
            };

            if (effectiveCmd is SwShowNoActivate or SwShowNa)
            {
                nint anchor = ResolveDesiredAnchorForWindow(hwnd, GetWantsTopmost(hwnd));
                if (!IsAlreadyProperlyOrderedBelowAnchor(hwnd, anchor))
                {
                    _ = SafeSetWindowPosBehindAnchor(hwnd, anchor, SwpNoMove | SwpNoSize | SwpNoActivate);
                }
            }

            return s_origShowWindowAsync(hwnd, effectiveCmd);
        }
        catch
        {
            return s_origShowWindowAsync != null ? s_origShowWindowAsync(hwnd, nCmdShow) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookSetWindowPos(nint hwnd, nint insertAfter, int x, int y, int cx, int cy, uint flags)
    {
        try
        {
            if ((flags & SwpNoZOrder) == 0)
            {
                TrackZOrderTopmostIntent(hwnd, insertAfter);
            }

            if (!ShouldBlockActivation(hwnd))
            {
                return s_origSetWindowPos(hwnd, insertAfter, x, y, cx, cy, flags);
            }

            uint effectiveFlags = flags | SwpNoActivate;
            nint effectiveAfter = insertAfter;
            bool clamped = false;

            if ((effectiveFlags & SwpNoZOrder) == 0)
            {
                ComputeClampedZOrder(hwnd, insertAfter, ref effectiveAfter, ref effectiveFlags, out clamped);
            }

            t_inMstscaxManagedOp++;
            try
            {
                int result = s_origSetWindowPos(hwnd, effectiveAfter, x, y, cx, cy, effectiveFlags);
                if (result == 0 && clamped && effectiveAfter != s_hwndBottom)
                {
                    // UIPI (elevated High-IL host foreground window) or destroyed anchor: fall back
                    // deterministically to HWND_BOTTOM so SWP_SHOWWINDOW / move / resize never silently drops.
                    nint prevAnchor = t_windowPosChangingAnchor;
                    t_windowPosChangingAnchor = nint.Zero;
                    try
                    {
                        result = s_origSetWindowPos(hwnd, s_hwndBottom, x, y, cx, cy, effectiveFlags);
                    }
                    finally
                    {
                        t_windowPosChangingAnchor = prevAnchor;
                    }
                }

                return result;
            }
            finally
            {
                t_inMstscaxManagedOp--;
            }
        }
        catch
        {
            return s_origSetWindowPos != null ? s_origSetWindowPos(hwnd, insertAfter, x, y, cx, cy, flags) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint HookBeginDeferWindowPos(int nNumWindows)
    {
        try
        {
            nint hdwp = s_origBeginDeferWindowPos(nNumWindows);
            if (hdwp != nint.Zero)
            {
                s_hdwpBatches[hdwp] = new HdwpBatchState();
            }

            return hdwp;
        }
        catch
        {
            return s_origBeginDeferWindowPos != null ? s_origBeginDeferWindowPos(nNumWindows) : nint.Zero;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint HookDeferWindowPos(
        nint hdwp,
        nint hwnd,
        nint insertAfter,
        int x,
        int y,
        int cx,
        int cy,
        uint flags)
    {
        try
        {
            if ((flags & SwpNoZOrder) == 0)
            {
                TrackZOrderTopmostIntent(hwnd, insertAfter);
            }

            _ = s_hdwpBatches.TryGetValue(hdwp, out HdwpBatchState? batch);
            bool block = ShouldBlockActivation(hwnd);
            uint effectiveFlags = block ? (flags | SwpNoActivate) : flags;
            nint effectiveAfter = insertAfter;
            bool clamped = false;

            if (block && (effectiveFlags & SwpNoZOrder) == 0)
            {
                ComputeClampedZOrder(hwnd, insertAfter, ref effectiveAfter, ref effectiveFlags, out clamped);
                if (clamped
                    && batch is not null
                    && batch.LastClampedRailHwnd != nint.Zero
                    && batch.LastClampedRailHwnd != hwnd
                    && IsWindow(batch.LastClampedRailHwnd))
                {
                    // Chain multi-window RAIL batches top-to-bottom below hostAnchor instead of inverting them.
                    effectiveAfter = batch.LastClampedRailHwnd;
                }
            }

            t_inMstscaxManagedOp++;
            nint nextHdwp;
            try
            {
                nextHdwp = s_origDeferWindowPos(hdwp, hwnd, effectiveAfter, x, y, cx, cy, effectiveFlags);
            }
            finally
            {
                t_inMstscaxManagedOp--;
            }

            if (nextHdwp == nint.Zero)
            {
                s_hdwpBatches.TryRemove(hdwp, out _);
                return nint.Zero;
            }

            if (batch is not null)
            {
                if (clamped)
                {
                    batch.LastClampedRailHwnd = hwnd;
                    batch.HadClampedAnchor = true;
                }

                if (IsPolicyActive() || batch.HadClampedAnchor)
                {
                    batch.Entries ??= new List<DeferredWindowPosEntry>(4);
                    batch.Entries.Add(new DeferredWindowPosEntry(hwnd, effectiveAfter, x, y, cx, cy, effectiveFlags, clamped));
                }

                if (nextHdwp != hdwp)
                {
                    s_hdwpBatches.TryRemove(hdwp, out _);
                    s_hdwpBatches[nextHdwp] = batch;
                }
            }

            return nextHdwp;
        }
        catch
        {
            return s_origDeferWindowPos != null ? s_origDeferWindowPos(hdwp, hwnd, insertAfter, x, y, cx, cy, flags) : nint.Zero;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookEndDeferWindowPos(nint hdwp)
    {
        try
        {
            _ = s_hdwpBatches.TryRemove(hdwp, out HdwpBatchState? batch);
            t_inMstscaxManagedOp++;
            try
            {
                int result = s_origEndDeferWindowPos(hdwp);
                if (result == 0 && batch is { HadClampedAnchor: true, Entries.Count: > 0 })
                {
                    // UIPI (elevated High-IL host foreground anchor) or closed anchor caused EndDeferWindowPos
                    // to fail and free hdwp; replay the deferred entries safely using HWND_BOTTOM fallback so
                    // mstscax move/resize/show operations are never silently dropped.
                    nint prevReplayRail = nint.Zero;
                    bool anySucceeded = false;
                    for (int i = 0; i < batch.Entries.Count; i++)
                    {
                        DeferredWindowPosEntry entry = batch.Entries[i];
                        if (!IsWindow(entry.Hwnd))
                        {
                            continue;
                        }

                        nint replayAfter = entry.InsertAfter;
                        if (entry.WasClamped)
                        {
                            replayAfter = prevReplayRail != nint.Zero && prevReplayRail != entry.Hwnd && IsWindow(prevReplayRail)
                                ? prevReplayRail
                                : s_hwndBottom;
                        }

                        int ok = CallOriginalSetWindowPos(
                            entry.Hwnd,
                            replayAfter,
                            entry.X,
                            entry.Y,
                            entry.Cx,
                            entry.Cy,
                            entry.Flags);
                        if (ok == 0 && entry.WasClamped && replayAfter != s_hwndBottom)
                        {
                            ok = CallOriginalSetWindowPos(
                                entry.Hwnd,
                                s_hwndBottom,
                                entry.X,
                                entry.Y,
                                entry.Cx,
                                entry.Cy,
                                entry.Flags);
                        }

                        if (ok != 0)
                        {
                            anySucceeded = true;
                            if (entry.WasClamped)
                            {
                                prevReplayRail = entry.Hwnd;
                            }
                        }
                    }

                    return anySucceeded ? 1 : 0;
                }

                return result;
            }
            finally
            {
                t_inMstscaxManagedOp--;
            }
        }
        catch
        {
            return s_origEndDeferWindowPos != null ? s_origEndDeferWindowPos(hdwp) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookSetWindowPlacement(nint hwnd, WindowPlacement* lpwndpl)
    {
        try
        {
            if (lpwndpl is null || !ShouldBlockActivation(hwnd))
            {
                return s_origSetWindowPlacement(hwnd, lpwndpl);
            }

            WindowPlacement copy = *lpwndpl;
            uint cmd = copy.ShowCmd;

            t_inMstscaxManagedOp++;
            try
            {
                bool isIconic = IsIconic(hwnd);
                bool restoreToMaximized = isIconic
                    && (HasRestoreToMaximizedFlag(hwnd) || (copy.Flags & WpfRestoreToMaximized) != 0);

                if (cmd == SwShowMaximized
                    || (restoreToMaximized && cmd is SwShow or SwShowNormal or SwRestore or SwShowDefault or SwShowNoActivate or SwShowNa))
                {
                    // Apply normal rect via placement first without activating or flashing hidden windows at HWND_TOP.
                    copy.ShowCmd = isIconic
                        ? (uint)SwShowMinNoActive
                        : (IsWindowVisible(hwnd) ? (uint)SwShowNa : (uint)SwHide);
                    _ = s_origSetWindowPlacement(hwnd, &copy);
                    return ExecuteNonActivatingMaximize(hwnd, IsIconic(hwnd));
                }

                if (cmd is SwMinimize or SwShowMinimized)
                {
                    copy.ShowCmd = SwShowMinNoActive;
                    return s_origSetWindowPlacement(hwnd, &copy);
                }

                if (cmd is SwShow or SwShowNormal or SwRestore or SwShowDefault or SwShowNoActivate or SwShowNa)
                {
                    nint anchor = ResolveDesiredAnchorForWindow(hwnd, GetWantsTopmost(hwnd));
                    if (!IsAlreadyProperlyOrderedBelowAnchor(hwnd, anchor))
                    {
                        _ = SafeSetWindowPosBehindAnchor(hwnd, anchor, SwpNoMove | SwpNoSize | SwpNoActivate);
                    }

                    copy.ShowCmd = cmd is SwShow or SwShowNa ? (uint)SwShowNa : (uint)SwShowNoActivate;
                    return s_origSetWindowPlacement(hwnd, &copy);
                }

                return s_origSetWindowPlacement(hwnd, lpwndpl);
            }
            finally
            {
                t_inMstscaxManagedOp--;
            }
        }
        catch
        {
            return s_origSetWindowPlacement != null ? s_origSetWindowPlacement(hwnd, lpwndpl) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookSetForegroundWindow(nint hwnd)
    {
        try
        {
            if (ShouldBlockActivation(hwnd))
            {
                return 1;
            }

            return s_origSetForegroundWindow(hwnd);
        }
        catch
        {
            return s_origSetForegroundWindow != null ? s_origSetForegroundWindow(hwnd) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookAllowSetForegroundWindow(uint dwProcessId)
    {
        try
        {
            if (ShouldBlockActivation(nint.Zero))
            {
                return 1;
            }

            return s_origAllowSetForegroundWindow(dwProcessId);
        }
        catch
        {
            return s_origAllowSetForegroundWindow != null ? s_origAllowSetForegroundWindow(dwProcessId) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookAttachThreadInput(uint idAttach, uint idAttachTo, int fAttach)
    {
        try
        {
            // Always allow intra-process thread attachment (mstscax attaches its internal UI/render threads during Connect).
            if (fAttach != 0
                && !(IsThreadInOurProcess(idAttach) && IsThreadInOurProcess(idAttachTo))
                && ShouldBlockActivation(nint.Zero))
            {
                return 1;
            }

            return s_origAttachThreadInput(idAttach, idAttachTo, fAttach);
        }
        catch
        {
            return s_origAttachThreadInput != null ? s_origAttachThreadInput(idAttach, idAttachTo, fAttach) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint HookSetActiveWindow(nint hwnd)
    {
        try
        {
            if (ShouldBlockActivation(hwnd))
            {
                return GetActiveWindow();
            }

            return s_origSetActiveWindow(hwnd);
        }
        catch
        {
            return s_origSetActiveWindow != null ? s_origSetActiveWindow(hwnd) : nint.Zero;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint HookSetFocus(nint hwnd)
    {
        try
        {
            if (ShouldBlockActivation(hwnd))
            {
                return GetFocus();
            }

            return s_origSetFocus(hwnd);
        }
        catch
        {
            return s_origSetFocus != null ? s_origSetFocus(hwnd) : nint.Zero;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookBringWindowToTop(nint hwnd)
    {
        try
        {
            if (ShouldBlockActivation(hwnd))
            {
                return 1;
            }

            return s_origBringWindowToTop(hwnd);
        }
        catch
        {
            return s_origBringWindowToTop != null ? s_origBringWindowToTop(hwnd) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void HookSwitchToThisWindow(nint hwnd, int fAltTab)
    {
        try
        {
            if (ShouldBlockActivation(hwnd))
            {
                return;
            }

            s_origSwitchToThisWindow(hwnd, fAltTab);
        }
        catch
        {
            if (s_origSwitchToThisWindow != null)
            {
                s_origSwitchToThisWindow(hwnd, fAltTab);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookOpenIcon(nint hwnd)
    {
        try
        {
            if (ShouldBlockActivation(hwnd))
            {
                t_inMstscaxManagedOp++;
                try
                {
                    bool isIconic = IsIconic(hwnd);
                    if (isIconic && HasRestoreToMaximizedFlag(hwnd))
                    {
                        return ExecuteNonActivatingMaximize(hwnd, isIconic: true);
                    }

                    nint anchor = ResolveDesiredAnchorForWindow(hwnd, GetWantsTopmost(hwnd));
                    if (!IsAlreadyProperlyOrderedBelowAnchor(hwnd, anchor))
                    {
                        _ = SafeSetWindowPosBehindAnchor(hwnd, anchor, SwpNoMove | SwpNoSize | SwpNoActivate);
                    }

                    return CallOriginalShowWindow(hwnd, SwShowNoActivate);
                }
                finally
                {
                    t_inMstscaxManagedOp--;
                }
            }

            return s_origOpenIcon(hwnd);
        }
        catch
        {
            return s_origOpenIcon != null ? s_origOpenIcon(hwnd) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookFlashWindow(nint hwnd, int bInvert)
    {
        try
        {
            if (ShouldBlockActivation(hwnd))
            {
                return 0;
            }

            return s_origFlashWindow(hwnd, bInvert);
        }
        catch
        {
            return s_origFlashWindow != null ? s_origFlashWindow(hwnd, bInvert) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookFlashWindowEx(nint pfwi)
    {
        try
        {
            if (pfwi != nint.Zero)
            {
                nint hwnd = ((FlashWInfo*)pfwi)->Hwnd;
                if (ShouldBlockActivation(hwnd))
                {
                    return 0;
                }
            }

            return s_origFlashWindowEx(pfwi);
        }
        catch
        {
            return s_origFlashWindowEx != null ? s_origFlashWindowEx(pfwi) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookAnimateWindow(nint hwnd, uint dwTime, uint dwFlags)
    {
        try
        {
            uint effectiveFlags = dwFlags;
            if (ShouldBlockActivation(hwnd) && (effectiveFlags & AwActivate) != 0)
            {
                effectiveFlags &= ~AwActivate;
            }

            return s_origAnimateWindow(hwnd, dwTime, effectiveFlags);
        }
        catch
        {
            return s_origAnimateWindow != null ? s_origAnimateWindow(hwnd, dwTime, dwFlags) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static int HookSetWindowLongW(nint hwnd, int nIndex, int dwNewLong)
    {
        try
        {
            int effective = dwNewLong;
            if (nIndex == GwlExStyle)
            {
                uint ex = unchecked((uint)effective);
                bool wantsTopmost = (ex & WsExTopmost) != 0;
                if (ShouldBlockActivation(hwnd))
                {
                    MarkWantsTopmost(hwnd, wantsTopmost);
                    if (wantsTopmost)
                    {
                        effective = unchecked((int)(ex & ~WsExTopmost));
                    }
                }
                else if (s_railWindows.ContainsKey(hwnd))
                {
                    MarkWantsTopmost(hwnd, wantsTopmost);
                }
            }

            return s_origSetWindowLongW(hwnd, nIndex, effective);
        }
        catch
        {
            return s_origSetWindowLongW != null ? s_origSetWindowLongW(hwnd, nIndex, dwNewLong) : 0;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint HookSetWindowLongPtrW(nint hwnd, int nIndex, nint dwNewLong)
    {
        try
        {
            nint effective = dwNewLong;
            if (nIndex == GwlExStyle)
            {
                ulong ex = unchecked((ulong)effective.ToInt64());
                bool wantsTopmost = (ex & WsExTopmost) != 0;
                if (ShouldBlockActivation(hwnd))
                {
                    MarkWantsTopmost(hwnd, wantsTopmost);
                    if (wantsTopmost)
                    {
                        effective = new nint(unchecked((long)(ex & ~WsExTopmost)));
                    }
                }
                else if (s_railWindows.ContainsKey(hwnd))
                {
                    MarkWantsTopmost(hwnd, wantsTopmost);
                }
            }

            return s_origSetWindowLongPtrW(hwnd, nIndex, effective);
        }
        catch
        {
            return s_origSetWindowLongPtrW != null ? s_origSetWindowLongPtrW(hwnd, nIndex, dwNewLong) : nint.Zero;
        }
    }

    // ---------- ComCtl32 v6 Subclass for Origin-Verified Human Takeover & Non-Activating Maximize ----------

    private static bool TrackAndSubclassRailWindow(nint hwnd, bool wantsTopmost)
    {
        RailWindowState state = s_railWindows.GetOrAdd(hwnd, static _ => new RailWindowState());
        state.WantsTopmost = wantsTopmost;

        try
        {
            return SetWindowSubclass(
                hwnd,
                &RailWindowSubclassProc,
                s_subclassId,
                nuint.Zero);
        }
        catch (EntryPointNotFoundException)
        {
            // Running inside a non-ComCtl32-v6 test host without Sandvisor.App manifest; Focus Gate IAT hooks still operate cleanly.
            return false;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint RailWindowSubclassProc(
        nint hwnd,
        uint msg,
        nuint wParam,
        nint lParam,
        nuint uIdSubclass,
        nuint dwRefData)
    {
        try
        {
            if (t_suppressStyleChange && msg is WmStyleChanging or WmStyleChanged)
            {
                return nint.Zero;
            }

            if (msg == WmWindowPosChanging && t_inMstscaxManagedOp > 0)
            {
                nint clampedAnchor = t_windowPosChangingAnchor;
                if (clampedAnchor != nint.Zero && lParam != nint.Zero)
                {
                    var wp = (WindowPos*)lParam;
                    wp->Flags |= SwpNoActivate;
                    if ((wp->Flags & SwpNoZOrder) == 0)
                    {
                        wp->HwndInsertAfter = clampedAnchor;
                    }
                }
            }
            else if (msg == WmMouseActivate)
            {
                uint mouseMsg = unchecked((uint)((lParam.ToInt64() >> 16) & 0xFFFF));
                if (IsMouseButtonDownMessage(mouseMsg))
                {
                    ArmHwndIntent(hwnd, DirectClickIntentWindowMs);
                }
            }
            else if (msg == WmSetCursor)
            {
                short hitTest = unchecked((short)(lParam.ToInt64() & 0xFFFF));
                uint mouseMsg = unchecked((uint)((lParam.ToInt64() >> 16) & 0xFFFF));
                if (hitTest == HtError && IsMouseButtonDownMessage(mouseMsg))
                {
                    uint style = unchecked((uint)GetWindowLongPtrW(hwnd, GwlStyle).ToInt64());
                    if ((style & WsDisabled) != 0)
                    {
                        // User clicked a disabled parent RAIL window blocked by an owned guest modal dialog.
                        ArmProcessModalIntent(DisabledModalIntentWindowMs);
                    }
                }
            }
            else if (msg == WmSysCommand)
            {
                uint cmd = unchecked((uint)(wParam.ToUInt64() & 0xFFF0UL));
                if ((cmd == ScRestore && IsIconic(hwnd)) || cmd == ScMaximize)
                {
                    uint sendFlags = InSendMessageEx(nint.Zero);
                    bool fromExternalSend = (sendFlags & (IsmexSend | IsmexNotify)) != 0;
                    if (fromExternalSend || IsForegroundOwnedByShell() || IsOurVisibleRailWindowForeground())
                    {
                        ArmHwndIntent(hwnd, TaskbarRestoreIntentWindowMs);
                    }
                }
            }
            else if (msg == WmActivate)
            {
                int state = unchecked((int)(wParam.ToUInt64() & 0xFFFFUL));
                if (state != WaInactive)
                {
                    RaiseSuppressedTopmostDialogsAbove(hwnd);
                }
            }
            else if (msg == WmActivateApp)
            {
                if (wParam == nuint.Zero)
                {
                    // Host foreground left our worker process: immediately clear all armed human-takeover grace windows.
                    ClearAllUserIntents();
                }
            }
            else if (msg == WmNcDestroy)
            {
                s_railWindows.TryRemove(hwnd, out _);
                _ = RemoveWindowSubclass(hwnd, &RailWindowSubclassProc, uIdSubclass);
            }
        }
        catch
        {
            // Never allow managed exceptions to cross native Win32 WndProc boundaries.
        }

        return DefSubclassProc(hwnd, msg, wParam, lParam);
    }

    // ---------- Helpers: Verified 2-Step Non-Activating Maximize, Z-Order Clamping, Intent Management ----------

    /// <summary>
    /// Empirically verified on Windows 11 Build 26300 (Experiment 3F) across <c>Normal→Max</c>,
    /// <c>Min→Max</c>, and <c>Hidden→Max</c>: guarantees <c>IsZoomed == true</c>, 0% host focus
    /// stealing, Z-order strictly behind host foreground, and zero Taskbar button flicker.
    /// </summary>
    private static int ExecuteNonActivatingMaximize(nint hwnd, bool isIconic)
    {
        nint desiredAnchor = ResolveDesiredAnchorForWindow(hwnd, GetWantsTopmost(hwnd));
        // Always probe/apply the anchor first and capture the verified effective anchor (which
        // falls back to HWND_BOTTOM under UIPI / dead anchor) so WM_WINDOWPOSCHANGING never
        // clamps ShowWindow(SW_SHOWMAXIMIZED) to an inaccessible High-IL HWND.
        nint effectiveAnchor = SafeSetWindowPosBehindAnchor(hwnd, desiredAnchor, SwpNoMove | SwpNoSize | SwpNoActivate);

        nint origEx = GetWindowLongPtrW(hwnd, GwlExStyle);
        long origExBits = origEx.ToInt64();
        nint withAppWindow = new(origExBits | WsExAppWindow);
        nint withNoActivate = new(origExBits | WsExAppWindow | WsExNoActivate);

        bool prevSuppress = t_suppressStyleChange;
        nint prevAnchor = t_windowPosChangingAnchor;
        t_suppressStyleChange = true;
        t_windowPosChangingAnchor = effectiveAnchor;
        int result;
        try
        {
            // Add WS_EX_APPWINDOW before WS_EX_NOACTIVATE so Explorer never drops the Taskbar button,
            // and arm WS_EX_NOACTIVATE BEFORE exiting iconic state.
            CallOriginalSetWindowLongPtr(hwnd, GwlExStyle, withAppWindow);
            CallOriginalSetWindowLongPtr(hwnd, GwlExStyle, withNoActivate);

            if (isIconic)
            {
                // On Windows 11 win32k, restoring an iconic window via SW_SHOWNOACTIVATE while WS_EX_NOACTIVATE
                // or WPF_RESTORETOMAXIMIZED is set still activates the window; SW_HIDE clears iconic state
                // non-actively first across both Normal->Min->Max and Max->Min->Max transitions.
                _ = CallOriginalShowWindow(hwnd, SwHide);
            }

            result = CallOriginalShowWindow(hwnd, SwShowMaximized);
        }
        finally
        {
            // Strip WS_EX_NOACTIVATE before restoring original WS_EX_APPWINDOW bit, and clear
            // t_windowPosChangingAnchor before any post-maximize Z-order verification.
            CallOriginalSetWindowLongPtr(hwnd, GwlExStyle, withAppWindow);
            CallOriginalSetWindowLongPtr(hwnd, GwlExStyle, origEx);
            t_windowPosChangingAnchor = prevAnchor;
            t_suppressStyleChange = prevSuppress;
        }

        if (!IsAlreadyProperlyOrderedBelowAnchor(hwnd, effectiveAnchor))
        {
            _ = SafeSetWindowPosBehindAnchor(hwnd, effectiveAnchor, SwpNoMove | SwpNoSize | SwpNoActivate);
        }

        return result;
    }

    private static int CallOriginalShowWindow(nint hwnd, int nCmdShow)
    {
        return s_origShowWindow != null
            ? s_origShowWindow(hwnd, nCmdShow)
            : (ShowWindowFallback(hwnd, nCmdShow) ? 1 : 0);
    }

    private static int CallOriginalSetWindowPos(nint hwnd, nint insertAfter, int x, int y, int cx, int cy, uint flags)
    {
        return s_origSetWindowPos != null
            ? s_origSetWindowPos(hwnd, insertAfter, x, y, cx, cy, flags)
            : (SetWindowPosFallback(hwnd, insertAfter, x, y, cx, cy, flags) ? 1 : 0);
    }

    private static void CallOriginalSetWindowLongPtr(nint hwnd, int index, nint value)
    {
        if (s_origSetWindowLongPtrW != null)
        {
            _ = s_origSetWindowLongPtrW(hwnd, index, value);
        }
        else
        {
            _ = SetWindowLongPtrW(hwnd, index, value);
        }
    }

    private static void ComputeClampedZOrder(
        nint hwnd,
        nint requestedAfter,
        ref nint effectiveAfter,
        ref uint effectiveFlags,
        out bool clamped)
    {
        clamped = false;
        nint hostAnchor = ResolveSafeHostAnchor();

        // Preserve sibling-relative RAIL ordering if the target sibling is already strictly below hostAnchor and non-topmost.
        if (!IsPseudoInsertAfter(requestedAfter)
            && GetWindowProcessId(requestedAfter) == s_selfPid
            && !IsBorderOverlayClass(requestedAfter)
            && (unchecked((uint)GetWindowLongPtrW(requestedAfter, GwlExStyle).ToInt64()) & WsExTopmost) == 0
            && IsWindowStrictlyBelow(requestedAfter, hostAnchor))
        {
            return;
        }

        bool requestsPromotion = requestedAfter == s_hwndTop
            || requestedAfter == s_hwndTopmost
            || requestedAfter == s_hwndNoTopmost
            || IsWindowTopmostOrAboveAnchor(requestedAfter, hostAnchor);

        if (!requestsPromotion)
        {
            return;
        }

        nint desiredAnchor = ResolveDesiredAnchorForWindow(hwnd, GetWantsTopmost(hwnd), hostAnchor);
        bool targetCurrentlyTopmost = (unchecked((uint)GetWindowLongPtrW(hwnd, GwlExStyle).ToInt64()) & WsExTopmost) != 0;

        // Fast-path zero-churn rule: if the window is already non-topmost and sits immediately below desiredAnchor
        // (ignoring SandvisorBorderOverlayClass borders), convert to SWP_NOZORDER so borders never flicker.
        if (!targetCurrentlyTopmost && IsImmediatelyBelowAnchorIgnoringBorders(hwnd, desiredAnchor))
        {
            effectiveFlags |= SwpNoZOrder;
            return;
        }

        // If target is already below desiredAnchor and mstscax wasn't raising it above a sibling RAIL window, avoid churning.
        if (!targetCurrentlyTopmost
            && requestedAfter == s_hwndNoTopmost
            && IsWindowStrictlyBelow(hwnd, desiredAnchor))
        {
            effectiveFlags |= SwpNoZOrder;
            return;
        }

        effectiveAfter = desiredAnchor;
        clamped = true;
    }

    private static nint ResolveDesiredAnchorForWindow(nint hwnd, bool wantsTopmost, nint? precomputedHostAnchor = null)
    {
        nint hostAnchor = precomputedHostAnchor ?? ResolveSafeHostAnchor();
        bool isTier1 = wantsTopmost || GetWindow(hwnd, GwOwner) != nint.Zero;
        if (isTier1 || hostAnchor == s_hwndBottom)
        {
            return hostAnchor;
        }

        // Tier-2 normal RAIL window: stay below any visible Tier-1 RAIL window (e.g., consent.exe UAC / owned modal)
        // so Tier-1 dialogs are never buried behind normal sandbox windows.
        nint lowestTier1 = nint.Zero;
        nint cur = GetWindow(hostAnchor, GwHwndNext);
        for (int i = 0; i < MaxWindowWalkIterations && cur != nint.Zero; i++)
        {
            if (cur != hwnd
                && GetWindowProcessId(cur) == s_selfPid
                && IsWindowVisible(cur)
                && !IsIconic(cur)
                && !IsBorderOverlayClass(cur)
                && (GetWantsTopmost(cur) || GetWindow(cur, GwOwner) != nint.Zero))
            {
                lowestTier1 = cur;
            }

            cur = GetWindow(cur, GwHwndNext);
        }

        return lowestTier1 != nint.Zero ? lowestTier1 : hostAnchor;
    }

    private static void TrackZOrderTopmostIntent(nint hwnd, nint insertAfter)
    {
        if (!s_railWindows.ContainsKey(hwnd) && !IsGatedWorkerWindow(hwnd))
        {
            return;
        }

        if (insertAfter == s_hwndTopmost)
        {
            MarkWantsTopmost(hwnd, true);
        }
        else if (insertAfter == s_hwndNoTopmost || insertAfter == s_hwndBottom)
        {
            MarkWantsTopmost(hwnd, false);
        }
        else if (!IsPseudoInsertAfter(insertAfter) && insertAfter != nint.Zero && IsWindow(insertAfter))
        {
            uint afterEx = unchecked((uint)GetWindowLongPtrW(insertAfter, GwlExStyle).ToInt64());
            if ((afterEx & WsExTopmost) == 0 && !GetWantsTopmost(insertAfter))
            {
                MarkWantsTopmost(hwnd, false);
            }
        }
    }

    private static nint SafeSetWindowPosBehindAnchor(nint hwnd, nint anchor, uint flags)
    {
        // Clear any ambient WM_WINDOWPOSCHANGING anchor clamp so a UIPI fallback to HWND_BOTTOM
        // is never overwritten back to the inaccessible anchor inside RailWindowSubclassProc.
        nint prevAnchor = t_windowPosChangingAnchor;
        t_windowPosChangingAnchor = nint.Zero;
        t_inMstscaxManagedOp++;
        try
        {
            int ok = CallOriginalSetWindowPos(hwnd, anchor, 0, 0, 0, 0, flags);
            if (ok != 0)
            {
                return anchor;
            }

            if (anchor != s_hwndBottom)
            {
                _ = CallOriginalSetWindowPos(hwnd, s_hwndBottom, 0, 0, 0, 0, flags);
            }

            return s_hwndBottom;
        }
        finally
        {
            t_inMstscaxManagedOp--;
            t_windowPosChangingAnchor = prevAnchor;
        }
    }

    private static void RaiseSuppressedTopmostDialogsAbove(nint activatedRailHwnd)
    {
        foreach (KeyValuePair<nint, RailWindowState> pair in s_railWindows)
        {
            nint candidate = pair.Key;
            if (candidate == activatedRailHwnd
                || !pair.Value.WantsTopmost
                || !IsWindow(candidate)
                || !IsWindowVisible(candidate)
                || IsIconic(candidate))
            {
                continue;
            }

            // Only raise candidates whose WS_EX_TOPMOST was actually suppressed by Focus Gate;
            // windows that already hold native WS_EX_TOPMOST need no extra promotion.
            uint candidateEx = unchecked((uint)GetWindowLongPtrW(candidate, GwlExStyle).ToInt64());
            if ((candidateEx & WsExTopmost) != 0)
            {
                continue;
            }

            // Place visible suppressed topmost dialog (e.g., Guest UAC consent.exe) above the activated parent.
            _ = CallOriginalSetWindowPos(candidate, s_hwndTop, 0, 0, 0, 0, SwpNoMove | SwpNoSize | SwpNoActivate);
        }
    }

    private static bool IsPseudoInsertAfter(nint h) =>
        h == s_hwndTop || h == s_hwndBottom || h == s_hwndTopmost || h == s_hwndNoTopmost;

    private static bool IsWindowTopmostOrAboveAnchor(nint candidate, nint hostAnchor)
    {
        if (candidate == nint.Zero || !IsWindow(candidate))
        {
            return false;
        }

        uint ex = unchecked((uint)GetWindowLongPtrW(candidate, GwlExStyle).ToInt64());
        if ((ex & WsExTopmost) != 0)
        {
            return true;
        }

        if (hostAnchor == s_hwndBottom)
        {
            return true;
        }

        return !IsWindowStrictlyBelow(candidate, hostAnchor);
    }

    private static bool IsWindowStrictlyBelow(nint hwnd, nint anchor)
    {
        if (anchor == s_hwndBottom)
        {
            return false;
        }

        if (hwnd == anchor)
        {
            return false;
        }

        nint cur = GetWindow(hwnd, GwHwndPrev);
        for (int i = 0; i < MaxWindowWalkIterations && cur != nint.Zero; i++)
        {
            if (cur == anchor)
            {
                return true;
            }

            cur = GetWindow(cur, GwHwndPrev);
        }

        return false;
    }

    private static bool IsAlreadyProperlyOrderedBelowAnchor(nint hwnd, nint anchor)
    {
        uint ex = unchecked((uint)GetWindowLongPtrW(hwnd, GwlExStyle).ToInt64());
        if ((ex & WsExTopmost) != 0)
        {
            return false;
        }

        return IsWindowStrictlyBelow(hwnd, anchor);
    }

    private static bool IsImmediatelyBelowAnchorIgnoringBorders(nint hwnd, nint anchor)
    {
        if (anchor == s_hwndBottom)
        {
            return false;
        }

        nint cur = GetWindow(hwnd, GwHwndPrev);
        for (int i = 0; i < 16 && cur != nint.Zero; i++)
        {
            if (cur == anchor)
            {
                return true;
            }

            if (GetWindowProcessId(cur) == s_selfPid && IsBorderOverlayClass(cur))
            {
                cur = GetWindow(cur, GwHwndPrev);
                continue;
            }

            return false;
        }

        return false;
    }

    private static bool HasRestoreToMaximizedFlag(nint hwnd)
    {
        var placement = new WindowPlacement { Length = (uint)sizeof(WindowPlacement) };
        return GetWindowPlacement(hwnd, ref placement) && (placement.Flags & WpfRestoreToMaximized) != 0;
    }

    private static bool IsGatedWorkerWindow(nint hwnd)
    {
        if (hwnd == nint.Zero || !IsWindow(hwnd))
        {
            return false;
        }

        if (GetWindowProcessId(hwnd) != s_selfPid)
        {
            return false;
        }

        uint style = unchecked((uint)GetWindowLongPtrW(hwnd, GwlStyle).ToInt64());
        if ((style & WsChild) != 0)
        {
            return false;
        }

        if (IsBorderOverlayClass(hwnd) || IsNativeRailHostClass(hwnd))
        {
            return false;
        }

        return true;
    }

    private static bool IsOurVisibleRailWindowForeground()
    {
        nint fg = GetForegroundWindow();
        if (fg == nint.Zero || GetWindowProcessId(fg) != s_selfPid)
        {
            return false;
        }

        if (!IsWindowVisible(fg))
        {
            return false;
        }

        return !IsBorderOverlayClass(fg) && !IsNativeRailHostClass(fg);
    }

    private static bool IsForegroundOwnedByShell()
    {
        nint fg = GetForegroundWindow();
        if (fg == nint.Zero)
        {
            return false;
        }

        char* cls = stackalloc char[64];
        int len = GetClassNameW(fg, cls, 64);
        if (len <= 0)
        {
            return false;
        }

        ReadOnlySpan<char> name = new(cls, len);
        return name.Equals("Shell_TrayWnd", StringComparison.OrdinalIgnoreCase)
            || name.Equals("Shell_SecondaryTrayWnd", StringComparison.OrdinalIgnoreCase)
            || name.Equals("TaskListThumbnailWnd", StringComparison.OrdinalIgnoreCase)
            || name.Equals("XamlExplorerHostIslandWindow", StringComparison.OrdinalIgnoreCase)
            || name.Equals("MultitaskingViewFrame", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsBorderOverlayClass(nint hwnd) => WindowHasClassName(hwnd, BorderOverlayClassName);

    private static bool IsNativeRailHostClass(nint hwnd) => WindowHasClassName(hwnd, NativeRailHostClassName);

    private static bool WindowHasClassName(nint hwnd, string expected)
    {
        char* cls = stackalloc char[64];
        int len = GetClassNameW(hwnd, cls, 64);
        return len == expected.Length
            && new ReadOnlySpan<char>(cls, len).Equals(expected.AsSpan(), StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsMessageOnlyParent(nint parent) => parent == new nint(-3);

    private static bool IsMouseButtonDownMessage(uint msg) =>
        msg is WmLButtonDown or WmRButtonDown or WmMButtonDown or WmXButtonDown;

    private static bool IsWindowDwmCloaked(nint hwnd)
    {
        int cloaked = 0;
        int hr = DwmGetWindowAttribute(hwnd, DwmwaCloaked, out cloaked, sizeof(int));
        return hr == 0 && cloaked != 0;
    }

    private static uint GetWindowProcessId(nint hwnd)
    {
        _ = GetWindowThreadProcessId(hwnd, out uint pid);
        return pid;
    }

    private static bool IsThreadInOurProcess(uint threadId)
    {
        nint handle = OpenThread(ThreadQueryLimitedInformation, inheritHandle: false, threadId);
        if (handle == nint.Zero)
        {
            return false;
        }

        try
        {
            return GetProcessIdOfThread(handle) == s_selfPid;
        }
        finally
        {
            _ = CloseHandle(handle);
        }
    }

    private static bool GetWantsTopmost(nint hwnd) =>
        s_railWindows.TryGetValue(hwnd, out RailWindowState? state) && state.WantsTopmost;

    private static void MarkWantsTopmost(nint hwnd, bool wantsTopmost)
    {
        if (!wantsTopmost)
        {
            if (s_railWindows.TryGetValue(hwnd, out RailWindowState? existing))
            {
                existing.WantsTopmost = false;
            }

            return;
        }

        if (!s_railWindows.ContainsKey(hwnd) && !WindowHasClassName(hwnd, RailWindowClassName))
        {
            return;
        }

        RailWindowState state = s_railWindows.GetOrAdd(hwnd, static _ => new RailWindowState());
        state.WantsTopmost = true;
    }

    private static void ArmHwndIntent(nint hwnd, long durationMs)
    {
        RailWindowState state = s_railWindows.GetOrAdd(hwnd, static _ => new RailWindowState());
        long until = unchecked(Environment.TickCount64 + durationMs);
        if (until == 0)
        {
            until = 1;
        }

        Volatile.Write(ref state.UserIntentUntilTick64, until);
    }

    private static void ArmProcessModalIntent(long durationMs)
    {
        long until = unchecked(Environment.TickCount64 + durationMs);
        if (until == 0)
        {
            until = 1;
        }

        Volatile.Write(ref s_processModalIntentUntilTick64, until);
    }

    private static void ClearAllUserIntents()
    {
        Volatile.Write(ref s_processModalIntentUntilTick64, 0L);
        foreach (RailWindowState state in s_railWindows.Values)
        {
            Volatile.Write(ref state.UserIntentUntilTick64, 0L);
        }
    }

    // ---------- PE & Win32 Native Structs & Imports ----------

    [StructLayout(LayoutKind.Sequential)]
    private struct ImageDosHeader
    {
        public ushort Magic;
        private fixed ushort _unused[29];
        public int Lfanew;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ImageFileHeader
    {
        public ushort Machine;
        public ushort NumberOfSections;
        public uint TimeDateStamp;
        public uint PointerToSymbolTable;
        public uint NumberOfSymbols;
        public ushort SizeOfOptionalHeader;
        public ushort Characteristics;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ImageDataDirectory
    {
        public uint VirtualAddress;
        public uint Size;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ImageOptionalHeader64
    {
        public ushort Magic;
        public byte MajorLinkerVersion;
        public byte MinorLinkerVersion;
        public uint SizeOfCode;
        public uint SizeOfInitializedData;
        public uint SizeOfUninitializedData;
        public uint AddressOfEntryPoint;
        public uint BaseOfCode;
        public ulong ImageBase;
        public uint SectionAlignment;
        public uint FileAlignment;
        public ushort MajorOperatingSystemVersion;
        public ushort MinorOperatingSystemVersion;
        public ushort MajorImageVersion;
        public ushort MinorImageVersion;
        public ushort MajorSubsystemVersion;
        public ushort MinorSubsystemVersion;
        public uint Win32VersionValue;
        public uint SizeOfImage;
        public uint SizeOfHeaders;
        public uint CheckSum;
        public ushort Subsystem;
        public ushort DllCharacteristics;
        public ulong SizeOfStackReserve;
        public ulong SizeOfStackCommit;
        public ulong SizeOfHeapReserve;
        public ulong SizeOfHeapCommit;
        public uint LoaderFlags;
        public uint NumberOfRvaAndSizes;
        public ImageDataDirectoryArray DataDirectory;
    }

    [InlineArray(16)]
    private struct ImageDataDirectoryArray
    {
        private ImageDataDirectory _element0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ImageNtHeaders64
    {
        public uint Signature;
        public ImageFileHeader FileHeader;
        public ImageOptionalHeader64 OptionalHeader;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ImageImportDescriptor
    {
        public uint OriginalFirstThunk;
        public uint TimeDateStamp;
        public uint ForwarderChain;
        public uint Name;
        public uint FirstThunk;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ImageDelayLoadDescriptor
    {
        public uint Attributes;
        public uint DllNameRva;
        public uint ModuleHandleRva;
        public uint ImportAddressTableRva;
        public uint ImportNameTableRva;
        public uint BoundImportAddressTableRva;
        public uint UnloadInformationTableRva;
        public uint TimeDateStamp;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PointStruct
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RectStruct
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowPlacement
    {
        public uint Length;
        public uint Flags;
        public uint ShowCmd;
        public PointStruct MinPosition;
        public PointStruct MaxPosition;
        public RectStruct NormalPosition;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowPos
    {
        public nint Hwnd;
        public nint HwndInsertAfter;
        public int X;
        public int Y;
        public int Cx;
        public int Cy;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FlashWInfo
    {
        public uint Size;
        public nint Hwnd;
        public uint Flags;
        public uint Count;
        public uint Timeout;
    }

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetModuleHandleW(string? lpModuleName);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetModuleHandleExW(uint dwFlags, nint lpModuleName, out nint phModule);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool VirtualProtect(nint lpAddress, nuint dwSize, uint flNewProtect, out uint lpflOldProtect);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint OpenThread(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint dwThreadId);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetProcessIdOfThread(nint thread);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetForegroundWindow();

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetCurrentThreadId();

    [LibraryImport("user32.dll", EntryPoint = "ShowWindow")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShowWindowFallback(nint hWnd, int nCmdShow);

    [LibraryImport("user32.dll", EntryPoint = "SetWindowPos")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPosFallback(nint hWnd, nint hWndInsertAfter, int x, int y, int cx, int cy, uint uFlags);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetActiveWindow();

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetFocus();

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetShellWindow();

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetTopWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetWindow(nint hWnd, uint uCmd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindowVisible(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsIconic(nint hWnd);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetWindowLongPtrW(nint hWnd, int nIndex);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint SetWindowLongPtrW(nint hWnd, int nIndex, nint dwNewLong);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetClassNameW(nint hWnd, char* lpClassName, int nMaxCount);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowPlacement(nint hWnd, ref WindowPlacement lpwndpl);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint InSendMessageEx(nint lpReserved);

    [LibraryImport("dwmapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DwmGetWindowAttribute(nint hwnd, uint dwAttribute, out int pvAttribute, int cbAttribute);

    [LibraryImport("comctl32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowSubclass(
        nint hWnd,
        delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nuint, nuint, nint> pfnSubclass,
        nuint uIdSubclass,
        nuint dwRefData);

    [LibraryImport("comctl32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RemoveWindowSubclass(
        nint hWnd,
        delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nuint, nuint, nint> pfnSubclass,
        nuint uIdSubclass);

    [LibraryImport("comctl32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DefSubclassProc(nint hWnd, uint uMsg, nuint wParam, nint lParam);
}
