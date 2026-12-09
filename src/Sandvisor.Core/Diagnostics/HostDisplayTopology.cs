using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Sandvisor.Core.Diagnostics;

public readonly record struct HostMonitorDescriptor(
    int Index,
    string DeviceName,
    bool IsPrimary,
    int Left,
    int Top,
    int Right,
    int Bottom,
    int WorkLeft,
    int WorkTop,
    int WorkRight,
    int WorkBottom,
    uint DpiX,
    uint DpiY)
{
    public int Width => Right - Left;

    public int Height => Bottom - Top;

    public uint ScalePercent => DpiX > 0 ? (uint)Math.Round(DpiX * 100.0 / 96.0) : 100u;
}

public sealed record HostDisplayTopologySnapshot(
    int VirtualLeft,
    int VirtualTop,
    int VirtualWidth,
    int VirtualHeight,
    uint SystemDpi,
    string? MstscAxFileVersion,
    IReadOnlyList<HostMonitorDescriptor> Monitors)
{
    public uint SystemScalePercent => SystemDpi > 0 ? (uint)Math.Round(SystemDpi * 100.0 / 96.0) : 100u;

    public string FormatSummary()
    {
        var sb = new StringBuilder(512);
        sb.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"VirtualDesktop=({VirtualLeft},{VirtualTop}) {VirtualWidth}x{VirtualHeight} SystemDpi={SystemDpi} ({SystemScalePercent}%) MonitorCount={Monitors.Count}"));

        if (!string.IsNullOrWhiteSpace(MstscAxFileVersion))
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"mstscax.dll={MstscAxFileVersion}");
        }

        for (int i = 0; i < Monitors.Count; i++)
        {
            HostMonitorDescriptor m = Monitors[i];
            sb.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"  Monitor[{m.Index}] {(m.IsPrimary ? "PRIMARY" : "secondary")} device={m.DeviceName} bounds=({m.Left},{m.Top})-({m.Right},{m.Bottom}) [{m.Width}x{m.Height}] work=({m.WorkLeft},{m.WorkTop})-({m.WorkRight},{m.WorkBottom}) dpi={m.DpiX}x{m.DpiY} ({m.ScalePercent}%)"));
        }

        return sb.ToString().TrimEnd();
    }

    public string FormatCompactLine()
    {
        var sb = new StringBuilder(256);
        sb.Append(string.Create(
            CultureInfo.InvariantCulture,
            $"monitors={Monitors.Count} virtual=({VirtualLeft},{VirtualTop} {VirtualWidth}x{VirtualHeight}) sysDpi={SystemDpi}({SystemScalePercent}%)"));

        if (!string.IsNullOrWhiteSpace(MstscAxFileVersion))
        {
            sb.Append(" mstscax=");
            sb.Append(MstscAxFileVersion);
        }

        for (int i = 0; i < Monitors.Count; i++)
        {
            HostMonitorDescriptor m = Monitors[i];
            sb.Append(string.Create(
                CultureInfo.InvariantCulture,
                $" | [{m.Index}:{(m.IsPrimary ? "P" : "S")} {m.Width}x{m.Height}@({m.Left},{m.Top}) {m.ScalePercent}%]"));
        }

        return sb.ToString();
    }
}

/// <summary>
/// Captures host multi-monitor coordinates, per-monitor DPI scaling, and <c>mstscax.dll</c>
/// version for RAIL worker diagnostics and client diagnostic bundle export.
/// </summary>
public static partial class HostDisplayTopology
{
    private const int SmXVirtualScreen = 76;
    private const int SmYVirtualScreen = 77;
    private const int SmCxVirtualScreen = 78;
    private const int SmCyVirtualScreen = 79;
    private const uint MonitorInfoFlagPrimary = 0x00000001u;
    private const int MdtEffectiveDpi = 0;

    [ThreadStatic]
    private static List<HostMonitorDescriptor>? t_monitors;

    public static HostDisplayTopologySnapshot Capture()
    {
        int virtualLeft = GetSystemMetrics(SmXVirtualScreen);
        int virtualTop = GetSystemMetrics(SmYVirtualScreen);
        int virtualWidth = GetSystemMetrics(SmCxVirtualScreen);
        int virtualHeight = GetSystemMetrics(SmCyVirtualScreen);
        uint systemDpi = GetDpiForSystem();
        if (systemDpi == 0)
        {
            systemDpi = 96u;
        }

        List<HostMonitorDescriptor> monitors = [];
        t_monitors = monitors;
        try
        {
            unsafe
            {
                _ = EnumDisplayMonitors(nint.Zero, nint.Zero, &OnEnumMonitor, nint.Zero);
            }
        }
        finally
        {
            t_monitors = null;
        }

        string? mstscAxVersion = TryReadMstscAxFileVersion();
        return new HostDisplayTopologySnapshot(
            virtualLeft,
            virtualTop,
            virtualWidth,
            virtualHeight,
            systemDpi,
            mstscAxVersion,
            monitors);
    }

    private static string? TryReadMstscAxFileVersion()
    {
        try
        {
            string dllPath = Path.Combine(Environment.SystemDirectory, "mstscax.dll");
            if (!File.Exists(dllPath))
            {
                return null;
            }

            FileVersionInfo info = FileVersionInfo.GetVersionInfo(dllPath);
            return string.IsNullOrWhiteSpace(info.FileVersion) ? info.ProductVersion : info.FileVersion;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static unsafe int OnEnumMonitor(nint hMonitor, nint hdcMonitor, Rect* lprcMonitor, nint dwData)
    {
        List<HostMonitorDescriptor>? list = t_monitors;
        if (list is null)
        {
            return 0;
        }

        MonitorInfoExW info = default;
        info.Size = (uint)sizeof(MonitorInfoExW);
        if (!GetMonitorInfoW(hMonitor, ref info))
        {
            return 1;
        }

        uint dpiX = 96u;
        uint dpiY = 96u;
        if (GetDpiForMonitor(hMonitor, MdtEffectiveDpi, out uint queriedX, out uint queriedY) == 0
            && queriedX > 0
            && queriedY > 0)
        {
            dpiX = queriedX;
            dpiY = queriedY;
        }

        string deviceName = ReadFixedCharBuffer(info.DeviceName, 32);
        list.Add(new HostMonitorDescriptor(
            Index: list.Count,
            DeviceName: deviceName,
            IsPrimary: (info.Flags & MonitorInfoFlagPrimary) != 0,
            Left: info.Monitor.Left,
            Top: info.Monitor.Top,
            Right: info.Monitor.Right,
            Bottom: info.Monitor.Bottom,
            WorkLeft: info.Work.Left,
            WorkTop: info.Work.Top,
            WorkRight: info.Work.Right,
            WorkBottom: info.Work.Bottom,
            DpiX: dpiX,
            DpiY: dpiY));

        return 1;
    }

    private static unsafe string ReadFixedCharBuffer(char* buffer, int capacity)
    {
        int length = 0;
        while (length < capacity && buffer[length] != '\0')
        {
            length++;
        }

        return length > 0 ? new string(buffer, 0, length) : string.Empty;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct MonitorInfoExW
    {
        public uint Size;
        public Rect Monitor;
        public Rect Work;
        public uint Flags;
        public fixed char DeviceName[32];
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetSystemMetrics(int nIndex);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetDpiForSystem();

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool EnumDisplayMonitors(
        nint hdc,
        nint lprcClip,
        delegate* unmanaged[Stdcall]<nint, nint, Rect*, nint, int> lpfnEnum,
        nint dwData);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetMonitorInfoW(nint hMonitor, ref MonitorInfoExW lpmi);

    [LibraryImport("shcore.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetDpiForMonitor(nint hmonitor, int dpiType, out uint dpiX, out uint dpiY);
}
