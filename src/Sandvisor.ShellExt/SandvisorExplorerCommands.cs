using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.ShellExt;

[GeneratedComClass]
public sealed partial class SandvisorRootExplorerCommand : IExplorerCommand, IObjectWithSite
{
    public const string ClsidString = "53414E44-5348-454C-4C00-000000000001";
    public static readonly Guid Clsid = new(ClsidString);

    private static readonly Guid s_ephemeralCommandId = new("53414E44-5348-454C-4C00-000000000002");
    private static readonly Guid s_persistentCommandId = new("53414E44-5348-454C-4C00-000000000003");
    private static readonly Guid s_chooseCommandId = new("53414E44-5348-454C-4C00-000000000004");

    private readonly IReadOnlyList<SandvisorSubCommand> _subCommands;
    private nint _site;

    public SandvisorRootExplorerCommand()
    {
        _subCommands =
        [
            new SandvisorSubCommand(
                s_ephemeralCommandId,
                "ContextMenu.RunEphemeral",
                "--run-ephemeral",
                "run --mode ephemeral",
                EXPCMDFLAGS.ECF_DEFAULT),
            new SandvisorSubCommand(
                s_persistentCommandId,
                "ContextMenu.RunPersistent",
                "--run-persistent",
                "run --mode persistent",
                EXPCMDFLAGS.ECF_DEFAULT),
            new SandvisorSubCommand(
                s_chooseCommandId,
                "ContextMenu.ChooseProfile",
                "--choose",
                "choose",
                EXPCMDFLAGS.ECF_SEPARATORBEFORE),
        ];
    }

    public int GetTitle(IShellItemArray? psiItemArray, out string? ppszName)
    {
        ppszName = ShellExtLocalizer.Get("ContextMenu.RootTitle");
        return HResult.Ok;
    }

    public int GetIcon(IShellItemArray? psiItemArray, out string? ppszIcon)
    {
        string? iconLocation = LauncherHelper.ResolveIconLocation();
        if (string.IsNullOrEmpty(iconLocation))
        {
            ppszIcon = null;
            return HResult.NotImplemented;
        }

        ppszIcon = iconLocation;
        return HResult.Ok;
    }

    public int GetToolTip(IShellItemArray? psiItemArray, out string? ppszInfotip)
    {
        ppszInfotip = null;
        return HResult.NotImplemented;
    }

    public int GetCanonicalName(out Guid pguidCommandName)
    {
        pguidCommandName = Clsid;
        return HResult.Ok;
    }

    public int GetState(IShellItemArray? psiItemArray, int fOkToBeSlow, out EXPCMDSTATE pCmdState)
    {
        pCmdState = LauncherHelper.ResolveCommandState(psiItemArray, _site);
        return HResult.Ok;
    }

    public int Invoke(IShellItemArray? psiItemArray, nint pbc)
    {
        return HResult.NotImplemented;
    }

    public int GetFlags(out EXPCMDFLAGS pFlags)
    {
        pFlags = EXPCMDFLAGS.ECF_HASSUBCOMMANDS;
        return HResult.Ok;
    }

    public int EnumSubCommands(out IEnumExplorerCommand? ppEnum)
    {
        ppEnum = new SandvisorSubCommandEnumerator(_subCommands);
        return HResult.Ok;
    }

    public int SetSite(nint pUnkSite)
    {
        LauncherHelper.ReplaceSiteReference(ref _site, pUnkSite);

        for (int i = 0; i < _subCommands.Count; i++)
        {
            _ = _subCommands[i].SetSite(pUnkSite);
        }

        return HResult.Ok;
    }

    public int GetSite(in Guid riid, out nint ppvSite)
    {
        return LauncherHelper.QuerySiteInterface(_site, in riid, out ppvSite);
    }
}

[GeneratedComClass]
public sealed partial class SandvisorSubCommand : IExplorerCommand, IObjectWithSite
{
    private readonly Guid _canonicalName;
    private readonly string _titleKey;
    private readonly string _appFlag;
    private readonly string _cliArgumentsPrefix;
    private readonly EXPCMDFLAGS _flags;
    private nint _site;

    public SandvisorSubCommand(
        Guid canonicalName,
        string titleKey,
        string appFlag,
        string cliArgumentsPrefix,
        EXPCMDFLAGS flags)
    {
        _canonicalName = canonicalName;
        _titleKey = titleKey;
        _appFlag = appFlag;
        _cliArgumentsPrefix = cliArgumentsPrefix;
        _flags = flags;
    }

    public int GetTitle(IShellItemArray? psiItemArray, out string? ppszName)
    {
        ppszName = ShellExtLocalizer.Get(_titleKey);
        return HResult.Ok;
    }

    public int GetIcon(IShellItemArray? psiItemArray, out string? ppszIcon)
    {
        ppszIcon = null;
        return HResult.NotImplemented;
    }

    public int GetToolTip(IShellItemArray? psiItemArray, out string? ppszInfotip)
    {
        ppszInfotip = null;
        return HResult.NotImplemented;
    }

    public int GetCanonicalName(out Guid pguidCommandName)
    {
        pguidCommandName = _canonicalName;
        return HResult.Ok;
    }

    public int GetState(IShellItemArray? psiItemArray, int fOkToBeSlow, out EXPCMDSTATE pCmdState)
    {
        pCmdState = LauncherHelper.ResolveCommandState(psiItemArray, _site);
        return HResult.Ok;
    }

    public int Invoke(IShellItemArray? psiItemArray, nint pbc)
    {
        IReadOnlyList<string> selectedPaths = LauncherHelper.ExtractSelectedPaths(psiItemArray, _site);
        if (selectedPaths.Count == 0)
        {
            ShellExtFailureLog.RecordInvokeFailure(_appFlag, "No selected file paths resolved from IShellItemArray or site.", HResult.InvalidArg);
            return HResult.InvalidArg;
        }

        int hr = LauncherHelper.LaunchTarget(_appFlag, _cliArgumentsPrefix, selectedPaths);
        if (hr < 0)
        {
            ShellExtFailureLog.RecordInvokeFailure(
                _appFlag,
                string.Create(CultureInfo.InvariantCulture, $"LaunchTarget failed for {selectedPaths.Count} path(s)."),
                hr);
        }

        return hr;
    }

    public int GetFlags(out EXPCMDFLAGS pFlags)
    {
        pFlags = _flags;
        return HResult.Ok;
    }

    public int EnumSubCommands(out IEnumExplorerCommand? ppEnum)
    {
        ppEnum = null;
        return HResult.NotImplemented;
    }

    public int SetSite(nint pUnkSite)
    {
        LauncherHelper.ReplaceSiteReference(ref _site, pUnkSite);
        return HResult.Ok;
    }

    public int GetSite(in Guid riid, out nint ppvSite)
    {
        return LauncherHelper.QuerySiteInterface(_site, in riid, out ppvSite);
    }
}

[GeneratedComClass]
public sealed unsafe partial class SandvisorSubCommandEnumerator : IEnumExplorerCommand
{
    private readonly IReadOnlyList<SandvisorSubCommand> _commands;
    private int _index;

    public SandvisorSubCommandEnumerator(IReadOnlyList<SandvisorSubCommand> commands)
        : this(commands, 0)
    {
    }

    private SandvisorSubCommandEnumerator(IReadOnlyList<SandvisorSubCommand> commands, int index)
    {
        _commands = commands;
        _index = index;
    }

    public int Next(uint celt, nint* pUICommand, uint* pceltFetched)
    {
        if (pUICommand is null)
        {
            return HResult.Pointer;
        }

        if (celt > 1 && pceltFetched is null)
        {
            return HResult.InvalidArg;
        }

        if (celt == 0)
        {
            if (pceltFetched is not null)
            {
                *pceltFetched = 0;
            }

            return HResult.Ok;
        }

        uint fetched = 0;
        while (fetched < celt && _index < _commands.Count)
        {
            SandvisorSubCommand command = _commands[_index];
            void* commandPtr = ComInterfaceMarshaller<IExplorerCommand>.ConvertToUnmanaged(command);
            if (commandPtr is null)
            {
                for (uint i = 0; i < fetched; i++)
                {
                    Marshal.Release(pUICommand[i]);
                    pUICommand[i] = 0;
                }

                if (pceltFetched is not null)
                {
                    *pceltFetched = 0;
                }

                return HResult.Fail;
            }

            pUICommand[fetched] = (nint)commandPtr;
            fetched++;
            _index++;
        }

        if (pceltFetched is not null)
        {
            *pceltFetched = fetched;
        }

        return fetched == celt ? HResult.Ok : HResult.False;
    }

    public int Skip(uint celt)
    {
        uint remaining = (uint)(_commands.Count - _index);
        if (celt <= remaining)
        {
            _index += (int)celt;
            return HResult.Ok;
        }

        _index = _commands.Count;
        return HResult.False;
    }

    public int Reset()
    {
        _index = 0;
        return HResult.Ok;
    }

    public int Clone(out IEnumExplorerCommand? ppenum)
    {
        ppenum = new SandvisorSubCommandEnumerator(_commands, _index);
        return HResult.Ok;
    }
}

public static unsafe class LauncherHelper
{
    private ref struct ScopedComObject<TInterface>
        where TInterface : class
    {
        private ComObject? _comObject;

        public ScopedComObject(nint rawPointer)
        {
            if (rawPointer == 0)
            {
                return;
            }

            try
            {
                object wrapped = ComExports.WrapComInstance(rawPointer);
                _comObject = wrapped as ComObject;
                Instance = wrapped as TInterface;
                if (Instance is null)
                {
                    _comObject?.FinalRelease();
                    _comObject = null;
                }
            }
            finally
            {
                Marshal.Release(rawPointer);
            }
        }

        public TInterface? Instance { get; }

        public void Dispose()
        {
            _comObject?.FinalRelease();
            _comObject = null;
        }
    }

    private const string AppExecutableName = "Sandvisor.App.exe";
    private const string CliExecutableName = "sandvisor-cli.exe";
    private const int InitialPathBufferLength = 512;
    private const int MaxPathBufferLength = 32768;
    private const int PidlPathBufferLength = 4096;

    private static readonly Guid s_iidServiceProvider = new("6d5140c1-7436-11ce-8034-00aa006009fa");
    private static readonly Guid s_sidTopLevelBrowser = new("4C96BE40-915C-11CF-99D3-00AA004AE837");
    private static readonly Guid s_sidInPlaceBrowser = new("1D2AE02B-3655-46CC-B63A-285988153BCA");
    private static readonly Guid s_iidShellBrowser = new("000214E2-0000-0000-C000-000000000046");
    private static readonly Guid s_iidFolderView = new("cde725b0-ccc9-4519-917e-325d72fab4ce");
    private static readonly Guid s_iidShellItem = new("43826d1e-e718-42ee-bc55-a1e261c37bfe");
    private static readonly Guid s_iidPersistFolder2 = new("1AC3D9F0-175C-11d1-95BE-00609797EA4F");

    internal static void ReplaceSiteReference(ref nint currentSite, nint newSite)
    {
        if (newSite != 0)
        {
            Marshal.AddRef(newSite);
        }

        nint previous = Interlocked.Exchange(ref currentSite, newSite);
        if (previous != 0)
        {
            Marshal.Release(previous);
        }
    }

    internal static int QuerySiteInterface(nint sitePtr, in Guid riid, out nint ppvSite)
    {
        ppvSite = 0;
        if (sitePtr == 0)
        {
            return HResult.Fail;
        }

        Guid targetIid = riid;
        return Marshal.QueryInterface(sitePtr, in targetIid, out ppvSite);
    }

    public static string? GetModuleDirectory()
    {
        delegate* unmanaged[Stdcall]<int> anchor = &ComExports.DllCanUnloadNow;
        uint flags = Kernel32.GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
            | Kernel32.GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;

        if (Kernel32.GetModuleHandleExW(flags, (nint)anchor, out nint moduleHandle) == 0 || moduleHandle == 0)
        {
            return null;
        }

        int bufferLength = InitialPathBufferLength;
        while (bufferLength <= MaxPathBufferLength)
        {
            char[] buffer = new char[bufferLength];
            fixed (char* bufferPtr = buffer)
            {
                uint written = Kernel32.GetModuleFileNameW(moduleHandle, bufferPtr, (uint)buffer.Length);
                if (written == 0)
                {
                    return null;
                }

                if (written < buffer.Length)
                {
                    string modulePath = new(buffer, 0, (int)written);
                    return Path.GetDirectoryName(modulePath);
                }
            }

            bufferLength *= 2;
        }

        return null;
    }

    public static string? ResolveIconLocation()
    {
        string? moduleDirectory = GetModuleDirectory();
        if (string.IsNullOrEmpty(moduleDirectory))
        {
            return null;
        }

        string appPath = Path.Combine(moduleDirectory, AppExecutableName);
        if (File.Exists(appPath))
        {
            return $"{appPath},0";
        }

        string cliPath = Path.Combine(moduleDirectory, CliExecutableName);
        if (File.Exists(cliPath))
        {
            return $"{cliPath},0";
        }

        return $"{appPath},0";
    }

    public static string? ResolveAppPath()
    {
        string? moduleDirectory = GetModuleDirectory();
        if (string.IsNullOrEmpty(moduleDirectory))
        {
            return null;
        }

        return Path.Combine(moduleDirectory, AppExecutableName);
    }

    public static string? ResolveCliPath()
    {
        string? moduleDirectory = GetModuleDirectory();
        if (string.IsNullOrEmpty(moduleDirectory))
        {
            return null;
        }

        return Path.Combine(moduleDirectory, CliExecutableName);
    }

    public static EXPCMDSTATE ResolveCommandState(IShellItemArray? itemArray, nint sitePtr = 0)
    {
        if (itemArray is not null && itemArray.GetCount(out uint count) >= 0 && count > 0)
        {
            for (uint i = 0; i < count; i++)
            {
                if (itemArray.GetItemAt(i, out IShellItem? item) >= 0
                    && item is not null
                    && item.GetDisplayName(SIGDN.SIGDN_FILESYSPATH, out string? path) >= 0
                    && !string.IsNullOrWhiteSpace(path))
                {
                    return EXPCMDSTATE.ECS_ENABLED;
                }
            }

            return EXPCMDSTATE.ECS_HIDDEN;
        }

        if (sitePtr != 0)
        {
            return !string.IsNullOrWhiteSpace(TryResolveFolderPathFromSite(sitePtr))
                ? EXPCMDSTATE.ECS_ENABLED
                : EXPCMDSTATE.ECS_HIDDEN;
        }

        return EXPCMDSTATE.ECS_ENABLED;
    }

    public static IReadOnlyList<string> ExtractSelectedPaths(IShellItemArray? itemArray, nint sitePtr = 0)
    {
        if (itemArray is not null && itemArray.GetCount(out uint count) >= 0 && count > 0)
        {
            var paths = new List<string>((int)Math.Min(count, 64u));
            for (uint i = 0; i < count; i++)
            {
                if (itemArray.GetItemAt(i, out IShellItem? item) < 0 || item is null)
                {
                    continue;
                }

                if (item.GetDisplayName(SIGDN.SIGDN_FILESYSPATH, out string? filePath) >= 0
                    && !string.IsNullOrWhiteSpace(filePath))
                {
                    paths.Add(filePath);
                }
            }

            if (paths.Count > 0)
            {
                return paths;
            }
        }

        string? siteFolderPath = TryResolveFolderPathFromSite(sitePtr);
        return !string.IsNullOrWhiteSpace(siteFolderPath)
            ? [siteFolderPath]
            : [];
    }

    public static string? TryResolveFolderPathFromSite(nint sitePtr)
    {
        if (sitePtr == 0)
        {
            return null;
        }

        // Fast path: site itself implements IFolderView.
        Guid folderViewIid = s_iidFolderView;
        if (Marshal.QueryInterface(sitePtr, in folderViewIid, out nint directFolderViewPtr) >= 0
            && directFolderViewPtr != 0)
        {
            using var folderViewScope = new ScopedComObject<IFolderView>(directFolderViewPtr);
            if (folderViewScope.Instance is not null)
            {
                return ResolveFolderPathFromFolderView(folderViewScope.Instance);
            }
        }

        // Standard Explorer path: IObjectWithSite -> IServiceProvider -> IShellBrowser -> IFolderView.
        Guid serviceProviderIid = s_iidServiceProvider;
        if (Marshal.QueryInterface(sitePtr, in serviceProviderIid, out nint serviceProviderPtr) < 0
            || serviceProviderPtr == 0)
        {
            return null;
        }

        using var serviceProviderScope = new ScopedComObject<IShellServiceProvider>(serviceProviderPtr);
        if (serviceProviderScope.Instance is null)
        {
            return null;
        }

        IShellServiceProvider serviceProvider = serviceProviderScope.Instance;

        string? pathFromBrowser = TryResolveFolderPathViaShellBrowser(serviceProvider, in s_sidTopLevelBrowser)
            ?? TryResolveFolderPathViaShellBrowser(serviceProvider, in s_sidInPlaceBrowser);
        if (!string.IsNullOrWhiteSpace(pathFromBrowser))
        {
            return pathFromBrowser;
        }

        // Direct SID_SFolderView (= IID_IFolderView) fallback for views that expose IFolderView as a service.
        if (serviceProvider.QueryService(in s_iidFolderView, in s_iidFolderView, out nint serviceFolderViewPtr) >= 0
            && serviceFolderViewPtr != 0)
        {
            using var serviceFolderViewScope = new ScopedComObject<IFolderView>(serviceFolderViewPtr);
            if (serviceFolderViewScope.Instance is not null)
            {
                return ResolveFolderPathFromFolderView(serviceFolderViewScope.Instance);
            }
        }

        return null;
    }

    private static string? TryResolveFolderPathViaShellBrowser(
        IShellServiceProvider serviceProvider,
        in Guid browserServiceId)
    {
        if (serviceProvider.QueryService(in browserServiceId, in s_iidShellBrowser, out nint browserPtr) < 0
            || browserPtr == 0)
        {
            return null;
        }

        using var browserScope = new ScopedComObject<IShellBrowser>(browserPtr);
        if (browserScope.Instance is null)
        {
            return null;
        }

        if (browserScope.Instance.QueryActiveShellView(out nint shellViewPtr) < 0 || shellViewPtr == 0)
        {
            return null;
        }

        nint folderViewPtr;
        try
        {
            Guid folderViewIid = s_iidFolderView;
            if (Marshal.QueryInterface(shellViewPtr, in folderViewIid, out folderViewPtr) < 0 || folderViewPtr == 0)
            {
                return null;
            }
        }
        finally
        {
            Marshal.Release(shellViewPtr);
        }

        using var folderViewScope = new ScopedComObject<IFolderView>(folderViewPtr);
        return folderViewScope.Instance is not null
            ? ResolveFolderPathFromFolderView(folderViewScope.Instance)
            : null;
    }

    private static string? ResolveFolderPathFromFolderView(IFolderView folderView)
    {
        if (folderView.GetFolder(in s_iidShellItem, out nint shellItemPtr) >= 0 && shellItemPtr != 0)
        {
            using var shellItemScope = new ScopedComObject<IShellItem>(shellItemPtr);
            if (shellItemScope.Instance is not null
                && shellItemScope.Instance.GetDisplayName(SIGDN.SIGDN_FILESYSPATH, out string? itemPath) >= 0
                && !string.IsNullOrWhiteSpace(itemPath))
            {
                return itemPath;
            }
        }

        if (folderView.GetFolder(in s_iidPersistFolder2, out nint persistFolderPtr) >= 0 && persistFolderPtr != 0)
        {
            using var persistFolderScope = new ScopedComObject<IPersistFolder2>(persistFolderPtr);
            if (persistFolderScope.Instance is not null
                && persistFolderScope.Instance.GetCurFolder(out nint pidl) >= 0
                && pidl != 0)
            {
                try
                {
                    return TryConvertPidlToFileSystemPath(pidl);
                }
                finally
                {
                    ShellNative.CoTaskMemFree(pidl);
                }
            }
        }

        return null;
    }

    private static string? TryConvertPidlToFileSystemPath(nint pidl)
    {
        char[] pathBuffer = new char[PidlPathBufferLength];
        fixed (char* bufferPtr = pathBuffer)
        {
            if (ShellNative.SHGetPathFromIDListEx(pidl, bufferPtr, (uint)pathBuffer.Length, uOpts: 0) == 0)
            {
                return null;
            }
        }

        int nullIndex = Array.IndexOf(pathBuffer, '\0');
        int length = nullIndex >= 0 ? nullIndex : pathBuffer.Length;
        return length > 0 ? new string(pathBuffer, 0, length) : null;
    }

    public static int LaunchTarget(
        string appFlag,
        string cliFallbackPrefix,
        IReadOnlyList<string> selectedPaths)
    {
        if (selectedPaths.Count == 0)
        {
            return HResult.InvalidArg;
        }

        string? appPath = ResolveAppPath();
        if (!string.IsNullOrEmpty(appPath) && File.Exists(appPath))
        {
            string? workingDirectory = Path.GetDirectoryName(appPath);
            string commandLine = BuildBatchCommandLine(appPath, appFlag, selectedPaths);
            int hr = LaunchProcessSilent(appPath, commandLine, workingDirectory);
            if (hr < 0)
            {
                ShellExtFailureLog.RecordInvokeFailure(appFlag, $"CreateProcessW failed for app '{appPath}'.", hr);
            }

            return hr;
        }

        return LaunchCli(cliFallbackPrefix, selectedPaths);
    }

    public static int LaunchCli(string commandPrefix, IReadOnlyList<string> selectedPaths)
    {
        string? cliPath = ResolveCliPath();
        if (string.IsNullOrEmpty(cliPath) || !File.Exists(cliPath))
        {
            ShellExtFailureLog.RecordInvokeFailure(commandPrefix, $"Neither Sandvisor.App.exe nor sandvisor-cli.exe found (cliPath='{cliPath ?? "null"}').", HResult.FileNotFound);
            return HResult.FileNotFound;
        }

        string? workingDirectory = Path.GetDirectoryName(cliPath);
        int firstFailureHr = HResult.Ok;

        for (int i = 0; i < selectedPaths.Count; i++)
        {
            string commandLine = BuildCommandLine(cliPath, commandPrefix, selectedPaths[i]);
            int hr = LaunchProcessSilent(cliPath, commandLine, workingDirectory);
            if (hr < 0 && firstFailureHr >= 0)
            {
                firstFailureHr = hr;
            }
        }

        return firstFailureHr;
    }

    public static string BuildCommandLine(string executablePath, string commandPrefix, string targetPath)
    {
        string quotedExe = QuoteArgument(executablePath);
        string quotedTarget = QuoteArgument(targetPath);
        return $"{quotedExe} {commandPrefix} {quotedTarget}";
    }

    public static string BuildBatchCommandLine(
        string executablePath,
        string flagPrefix,
        IReadOnlyList<string> targetPaths)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(flagPrefix);
        ArgumentNullException.ThrowIfNull(targetPaths);

        var builder = new StringBuilder();
        builder.Append(QuoteArgument(executablePath));
        builder.Append(' ');
        builder.Append(flagPrefix.Trim());

        for (int i = 0; i < targetPaths.Count; i++)
        {
            string targetPath = targetPaths[i];
            if (string.IsNullOrWhiteSpace(targetPath))
            {
                continue;
            }

            builder.Append(' ');
            builder.Append(QuoteArgument(targetPath));
        }

        return builder.ToString();
    }

    public static string QuoteArgument(string argument)
    {
        var builder = new StringBuilder(argument.Length + 4);
        builder.Append('"');

        int pendingBackslashes = 0;
        for (int i = 0; i < argument.Length; i++)
        {
            char current = argument[i];
            if (current == '\\')
            {
                pendingBackslashes++;
            }
            else if (current == '"')
            {
                builder.Append('\\', (pendingBackslashes * 2) + 1);
                builder.Append('"');
                pendingBackslashes = 0;
            }
            else
            {
                if (pendingBackslashes > 0)
                {
                    builder.Append('\\', pendingBackslashes);
                    pendingBackslashes = 0;
                }

                builder.Append(current);
            }
        }

        if (pendingBackslashes > 0)
        {
            builder.Append('\\', pendingBackslashes * 2);
        }

        builder.Append('"');
        return builder.ToString();
    }

    private static int LaunchProcessSilent(string applicationPath, string commandLine, string? workingDirectory)
    {
        // CreateProcessW may modify lpCommandLine in place; copy to a mutable null-terminated buffer.
        char[] mutableCommandLine = new char[commandLine.Length + 1];
        commandLine.CopyTo(0, mutableCommandLine, 0, commandLine.Length);
        mutableCommandLine[commandLine.Length] = '\0';

        Kernel32.STARTUPINFOW startupInfo = default;
        startupInfo.Size = (uint)sizeof(Kernel32.STARTUPINFOW);

        Kernel32.PROCESS_INFORMATION processInfo = default;

        fixed (char* commandLinePtr = mutableCommandLine)
        {
            int created = Kernel32.CreateProcessW(
                applicationPath,
                commandLinePtr,
                0,
                0,
                0,
                Kernel32.CREATE_NO_WINDOW,
                0,
                workingDirectory,
                &startupInfo,
                &processInfo);

            if (created == 0)
            {
                int win32Error = Marshal.GetLastPInvokeError();
                return HResult.FromWin32(win32Error);
            }
        }

        using var processHandle = new SafeKernelHandle(processInfo.ProcessHandle);
        using var threadHandle = new SafeKernelHandle(processInfo.ThreadHandle);
        return HResult.Ok;
    }
}

internal sealed class SafeKernelHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    internal SafeKernelHandle(nint handle)
        : base(ownsHandle: true)
    {
        SetHandle(handle);
    }

    protected override bool ReleaseHandle()
    {
        return Kernel32.CloseHandle(handle) != 0;
    }
}

/// <summary>
/// Minimal, standalone failure-only logger for <c>Sandvisor.ShellExt.dll</c>.
/// Writes strictly on <c>Invoke</c> failure (never during right-click menu display)
/// to <c>%LocalAppData%\Sandvisor\logs\shellext.log</c> with a 256 KB cap and reparse check.
/// </summary>
internal static class ShellExtFailureLog
{
    private const long MaxLogBytes = 256L * 1024;
    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    internal static void RecordInvokeFailure(string command, string detail, int hResult)
    {
        try
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData))
            {
                return;
            }

            string logsDir = Path.Combine(localAppData, "Sandvisor", "logs");
            Directory.CreateDirectory(logsDir);
            if ((File.GetAttributes(logsDir) & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            string logPath = Path.Combine(logsDir, "shellext.log");
            if (File.Exists(logPath) && (File.GetAttributes(logPath) & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            string entry = string.Create(
                CultureInfo.InvariantCulture,
                $"{DateTimeOffset.UtcNow:yyyy-MM-ddTHH:mm:ss.fffZ} [ERR] [pid={Environment.ProcessId}] [Sandvisor.ShellExt] command='{command}' hr=0x{unchecked((uint)hResult):X8} | {detail}{Environment.NewLine}");
            byte[] bytes = s_utf8NoBom.GetBytes(entry);

            FileMode mode = File.Exists(logPath) && new FileInfo(logPath).Length + bytes.Length > MaxLogBytes
                ? FileMode.Create
                : FileMode.Append;

            using var stream = new FileStream(
                logPath,
                mode,
                FileAccess.Write,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 1024,
                FileOptions.None);
            stream.Write(bytes, 0, bytes.Length);
            stream.Flush();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // Never throw out of Explorer COM extension.
        }
    }
}

internal static unsafe partial class Kernel32
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct STARTUPINFOW
    {
        internal uint Size;
        internal nint Reserved;
        internal nint Desktop;
        internal nint Title;
        internal uint X;
        internal uint Y;
        internal uint XSize;
        internal uint YSize;
        internal uint XCountChars;
        internal uint YCountChars;
        internal uint FillAttribute;
        internal uint Flags;
        internal ushort ShowWindow;
        internal ushort Reserved2Size;
        internal nint Reserved2;
        internal nint StdInput;
        internal nint StdOutput;
        internal nint StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct PROCESS_INFORMATION
    {
        internal nint ProcessHandle;
        internal nint ThreadHandle;
        internal uint ProcessId;
        internal uint ThreadId;
    }

    internal const uint GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT = 0x00000002;
    internal const uint GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS = 0x00000004;
    internal const uint CREATE_NO_WINDOW = 0x08000000;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int GetModuleHandleExW(
        uint dwFlags,
        nint lpModuleName,
        out nint phModule);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetModuleFileNameW(
        nint hModule,
        char* lpFilename,
        uint nSize);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int CreateProcessW(
        string? lpApplicationName,
        char* lpCommandLine,
        nint lpProcessAttributes,
        nint lpThreadAttributes,
        int bInheritHandles,
        uint dwCreationFlags,
        nint lpEnvironment,
        string? lpCurrentDirectory,
        STARTUPINFOW* lpStartupInfo,
        PROCESS_INFORMATION* lpProcessInformation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int CloseHandle(nint hObject);
}

internal static unsafe partial class ShellNative
{
    [LibraryImport("shell32.dll", EntryPoint = "SHGetPathFromIDListEx")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial int SHGetPathFromIDListEx(
        nint pidl,
        char* pszPath,
        uint cchPath,
        uint uOpts);

    [LibraryImport("ole32.dll", EntryPoint = "CoTaskMemFree")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial void CoTaskMemFree(nint pv);
}
