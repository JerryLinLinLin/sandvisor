using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.ShellExt;

public enum ShellSelectionKind
{
    None = 0,
    SingleFile = 1,
    MultiFiles = 2,
    SingleFolder = 3,
    MultiFolders = 4,
    FolderBackground = 5,
    Mixed = 6,
}

public readonly record struct ShellSelectionInfo(ShellSelectionKind Kind, int ItemCount);

public enum SandvisorSubCommandSlot
{
    PrimaryDisposable = 0,
    PrimaryPersistent = 1,
    SecondaryDisposable = 2,
    MixedMapReadOnly = 3,
    ChooseOptions = 4,
}

internal sealed class SelectionClassificationCache
{
    private readonly Lock _gate = new();
    private WeakReference<IShellItemArray>? _lastItemArrayRef;
    private bool _lastHadItemArray;
    private nint _lastSite;
    private bool _lastIsBackground;
    private ShellSelectionInfo _lastResult;
    private bool _hasValue;

    public ShellSelectionInfo Classify(IShellItemArray? itemArray, nint sitePtr, bool isBackgroundVerb)
    {
        lock (_gate)
        {
            if (_hasValue
                && _lastSite == sitePtr
                && _lastIsBackground == isBackgroundVerb)
            {
                if (itemArray is null && !_lastHadItemArray)
                {
                    return _lastResult;
                }

                if (itemArray is not null
                    && _lastHadItemArray
                    && _lastItemArrayRef is not null
                    && _lastItemArrayRef.TryGetTarget(out IShellItemArray? cachedArray)
                    && ReferenceEquals(cachedArray, itemArray))
                {
                    return _lastResult;
                }
            }
        }

        ShellSelectionInfo computed = LauncherHelper.ClassifySelection(itemArray, sitePtr, isBackgroundVerb);

        lock (_gate)
        {
            _lastHadItemArray = itemArray is not null;
            _lastItemArrayRef = itemArray is not null ? new WeakReference<IShellItemArray>(itemArray) : null;
            _lastSite = sitePtr;
            _lastIsBackground = isBackgroundVerb;
            _lastResult = computed;
            _hasValue = true;
        }

        return computed;
    }

    public void Invalidate()
    {
        lock (_gate)
        {
            _hasValue = false;
            _lastItemArrayRef = null;
            _lastHadItemArray = false;
        }
    }
}

[GeneratedComClass]
public sealed partial class SandvisorRootExplorerCommand : IExplorerCommand, IObjectWithSite
{
    public const string ClsidString = "53414E44-5348-454C-4C00-000000000001";
    public const string BackgroundClsidString = "53414E44-5348-454C-4C00-000000000010";
    public static readonly Guid Clsid = new(ClsidString);
    public static readonly Guid BackgroundClsid = new(BackgroundClsidString);

    private static readonly Guid s_ephemeralCommandId = new("53414E44-5348-454C-4C00-000000000002");
    private static readonly Guid s_persistentCommandId = new("53414E44-5348-454C-4C00-000000000003");
    private static readonly Guid s_chooseCommandId = new("53414E44-5348-454C-4C00-000000000004");
    private static readonly Guid s_secondaryDisposableCommandId = new("53414E44-5348-454C-4C00-000000000005");
    private static readonly Guid s_mixedMapReadOnlyCommandId = new("53414E44-5348-454C-4C00-000000000006");

    private readonly bool _isBackgroundVerb;
    private readonly SelectionClassificationCache _classificationCache;
    private readonly IReadOnlyList<SandvisorSubCommand> _subCommands;
    private nint _site;

    public SandvisorRootExplorerCommand(bool isBackgroundVerb = false)
    {
        _isBackgroundVerb = isBackgroundVerb;
        _classificationCache = new SelectionClassificationCache();
        _subCommands =
        [
            new SandvisorSubCommand(
                s_ephemeralCommandId,
                SandvisorSubCommandSlot.PrimaryDisposable,
                EXPCMDFLAGS.ECF_DEFAULT,
                isBackgroundVerb,
                _classificationCache),
            new SandvisorSubCommand(
                s_persistentCommandId,
                SandvisorSubCommandSlot.PrimaryPersistent,
                EXPCMDFLAGS.ECF_DEFAULT,
                isBackgroundVerb,
                _classificationCache),
            new SandvisorSubCommand(
                s_secondaryDisposableCommandId,
                SandvisorSubCommandSlot.SecondaryDisposable,
                EXPCMDFLAGS.ECF_DEFAULT,
                isBackgroundVerb,
                _classificationCache),
            new SandvisorSubCommand(
                s_mixedMapReadOnlyCommandId,
                SandvisorSubCommandSlot.MixedMapReadOnly,
                EXPCMDFLAGS.ECF_DEFAULT,
                isBackgroundVerb,
                _classificationCache),
            new SandvisorSubCommand(
                s_chooseCommandId,
                SandvisorSubCommandSlot.ChooseOptions,
                EXPCMDFLAGS.ECF_SEPARATORBEFORE,
                isBackgroundVerb,
                _classificationCache),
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
        pguidCommandName = _isBackgroundVerb ? BackgroundClsid : Clsid;
        return HResult.Ok;
    }

    public int GetState(IShellItemArray? psiItemArray, int fOkToBeSlow, out EXPCMDSTATE pCmdState)
    {
        ShellSelectionInfo selection = _classificationCache.Classify(psiItemArray, _site, _isBackgroundVerb);
        pCmdState = selection.Kind == ShellSelectionKind.None
            ? EXPCMDSTATE.ECS_HIDDEN
            : EXPCMDSTATE.ECS_ENABLED;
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
        _classificationCache.Invalidate();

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
    private readonly SandvisorSubCommandSlot _slot;
    private readonly EXPCMDFLAGS _flags;
    private readonly bool _isBackgroundVerb;
    private readonly SelectionClassificationCache _classificationCache;
    private nint _site;

    internal SandvisorSubCommand(
        Guid canonicalName,
        SandvisorSubCommandSlot slot,
        EXPCMDFLAGS flags,
        bool isBackgroundVerb,
        SelectionClassificationCache classificationCache)
    {
        _canonicalName = canonicalName;
        _slot = slot;
        _flags = flags;
        _isBackgroundVerb = isBackgroundVerb;
        _classificationCache = classificationCache;
    }

    public int GetTitle(IShellItemArray? psiItemArray, out string? ppszName)
    {
        ShellSelectionInfo selection = _classificationCache.Classify(psiItemArray, _site, _isBackgroundVerb);
        ppszName = LauncherHelper.ResolveSubCommandTitle(_slot, selection);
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
        ShellSelectionInfo selection = _classificationCache.Classify(psiItemArray, _site, _isBackgroundVerb);
        pCmdState = LauncherHelper.ResolveSubCommandState(_slot, selection);
        return HResult.Ok;
    }

    public int Invoke(IShellItemArray? psiItemArray, nint pbc)
    {
        ShellSelectionInfo selection = _classificationCache.Classify(psiItemArray, _site, _isBackgroundVerb);
        (string appFlag, string cliPrefix) = LauncherHelper.ResolveLaunchFlags(_slot, selection);

        IReadOnlyList<string> selectedPaths = LauncherHelper.ExtractSelectedPaths(psiItemArray, _site);
        if (selectedPaths.Count == 0)
        {
            ShellExtFailureLog.RecordInvokeFailure(appFlag, "No selected file paths resolved from IShellItemArray or site.", HResult.InvalidArg);
            return HResult.InvalidArg;
        }

        int hr = LauncherHelper.LaunchTarget(appFlag, cliPrefix, selectedPaths);
        if (hr < 0)
        {
            ShellExtFailureLog.RecordInvokeFailure(
                appFlag,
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
    private const int MaxClassificationScanCount = 128;

    public const int MaxInlineCommandLineLength = 24_000;
    public const int MaxInlinePathCount = 32;
    public const int MaxPathsFileEntries = 4096;
    public const int MaxPathsFileBytes = 2 * 1024 * 1024;

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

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

    internal const string ShellExtDirectoryName = "ShellExt";

    public static string? ResolveInstallDirectory(string? moduleDirectory)
    {
        if (string.IsNullOrWhiteSpace(moduleDirectory))
        {
            return null;
        }

        string trimmed = Path.TrimEndingDirectorySeparator(moduleDirectory.Trim());
        if (string.IsNullOrEmpty(trimmed)
            || !string.Equals(Path.GetFileName(trimmed), ShellExtDirectoryName, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string? parentDirectory = Path.GetDirectoryName(trimmed);
        return string.IsNullOrWhiteSpace(parentDirectory) ? null : parentDirectory;
    }

    public static string? ResolveIconLocation() => ResolveIconLocation(GetModuleDirectory());

    public static string? ResolveIconLocation(string? moduleDirectory)
    {
        string? installDirectory = ResolveInstallDirectory(moduleDirectory);
        if (string.IsNullOrEmpty(installDirectory))
        {
            return null;
        }

        string appPath = Path.Combine(installDirectory, AppExecutableName);
        if (File.Exists(appPath))
        {
            return $"{appPath},0";
        }

        string cliPath = Path.Combine(installDirectory, CliExecutableName);
        if (File.Exists(cliPath))
        {
            return $"{cliPath},0";
        }

        return $"{appPath},0";
    }

    public static string? ResolveAppPath() => ResolveAppPath(GetModuleDirectory());

    public static string? ResolveAppPath(string? moduleDirectory)
    {
        string? installDirectory = ResolveInstallDirectory(moduleDirectory);
        return string.IsNullOrEmpty(installDirectory)
            ? null
            : Path.Combine(installDirectory, AppExecutableName);
    }

    public static string? ResolveCliPath() => ResolveCliPath(GetModuleDirectory());

    public static string? ResolveCliPath(string? moduleDirectory)
    {
        string? installDirectory = ResolveInstallDirectory(moduleDirectory);
        return string.IsNullOrEmpty(installDirectory)
            ? null
            : Path.Combine(installDirectory, CliExecutableName);
    }

    public static EXPCMDSTATE ResolveCommandState(
        IShellItemArray? itemArray,
        nint sitePtr = 0,
        bool isBackgroundVerb = false)
    {
        ShellSelectionInfo selection = ClassifySelection(itemArray, sitePtr, isBackgroundVerb);
        return selection.Kind == ShellSelectionKind.None
            ? EXPCMDSTATE.ECS_HIDDEN
            : EXPCMDSTATE.ECS_ENABLED;
    }

    public static EXPCMDSTATE ResolveSubCommandState(
        SandvisorSubCommandSlot slot,
        ShellSelectionInfo selection)
    {
        if (selection.Kind == ShellSelectionKind.None)
        {
            return EXPCMDSTATE.ECS_HIDDEN;
        }

        if (slot == SandvisorSubCommandSlot.MixedMapReadOnly
            && selection.Kind != ShellSelectionKind.Mixed)
        {
            return EXPCMDSTATE.ECS_HIDDEN;
        }

        return EXPCMDSTATE.ECS_ENABLED;
    }

    public static string ResolveSubCommandTitle(
        SandvisorSubCommandSlot slot,
        ShellSelectionInfo selection)
    {
        int count = Math.Max(1, selection.ItemCount);

        return slot switch
        {
            SandvisorSubCommandSlot.PrimaryDisposable => selection.Kind switch
            {
                ShellSelectionKind.MultiFiles => ShellExtLocalizer.Format("ContextMenu.RunEphemeralMultiFilesFormat", count),
                ShellSelectionKind.SingleFolder => ShellExtLocalizer.Get("ContextMenu.OpenFolderEphemeral"),
                ShellSelectionKind.MultiFolders => ShellExtLocalizer.Format("ContextMenu.OpenFolderEphemeralMultiFormat", count),
                ShellSelectionKind.FolderBackground => ShellExtLocalizer.Get("ContextMenu.OpenCurrentFolderEphemeral"),
                ShellSelectionKind.Mixed => ShellExtLocalizer.Format("ContextMenu.OpenMixedEphemeralFormat", count),
                _ => ShellExtLocalizer.Get("ContextMenu.RunEphemeral"),
            },
            SandvisorSubCommandSlot.PrimaryPersistent => selection.Kind switch
            {
                ShellSelectionKind.MultiFiles => ShellExtLocalizer.Format("ContextMenu.RunPersistentMultiFilesFormat", count),
                ShellSelectionKind.SingleFolder => ShellExtLocalizer.Get("ContextMenu.OpenFolderPersistent"),
                ShellSelectionKind.MultiFolders => ShellExtLocalizer.Format("ContextMenu.OpenFolderPersistentMultiFormat", count),
                ShellSelectionKind.FolderBackground => ShellExtLocalizer.Get("ContextMenu.OpenCurrentFolderPersistent"),
                ShellSelectionKind.Mixed => ShellExtLocalizer.Format("ContextMenu.OpenMixedPersistentFormat", count),
                _ => ShellExtLocalizer.Get("ContextMenu.RunPersistent"),
            },
            SandvisorSubCommandSlot.SecondaryDisposable => selection.Kind switch
            {
                ShellSelectionKind.MultiFiles => ShellExtLocalizer.Format("ContextMenu.OpenReadOnlyEphemeralMultiFilesFormat", count),
                ShellSelectionKind.SingleFolder => ShellExtLocalizer.Get("ContextMenu.CopyFolderEphemeral"),
                ShellSelectionKind.MultiFolders => ShellExtLocalizer.Format("ContextMenu.CopyFolderEphemeralMultiFormat", count),
                ShellSelectionKind.FolderBackground => ShellExtLocalizer.Get("ContextMenu.CopyCurrentFolderEphemeral"),
                ShellSelectionKind.Mixed => ShellExtLocalizer.Format("ContextMenu.CopyAllEphemeralFormat", count),
                _ => ShellExtLocalizer.Get("ContextMenu.OpenReadOnlyEphemeral"),
            },
            SandvisorSubCommandSlot.MixedMapReadOnly =>
                ShellExtLocalizer.Format("ContextMenu.MapAllReadOnlyEphemeralFormat", count),
            SandvisorSubCommandSlot.ChooseOptions =>
                ShellExtLocalizer.Get("ContextMenu.ChooseProfile"),
            _ => ShellExtLocalizer.Get("ContextMenu.RunEphemeral"),
        };
    }

    public static (string AppFlag, string CliPrefix) ResolveLaunchFlags(
        SandvisorSubCommandSlot slot,
        ShellSelectionInfo selection)
    {
        return slot switch
        {
            SandvisorSubCommandSlot.PrimaryDisposable => ("--run-ephemeral", "run --mode ephemeral --delivery auto"),
            SandvisorSubCommandSlot.PrimaryPersistent => ("--run-persistent", "run --mode persistent --delivery auto"),
            SandvisorSubCommandSlot.SecondaryDisposable => selection.Kind is ShellSelectionKind.SingleFile or ShellSelectionKind.MultiFiles
                ? ("--map-ro", "run --mode ephemeral --delivery map-ro")
                : ("--copy-ephemeral", "run --mode ephemeral --delivery copy"),
            SandvisorSubCommandSlot.MixedMapReadOnly => ("--map-ro", "run --mode ephemeral --delivery map-ro"),
            SandvisorSubCommandSlot.ChooseOptions => ("--choose", "choose"),
            _ => ("--run-ephemeral", "run --mode ephemeral --delivery auto"),
        };
    }

    public static ShellSelectionInfo ClassifySelection(
        IShellItemArray? itemArray,
        nint sitePtr = 0,
        bool isBackgroundVerb = false)
    {
        const uint Mask = ShellAttributes.SfgaoFileSystem
            | ShellAttributes.SfgaoFolder
            | ShellAttributes.SfgaoStream;

        if (isBackgroundVerb)
        {
            if (itemArray is not null && itemArray.GetCount(out uint bgCount) >= 0 && bgCount > 0)
            {
                if (itemArray.GetAttributes(ShellAttributes.SiAttribFlagsOr, ShellAttributes.SfgaoFileSystem, out uint bgAttrs) >= 0)
                {
                    return (bgAttrs & ShellAttributes.SfgaoFileSystem) != 0
                        ? new ShellSelectionInfo(ShellSelectionKind.FolderBackground, 1)
                        : new ShellSelectionInfo(ShellSelectionKind.None, 0);
                }

                if (itemArray.GetItemAt(0, out IShellItem? bgItem) >= 0
                    && bgItem is not null
                    && bgItem.GetAttributes(ShellAttributes.SfgaoFileSystem, out uint itemBgAttrs) >= 0)
                {
                    return (itemBgAttrs & ShellAttributes.SfgaoFileSystem) != 0
                        ? new ShellSelectionInfo(ShellSelectionKind.FolderBackground, 1)
                        : new ShellSelectionInfo(ShellSelectionKind.None, 0);
                }

                return new ShellSelectionInfo(ShellSelectionKind.None, 0);
            }

            if (sitePtr != 0)
            {
                return !string.IsNullOrWhiteSpace(TryResolveFolderPathFromSite(sitePtr))
                    ? new ShellSelectionInfo(ShellSelectionKind.FolderBackground, 1)
                    : new ShellSelectionInfo(ShellSelectionKind.None, 0);
            }

            return new ShellSelectionInfo(ShellSelectionKind.FolderBackground, 1);
        }

        if (itemArray is null || itemArray.GetCount(out uint count) < 0 || count == 0)
        {
            if (sitePtr != 0)
            {
                return !string.IsNullOrWhiteSpace(TryResolveFolderPathFromSite(sitePtr))
                    ? new ShellSelectionInfo(ShellSelectionKind.FolderBackground, 1)
                    : new ShellSelectionInfo(ShellSelectionKind.None, 0);
            }

            return itemArray is null
                ? new ShellSelectionInfo(ShellSelectionKind.SingleFile, 1)
                : new ShellSelectionInfo(ShellSelectionKind.None, 0);
        }

        int totalCount = count > int.MaxValue ? int.MaxValue : (int)count;

        // O(1) attribute-mask classification: avoids SIGDN_FILESYSPATH disk I/O during menu render.
        bool gotOr = itemArray.GetAttributes(ShellAttributes.SiAttribFlagsOr, Mask, out uint orAttrs) >= 0;
        bool gotAnd = itemArray.GetAttributes(ShellAttributes.SiAttribFlagsAnd, Mask, out uint andAttrs) >= 0;

        if (gotOr && gotAnd)
        {
            if ((orAttrs & ShellAttributes.SfgaoFileSystem) == 0)
            {
                return new ShellSelectionInfo(ShellSelectionKind.None, 0);
            }

            if ((andAttrs & ShellAttributes.SfgaoFileSystem) != 0)
            {
                bool anyFolder = (orAttrs & ShellAttributes.SfgaoFolder) != 0;
                bool allFolder = (andAttrs & ShellAttributes.SfgaoFolder) != 0;
                bool anyStream = (orAttrs & ShellAttributes.SfgaoStream) != 0;
                bool allStream = (andAttrs & ShellAttributes.SfgaoStream) != 0;

                // 1. No item has SFGAO_FOLDER -> all regular files.
                if (!anyFolder)
                {
                    return new ShellSelectionInfo(
                        totalCount == 1 ? ShellSelectionKind.SingleFile : ShellSelectionKind.MultiFiles,
                        totalCount);
                }

                // 2. All items have SFGAO_FOLDER and none have SFGAO_STREAM -> all real directories.
                if (allFolder && !anyStream)
                {
                    return new ShellSelectionInfo(
                        totalCount == 1 ? ShellSelectionKind.SingleFolder : ShellSelectionKind.MultiFolders,
                        totalCount);
                }

                // 3. All items have SFGAO_STREAM (e.g., compressed .zip/.cab archives) -> treat as files.
                if (allStream)
                {
                    return new ShellSelectionInfo(
                        totalCount == 1 ? ShellSelectionKind.SingleFile : ShellSelectionKind.MultiFiles,
                        totalCount);
                }

                // 4. Some items have SFGAO_FOLDER and none have SFGAO_STREAM -> unambiguous mix of files and folders.
                if (!allFolder && !anyStream)
                {
                    return new ShellSelectionInfo(ShellSelectionKind.Mixed, totalCount);
                }
            }
        }

        // Bounded per-item SFGAO fallback ONLY when stream-folder (.zip) or partial-virtual ambiguity exists
        // or when IShellItemArray.GetAttributes is unavailable.
        return ClassifySelectionBoundedScan(itemArray, totalCount, Mask);
    }

    private static ShellSelectionInfo ClassifySelectionBoundedScan(
        IShellItemArray itemArray,
        int totalCount,
        uint attributeMask)
    {
        int scanLimit = Math.Min(totalCount, MaxClassificationScanCount);
        bool hasFile = false;
        bool hasFolder = false;
        int fileSystemCount = 0;

        for (int i = 0; i < scanLimit; i++)
        {
            if (itemArray.GetItemAt((uint)i, out IShellItem? item) < 0 || item is null)
            {
                continue;
            }

            if (item.GetAttributes(attributeMask, out uint attrs) < 0)
            {
                continue;
            }

            if ((attrs & ShellAttributes.SfgaoFileSystem) == 0)
            {
                continue;
            }

            fileSystemCount++;
            bool isRealDirectory = (attrs & ShellAttributes.SfgaoFolder) != 0
                && (attrs & ShellAttributes.SfgaoStream) == 0;
            if (isRealDirectory)
            {
                hasFolder = true;
            }
            else
            {
                hasFile = true;
            }

            if (hasFile && hasFolder && totalCount > scanLimit)
            {
                return new ShellSelectionInfo(ShellSelectionKind.Mixed, totalCount);
            }
        }

        if (fileSystemCount == 0)
        {
            return new ShellSelectionInfo(ShellSelectionKind.None, 0);
        }

        int reportedCount = totalCount > scanLimit ? totalCount : fileSystemCount;
        if (hasFile && hasFolder)
        {
            return new ShellSelectionInfo(ShellSelectionKind.Mixed, reportedCount);
        }

        if (hasFolder)
        {
            return new ShellSelectionInfo(
                reportedCount == 1 ? ShellSelectionKind.SingleFolder : ShellSelectionKind.MultiFolders,
                reportedCount);
        }

        return new ShellSelectionInfo(
            reportedCount == 1 ? ShellSelectionKind.SingleFile : ShellSelectionKind.MultiFiles,
            reportedCount);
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
            return LaunchExecutableBatch(appPath, appFlag, selectedPaths, hideConsoleWindow: false);
        }

        return LaunchCli(cliFallbackPrefix, selectedPaths);
    }

    public static int LaunchCli(string commandPrefix, IReadOnlyList<string> selectedPaths)
    {
        if (selectedPaths.Count == 0)
        {
            return HResult.InvalidArg;
        }

        string? cliPath = ResolveCliPath();
        if (string.IsNullOrEmpty(cliPath) || !File.Exists(cliPath))
        {
            ShellExtFailureLog.RecordInvokeFailure(
                commandPrefix,
                $"Neither Sandvisor.App.exe nor sandvisor-cli.exe found (cliPath='{cliPath ?? "null"}', moduleDir='{GetModuleDirectory() ?? "null"}').",
                HResult.FileNotFound);
            return HResult.FileNotFound;
        }

        return LaunchExecutableBatch(cliPath, commandPrefix, selectedPaths, hideConsoleWindow: true);
    }

    private static int LaunchExecutableBatch(
        string executablePath,
        string flagPrefix,
        IReadOnlyList<string> selectedPaths,
        bool hideConsoleWindow)
    {
        string? commandLine = BuildInvocationCommandLine(
            executablePath,
            flagPrefix,
            selectedPaths,
            out string? tempPathsFile);
        if (string.IsNullOrEmpty(commandLine))
        {
            ShellExtFailureLog.RecordInvokeFailure(
                flagPrefix,
                string.Create(CultureInfo.InvariantCulture, $"Failed to prepare batch command line for {selectedPaths.Count} path(s)."),
                HResult.InvalidArg);
            return HResult.InvalidArg;
        }

        string? workingDirectory = Path.GetDirectoryName(executablePath);
        int hr = LaunchProcess(executablePath, commandLine, workingDirectory, hideConsoleWindow);
        if (hr < 0)
        {
            TryDeleteFileBestEffort(tempPathsFile);
            ShellExtFailureLog.RecordInvokeFailure(flagPrefix, $"CreateProcessW failed for '{executablePath}'.", hr);
        }

        return hr;
    }

    public static string? BuildInvocationCommandLine(
        string executablePath,
        string flagPrefix,
        IReadOnlyList<string> targetPaths,
        out string? tempPathsFile,
        string? tempRootOverride = null)
    {
        tempPathsFile = null;
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(flagPrefix);
        ArgumentNullException.ThrowIfNull(targetPaths);

        var cleaned = new List<string>(Math.Min(targetPaths.Count, MaxPathsFileEntries));
        for (int i = 0; i < targetPaths.Count; i++)
        {
            string entry = targetPaths[i];
            if (string.IsNullOrWhiteSpace(entry))
            {
                continue;
            }

            if (cleaned.Count >= MaxPathsFileEntries)
            {
                return null;
            }

            cleaned.Add(entry.Trim());
        }

        if (cleaned.Count == 0)
        {
            return null;
        }

        string inlineCommandLine = BuildBatchCommandLine(executablePath, flagPrefix, cleaned);
        if (cleaned.Count <= MaxInlinePathCount && inlineCommandLine.Length <= MaxInlineCommandLineLength)
        {
            return inlineCommandLine;
        }

        if (TryWritePathsFile(cleaned, out string? writtenPath, tempRootOverride) && !string.IsNullOrEmpty(writtenPath))
        {
            tempPathsFile = writtenPath;
            return $"{QuoteArgument(executablePath)} {flagPrefix.Trim()} --paths-file {QuoteArgument(writtenPath)}";
        }

        // Only fall back to inline if safely under CreateProcessW's command-line length budget.
        return inlineCommandLine.Length <= MaxInlineCommandLineLength ? inlineCommandLine : null;
    }

    internal static bool TryWritePathsFile(
        IReadOnlyList<string> paths,
        out string? filePath,
        string? tempRootOverride = null)
    {
        filePath = null;
        if (paths.Count == 0 || paths.Count > MaxPathsFileEntries)
        {
            return false;
        }

        try
        {
            string tempDir;
            if (!string.IsNullOrWhiteSpace(tempRootOverride))
            {
                tempDir = Path.GetFullPath(tempRootOverride);
                Directory.CreateDirectory(tempDir);
                if ((File.GetAttributes(tempDir) & FileAttributes.ReparsePoint) != 0)
                {
                    return false;
                }
            }
            else
            {
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (string.IsNullOrWhiteSpace(localAppData))
                {
                    return false;
                }

                string sandvisorDir = Path.Combine(localAppData, "Sandvisor");
                Directory.CreateDirectory(sandvisorDir);
                if ((File.GetAttributes(sandvisorDir) & FileAttributes.ReparsePoint) != 0)
                {
                    return false;
                }

                tempDir = Path.Combine(sandvisorDir, "temp");
                Directory.CreateDirectory(tempDir);
                if ((File.GetAttributes(tempDir) & FileAttributes.ReparsePoint) != 0)
                {
                    return false;
                }
            }

            var contentBuilder = new StringBuilder(paths.Count * 64);
            for (int i = 0; i < paths.Count; i++)
            {
                if (paths[i].IndexOfAny(['\r', '\n', '\0']) >= 0)
                {
                    return false;
                }

                contentBuilder.Append(paths[i]);
                contentBuilder.Append('\n');
            }

            byte[] payload = s_utf8NoBom.GetBytes(contentBuilder.ToString());
            if (payload.Length > MaxPathsFileBytes)
            {
                return false;
            }

            string candidatePath = Path.Combine(tempDir, $"paths-{Guid.NewGuid():N}.txt");
            using var stream = new FileStream(
                candidatePath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 4096,
                FileOptions.None);
            stream.Write(payload, 0, payload.Length);
            stream.Flush();
            filePath = candidatePath;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return false;
        }
    }

    private static void TryDeleteFileBestEffort(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // Best-effort cleanup on failed launch.
        }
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

    private static int LaunchProcess(
        string applicationPath,
        string commandLine,
        string? workingDirectory,
        bool hideConsoleWindow)
    {
        // CreateProcessW may modify lpCommandLine in place; copy to a mutable null-terminated buffer.
        char[] mutableCommandLine = new char[commandLine.Length + 1];
        commandLine.CopyTo(0, mutableCommandLine, 0, commandLine.Length);
        mutableCommandLine[commandLine.Length] = '\0';

        Kernel32.STARTUPINFOW startupInfo = default;
        startupInfo.Size = (uint)sizeof(Kernel32.STARTUPINFOW);
        if (!hideConsoleWindow)
        {
            startupInfo.Flags = Kernel32.STARTF_USESHOWWINDOW;
            startupInfo.ShowWindow = Kernel32.SW_SHOWNORMAL;
        }

        uint creationFlags = hideConsoleWindow ? Kernel32.CREATE_NO_WINDOW : 0u;
        Kernel32.PROCESS_INFORMATION processInfo = default;

        // Transfer Explorer's COM-granted foreground activation right across the surrogate/process
        // boundary before starting the child. Calling AllowSetForegroundWindow(childPid) immediately
        // after CreateProcessW fails with ERROR_INVALID_PARAMETER (87) before the new process initializes
        // Win32 GUI state; Sandvisor.App narrows ASFW_ANY to the tray/UI PID via Named Pipe handoff.
        _ = User32.AllowSetForegroundWindow(User32.ASFW_ANY);

        fixed (char* commandLinePtr = mutableCommandLine)
        {
            int created = Kernel32.CreateProcessW(
                applicationPath,
                commandLinePtr,
                0,
                0,
                0,
                creationFlags,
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
    internal const uint STARTF_USESHOWWINDOW = 0x00000001;
    internal const ushort SW_SHOWNORMAL = 1;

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

internal static partial class User32
{
    internal const uint ASFW_ANY = 0xFFFFFFFFu;

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool AllowSetForegroundWindow(uint dwProcessId);
}
