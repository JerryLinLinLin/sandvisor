using System.Runtime.InteropServices;
using Microsoft.Win32;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Interop;

public sealed record GpuCopyToVmEntry(
    string SourceHostPath,
    string DestinationFileName,
    bool IsWow64,
    bool Overwrite);

public static partial class GpuDiscovery
{
    [StructLayout(LayoutKind.Sequential)]
    private struct DevPropKey
    {
        public Guid FormatId;
        public uint PropertyId;

        public DevPropKey(Guid formatId, uint propertyId)
        {
            FormatId = formatId;
            PropertyId = propertyId;
        }
    }

    private static unsafe partial class NativeMethods
    {
        private const string CfgMgr32Dll = "cfgmgr32.dll";
        private const string SetupApiDll = "setupapi.dll";

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Get_Device_Interface_List_SizeW",
            StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint CmGetDeviceInterfaceListSizeW(
            out uint pulLen,
            in Guid interfaceClassGuid,
            string? pDeviceId,
            uint ulFlags);

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Get_Device_Interface_ListW",
            StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint CmGetDeviceInterfaceListW(
            in Guid interfaceClassGuid,
            string? pDeviceId,
            char* buffer,
            uint bufferLen,
            uint ulFlags);

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Get_Device_Interface_PropertyW",
            StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint CmGetDeviceInterfacePropertyW(
            string pszDeviceInterface,
            in DevPropKey propertyKey,
            out uint propertyType,
            byte* propertyBuffer,
            ref uint propertyBufferSize,
            uint ulFlags);

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Locate_DevNodeW",
            StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint CmLocateDevNodeW(
            out uint pdnDevInst,
            string pDeviceId,
            uint ulFlags);

        [LibraryImport(
            CfgMgr32Dll,
            EntryPoint = "CM_Get_DevNode_PropertyW")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint CmGetDevNodePropertyW(
            uint dnDevInst,
            in DevPropKey propertyKey,
            out uint propertyType,
            byte* propertyBuffer,
            ref uint propertyBufferSize,
            uint ulFlags);

        [LibraryImport(
            SetupApiDll,
            EntryPoint = "SetupGetInfDriverStoreLocationW",
            SetLastError = true,
            StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int SetupGetInfDriverStoreLocationW(
            string fileName,
            nint alternatePlatformInfo,
            string? localeName,
            char* returnBuffer,
            uint returnBufferSize,
            out uint requiredSize);
    }

    private const uint CrSuccess = 0x00000000;
    private const uint CrBufferSmall = 0x0000001A;
    private const uint CmGetDeviceInterfaceListPresent = 0x00000000;
    private const uint CmLocateDevNodeNormal = 0x00000000;
    private const uint DevPropTypeGuid = 0x0000000D;
    private const uint DevPropTypeString = 0x00000012;
    private const uint DevPropTypeStringList = 0x00002012;
    private const int MaxEnumerationRetries = 4;
    private const string GpuParavToken = "GPUPARAV";

    // Win32 GUID_DEVINTERFACE_GPUPARAV
    public static readonly Guid GpuParavirtualizationInterfaceClass = new("064092b3-625e-43bf-9eb5-dc845897dd59");

    // Win32 GUID_DEVCLASS_SOFTWARECOMPONENT
    private static readonly Guid s_softwareComponentClassGuid = new("5c4c3332-344d-483c-8739-259e934c9cc8");

    // Documented Windows SDK devpkey.h property keys
    private static readonly DevPropKey s_devPropKeyInstanceId =
        new(new Guid("78c34fc8-104a-4aca-9ea4-524d52996e57"), 256);
    private static readonly DevPropKey s_devPropKeyName =
        new(new Guid("b725f130-47ef-101a-a5f1-02608c9eebac"), 10);
    private static readonly DevPropKey s_devPropKeyDeviceDesc =
        new(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 2);
    private static readonly DevPropKey s_devPropKeyService =
        new(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 6);
    private static readonly DevPropKey s_devPropKeyClassGuid =
        new(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 10);
    private static readonly DevPropKey s_devPropKeyDriver =
        new(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 11);
    private static readonly DevPropKey s_devPropKeyFriendlyName =
        new(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 14);
    private static readonly DevPropKey s_devPropKeyDriverDesc =
        new(new Guid("a8b865dd-2e3d-4094-ad97-e593a70c75d6"), 4);
    private static readonly DevPropKey s_devPropKeyDriverInfPath =
        new(new Guid("a8b865dd-2e3d-4094-ad97-e593a70c75d6"), 5);
    private static readonly DevPropKey s_devPropKeyDriverIncludedInfs =
        new(new Guid("a8b865dd-2e3d-4094-ad97-e593a70c75d6"), 16);
    private static readonly DevPropKey s_devPropKeyExtendedConfigurationIds =
        new(new Guid("540b947e-8b40-45bc-a8a2-6a0b894cbda2"), 15);
    private static readonly DevPropKey s_devPropKeyChildren =
        new(new Guid("4340a6c5-93fa-4706-972c-7b648008a5a7"), 9);

    private static readonly HashSet<string> s_protectedCrtFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "vcruntime140_32.dll",
        "msvcp140.dll",
        "msvcp140_32.dll",
    };

    private static readonly (string SubKeyName, bool IsWow64, bool Overwrite)[] s_copyToVmSubKeys =
    [
        ("CopyToVmOverwrite", false, true),
        ("CopyToVmWhenNewer", false, false),
        ("CopyToVmOverwriteWow64", true, true),
        ("CopyToVmWhenNewerWow64", true, false),
    ];

    public static string GetHostDriverStoreFileRepositoryPath()
    {
        return Path.Combine(Environment.SystemDirectory, "DriverStore", "FileRepository");
    }

    /// <summary>
    /// Normalizes a GPU-PV device interface path for HCS <c>AssignmentMode="List"</c>.
    /// <c>vmcompute.exe!GpuDetails::AddGpu</c> uppercases the 8-char <c>GPUPARAV</c> token in-place
    /// and matches keys in <c>AssignmentRequest</c> with a case-sensitive <c>wmemcmp</c>.
    /// Preserves the exact live prefix casing from <c>CM_Get_Device_Interface_ListW</c>.
    /// </summary>
    public static string? NormalizeGpuParavInterfacePath(string? deviceInterfacePath)
    {
        if (string.IsNullOrWhiteSpace(deviceInterfacePath))
        {
            return null;
        }

        string trimmed = deviceInterfacePath.Trim();
        int index = trimmed.IndexOf(GpuParavToken, StringComparison.OrdinalIgnoreCase);
        if (index < 0)
        {
            return null;
        }

        return string.Concat(
            trimmed.AsSpan(0, index),
            GpuParavToken,
            trimmed.AsSpan(index + GpuParavToken.Length));
    }

    public static IReadOnlyList<HostGpuDeviceInfo> EnumeratePartitionableGpus()
    {
        List<string> interfacePaths = EnumerateDeviceInterfacePaths(GpuParavirtualizationInterfaceClass);
        if (interfacePaths.Count == 0)
        {
            return [];
        }

        string fileRepositoryRoot = GetHostDriverStoreFileRepositoryPath();
        var results = new List<HostGpuDeviceInfo>(interfacePaths.Count);
        var seenInstanceIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenInterfaces = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string rawInterfacePath in interfacePaths)
        {
            // vmcompute.exe unconditionally skips interfaces that do not contain the GPUPARAV token.
            string? canonicalInterfacePath = NormalizeGpuParavInterfacePath(rawInterfacePath);
            if (string.IsNullOrEmpty(canonicalInterfacePath) || !seenInterfaces.Add(canonicalInterfacePath))
            {
                continue;
            }

            string? instanceId = TryGetDeviceInterfaceStringProperty(rawInterfacePath, s_devPropKeyInstanceId);
            if (!string.IsNullOrWhiteSpace(instanceId) && !seenInstanceIds.Add(instanceId))
            {
                continue;
            }

            string adapterName = canonicalInterfacePath;
            List<string> driverStoreFolders = [];

            if (!string.IsNullOrWhiteSpace(instanceId)
                && NativeMethods.CmLocateDevNodeW(out uint devInst, instanceId, CmLocateDevNodeNormal) == CrSuccess)
            {
                adapterName = ResolveAdapterFriendlyName(devInst, instanceId);
                CollectDevNodeDriverStoreFolders(devInst, fileRepositoryRoot, driverStoreFolders);
            }
            else if (!string.IsNullOrWhiteSpace(instanceId))
            {
                adapterName = instanceId;
            }

            string? primaryFolder = driverStoreFolders.Count > 0 ? driverStoreFolders[0] : null;
            IReadOnlyList<string>? allFolders = driverStoreFolders.Count > 0 ? driverStoreFolders : null;

            results.Add(new HostGpuDeviceInfo(
                Name: adapterName,
                DeviceInterfacePath: canonicalInterfacePath,
                DriverStoreFolderPath: primaryFolder,
                DeviceInstanceId: instanceId,
                DriverStoreFolderPaths: allFolders));
        }

        return results;
    }

    public static HostGpuDeviceInfo? FindGpuByInterfacePath(
        string deviceInterfacePath,
        IReadOnlyList<HostGpuDeviceInfo>? cachedGpus = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceInterfacePath);

        string trimmed = deviceInterfacePath.Trim();
        IReadOnlyList<HostGpuDeviceInfo> gpus = cachedGpus ?? EnumeratePartitionableGpus();
        for (int i = 0; i < gpus.Count; i++)
        {
            if (string.Equals(gpus[i].DeviceInterfacePath, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return gpus[i];
            }
        }

        return null;
    }

    /// <summary>
    /// Reads the host GPU's documented <c>CopyToVmOverwrite</c>, <c>CopyToVmWhenNewer</c>,
    /// <c>CopyToVmOverwriteWow64</c>, and <c>CopyToVmWhenNewerWow64</c> registry subkeys under the
    /// adapter's Display class key and service key, resolving source paths strictly inside the GPU's
    /// primary DriverStore folder with zero reparse-point or path-traversal escape.
    /// </summary>
    public static IReadOnlyList<GpuCopyToVmEntry> CollectCopyToVmEntries(HostGpuDeviceInfo gpu)
    {
        ArgumentNullException.ThrowIfNull(gpu);

        if (string.IsNullOrWhiteSpace(gpu.DriverStoreFolderPath)
            || !Directory.Exists(gpu.DriverStoreFolderPath))
        {
            return [];
        }

        string fileRepositoryRoot = Path.TrimEndingDirectorySeparator(
            Path.GetFullPath(GetHostDriverStoreFileRepositoryPath())) + Path.DirectorySeparatorChar;
        string primaryPackageDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(gpu.DriverStoreFolderPath));
        if (!primaryPackageDir.StartsWith(fileRepositoryRoot, StringComparison.OrdinalIgnoreCase)
            || HasAnyReparsePointSegment(fileRepositoryRoot, primaryPackageDir))
        {
            return [];
        }

        string? instanceId = gpu.DeviceInstanceId;
        if (string.IsNullOrWhiteSpace(instanceId))
        {
            instanceId = TryGetDeviceInterfaceStringProperty(gpu.DeviceInterfacePath, s_devPropKeyInstanceId);
        }

        if (string.IsNullOrWhiteSpace(instanceId)
            || NativeMethods.CmLocateDevNodeW(out uint devInst, instanceId, CmLocateDevNodeNormal) != CrSuccess)
        {
            return [];
        }

        string? driverKeySuffix = TryGetDevNodeStringProperty(devInst, s_devPropKeyDriver);
        string? serviceName = TryGetDevNodeStringProperty(devInst, s_devPropKeyService);

        List<string> candidateRootSubKeys = [];
        if (!string.IsNullOrWhiteSpace(driverKeySuffix))
        {
            candidateRootSubKeys.Add($@"SYSTEM\CurrentControlSet\Control\Class\{driverKeySuffix.Trim()}");
        }

        if (!string.IsNullOrWhiteSpace(serviceName))
        {
            candidateRootSubKeys.Add($@"SYSTEM\CurrentControlSet\Services\{serviceName.Trim()}");
        }

        if (candidateRootSubKeys.Count == 0)
        {
            return [];
        }

        var entriesByKey = new Dictionary<(bool IsWow64, string DestName), GpuCopyToVmEntry>(CopyToVmKeyComparer.Instance);

        using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        for (int r = 0; r < candidateRootSubKeys.Count; r++)
        {
            using RegistryKey? rootKey = hklm.OpenSubKey(candidateRootSubKeys[r], writable: false);
            if (rootKey is null)
            {
                continue;
            }

            for (int k = 0; k < s_copyToVmSubKeys.Length; k++)
            {
                (string subKeyName, bool isWow64, bool overwrite) = s_copyToVmSubKeys[k];
                using RegistryKey? subKey = rootKey.OpenSubKey(subKeyName, writable: false);
                if (subKey is null)
                {
                    continue;
                }

                string[] valueNames = subKey.GetValueNames();
                Array.Sort(valueNames, StringComparer.OrdinalIgnoreCase);

                for (int v = 0; v < valueNames.Length; v++)
                {
                    object? rawValue = subKey.GetValue(valueNames[v], defaultValue: null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    if (!TryParseCopyToVmRegistryValue(rawValue, out string sourceRel, out string destFileName))
                    {
                        continue;
                    }

                    if (!IsSafePlainFileName(destFileName) || s_protectedCrtFileNames.Contains(destFileName))
                    {
                        continue;
                    }

                    string? resolvedSource = ResolveCopyToVmSourceFile(
                        primaryPackageDir,
                        fileRepositoryRoot,
                        sourceRel,
                        isWow64);
                    if (string.IsNullOrEmpty(resolvedSource))
                    {
                        continue;
                    }

                    var key = (isWow64, destFileName);
                    var candidate = new GpuCopyToVmEntry(resolvedSource, destFileName, isWow64, overwrite);
                    if (!entriesByKey.TryGetValue(key, out GpuCopyToVmEntry? existing)
                        || (candidate.Overwrite && !existing.Overwrite))
                    {
                        entriesByKey[key] = candidate;
                    }
                }
            }
        }

        List<GpuCopyToVmEntry> ordered = [.. entriesByKey.Values];
        ordered.Sort(static (a, b) =>
        {
            int wowCmp = a.IsWow64.CompareTo(b.IsWow64);
            return wowCmp != 0
                ? wowCmp
                : StringComparer.OrdinalIgnoreCase.Compare(a.DestinationFileName, b.DestinationFileName);
        });
        return ordered;
    }

    public static bool IsSafePlainFileName(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return false;
        }

        if (fileName.Length > 200
            || fileName[0] == '.'
            || fileName.Contains('\\', StringComparison.Ordinal)
            || fileName.Contains('/', StringComparison.Ordinal)
            || fileName.Contains(':', StringComparison.Ordinal)
            || fileName.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        for (int i = 0; i < fileName.Length; i++)
        {
            char c = fileName[i];
            if (c < 0x20 || c is '<' or '>' or '"' or '|' or '?' or '*')
            {
                return false;
            }
        }

        return true;
    }

    public static bool HasAnyReparsePointSegment(string trustedRootWithSlash, string candidateFullPath)
    {
        string normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(trustedRootWithSlash));
        string normalizedTarget = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidateFullPath));

        string? current = normalizedTarget;
        while (!string.IsNullOrEmpty(current)
            && current.Length >= normalizedRoot.Length
            && current.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
        {
            if (Path.Exists(current))
            {
                FileAttributes attrs = File.GetAttributes(current);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    return true;
                }
            }

            if (string.Equals(current, normalizedRoot, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = Path.GetDirectoryName(current);
        }

        return false;
    }

    public static bool TryParseCopyToVmRegistryValue(
        object? rawValue,
        out string sourceRelativePath,
        out string destinationFileName)
    {
        sourceRelativePath = string.Empty;
        destinationFileName = string.Empty;

        string rawSource;
        string? rawDest = null;

        if (rawValue is string single)
        {
            rawSource = single.Trim();
        }
        else if (rawValue is string[] multi && multi.Length > 0)
        {
            rawSource = (multi[0] ?? string.Empty).Trim();
            if (multi.Length >= 2 && !string.IsNullOrWhiteSpace(multi[1]))
            {
                rawDest = multi[1].Trim();
            }
        }
        else
        {
            return false;
        }

        if (!IsSafeRelativePackagePath(rawSource))
        {
            return false;
        }

        string dest = string.IsNullOrWhiteSpace(rawDest)
            ? Path.GetFileName(rawSource)
            : rawDest;

        if (!IsSafePlainFileName(dest))
        {
            return false;
        }

        sourceRelativePath = rawSource;
        destinationFileName = dest;
        return true;
    }

    private static bool IsSafeRelativePackagePath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath)
            || Path.IsPathRooted(relativePath)
            || relativePath.Contains(':', StringComparison.Ordinal)
            || relativePath.StartsWith('\\')
            || relativePath.StartsWith('/'))
        {
            return false;
        }

        for (int i = 0; i < relativePath.Length; i++)
        {
            if (relativePath[i] < 0x20)
            {
                return false;
            }
        }

        string[] segments = relativePath.Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return false;
        }

        for (int i = 0; i < segments.Length; i++)
        {
            if (segments[i] is "." or "..")
            {
                return false;
            }
        }

        return true;
    }

    private static string? ResolveCopyToVmSourceFile(
        string primaryPackageDir,
        string fileRepositoryRootWithSlash,
        string sourceRelativePath,
        bool isWow64)
    {
        string? direct = TryValidateContainedFile(primaryPackageDir, fileRepositoryRootWithSlash, sourceRelativePath);
        if (!string.IsNullOrEmpty(direct))
        {
            return direct;
        }

        // Intel DCH drivers may declare libmfxhw64.dll / libmfxhw32.dll in CopyToVm while shipping
        // mfx_loader_dll_hw64.dll / mfx_loader_dll_hw32.dll inside the same primary DriverStore package.
        string fileName = Path.GetFileName(sourceRelativePath);
        string? aliasFileName = null;
        if (!isWow64 && string.Equals(fileName, "libmfxhw64.dll", StringComparison.OrdinalIgnoreCase))
        {
            aliasFileName = "mfx_loader_dll_hw64.dll";
        }
        else if (isWow64 && string.Equals(fileName, "libmfxhw32.dll", StringComparison.OrdinalIgnoreCase))
        {
            aliasFileName = "mfx_loader_dll_hw32.dll";
        }

        if (aliasFileName is null)
        {
            return null;
        }

        string? relDir = Path.GetDirectoryName(sourceRelativePath);
        string aliasRelPath = string.IsNullOrWhiteSpace(relDir)
            ? aliasFileName
            : Path.Combine(relDir, aliasFileName);
        return TryValidateContainedFile(primaryPackageDir, fileRepositoryRootWithSlash, aliasRelPath);
    }

    private static string? TryValidateContainedFile(
        string primaryPackageDir,
        string fileRepositoryRootWithSlash,
        string relativePath)
    {
        string primaryPrefix = Path.TrimEndingDirectorySeparator(primaryPackageDir) + Path.DirectorySeparatorChar;
        string combined = Path.GetFullPath(Path.Combine(primaryPackageDir, relativePath));
        if (!combined.StartsWith(primaryPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (!File.Exists(combined) || HasAnyReparsePointSegment(fileRepositoryRootWithSlash, combined))
        {
            return null;
        }

        return combined;
    }

    private static void CollectDevNodeDriverStoreFolders(
        uint gpuDevInst,
        string fileRepositoryRoot,
        List<string> results)
    {
        var seenFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddInfFolder(string? infFileName)
        {
            if (string.IsNullOrWhiteSpace(infFileName))
            {
                return;
            }

            string? folder = ResolveDriverStoreFolderPath(infFileName.Trim(), fileRepositoryRoot);
            if (!string.IsNullOrWhiteSpace(folder) && seenFolders.Add(folder))
            {
                results.Add(folder);
            }
        }

        void CollectForNode(uint nodeInst)
        {
            TryAddInfFolder(TryGetDevNodeStringProperty(nodeInst, s_devPropKeyDriverInfPath));

            // Extension INFs: DEVPKEY_Device_ExtendedConfigurationIds ("oemXX.inf:HWID,Section,Date,Version")
            List<string> extConfigs = TryGetDevNodeStringListProperty(nodeInst, s_devPropKeyExtendedConfigurationIds);
            for (int i = 0; i < extConfigs.Count; i++)
            {
                string entry = extConfigs[i];
                int colon = entry.IndexOf(':');
                string infName = colon > 0 ? entry[..colon] : entry;
                if (infName.EndsWith(".inf", StringComparison.OrdinalIgnoreCase))
                {
                    TryAddInfFolder(infName);
                }
            }

            // Included INFs ({a8b865dd-...}, PID 16) — inbox INFs outside DriverStore\FileRepository are filtered out.
            List<string> includedInfs = TryGetDevNodeStringListProperty(nodeInst, s_devPropKeyDriverIncludedInfs);
            for (int i = 0; i < includedInfs.Count; i++)
            {
                if (includedInfs[i].EndsWith(".inf", StringComparison.OrdinalIgnoreCase))
                {
                    TryAddInfFolder(includedInfs[i]);
                }
            }
        }

        CollectForNode(gpuDevInst);

        // Child SoftwareComponent devnodes (e.g. AMD amdogl.inf / amdvlk.inf / amdocl.inf companions).
        List<string> children = TryGetDevNodeStringListProperty(gpuDevInst, s_devPropKeyChildren);
        for (int i = 0; i < children.Count; i++)
        {
            if (NativeMethods.CmLocateDevNodeW(out uint childInst, children[i], CmLocateDevNodeNormal) != CrSuccess)
            {
                continue;
            }

            Guid? childClass = TryGetDevNodeGuidProperty(childInst, s_devPropKeyClassGuid);
            if (childClass == s_softwareComponentClassGuid)
            {
                CollectForNode(childInst);
            }
        }
    }

    private static unsafe List<string> EnumerateDeviceInterfacePaths(Guid interfaceClassGuid)
    {
        for (int attempt = 0; attempt < MaxEnumerationRetries; attempt++)
        {
            uint sizeResult = NativeMethods.CmGetDeviceInterfaceListSizeW(
                out uint requiredChars,
                in interfaceClassGuid,
                pDeviceId: null,
                CmGetDeviceInterfaceListPresent);

            if (sizeResult != CrSuccess || requiredChars <= 1)
            {
                return [];
            }

            char[] buffer = new char[requiredChars];
            uint listResult;
            fixed (char* bufferPtr = buffer)
            {
                listResult = NativeMethods.CmGetDeviceInterfaceListW(
                    in interfaceClassGuid,
                    pDeviceId: null,
                    bufferPtr,
                    requiredChars,
                    CmGetDeviceInterfaceListPresent);
            }

            if (listResult == CrBufferSmall)
            {
                continue;
            }

            if (listResult != CrSuccess)
            {
                return [];
            }

            return ParseMultiSz(buffer);
        }

        return [];
    }

    private static List<string> ParseMultiSz(ReadOnlySpan<char> buffer)
    {
        var entries = new List<string>();
        int start = 0;

        while (start < buffer.Length)
        {
            int nullOffset = buffer[start..].IndexOf('\0');
            if (nullOffset <= 0)
            {
                break;
            }

            string entry = new(buffer.Slice(start, nullOffset));
            if (!string.IsNullOrWhiteSpace(entry))
            {
                entries.Add(entry);
            }

            start += nullOffset + 1;
        }

        return entries;
    }

    private static string ResolveAdapterFriendlyName(uint devInst, string fallbackInstanceId)
    {
        string? name = TryGetDevNodeStringProperty(devInst, s_devPropKeyName);
        if (!string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        name = TryGetDevNodeStringProperty(devInst, s_devPropKeyFriendlyName);
        if (!string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        name = TryGetDevNodeStringProperty(devInst, s_devPropKeyDeviceDesc);
        if (!string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        name = TryGetDevNodeStringProperty(devInst, s_devPropKeyDriverDesc);
        if (!string.IsNullOrWhiteSpace(name))
        {
            return name;
        }

        return fallbackInstanceId;
    }

    private static unsafe string? TryGetDeviceInterfaceStringProperty(
        string deviceInterfacePath,
        DevPropKey propertyKey)
    {
        uint bufferSize = 0;
        uint probeResult = NativeMethods.CmGetDeviceInterfacePropertyW(
            deviceInterfacePath,
            in propertyKey,
            out uint propertyType,
            propertyBuffer: null,
            ref bufferSize,
            ulFlags: 0);

        if (probeResult != CrBufferSmall || bufferSize == 0 || propertyType != DevPropTypeString)
        {
            return null;
        }

        byte[] buffer = new byte[bufferSize];
        fixed (byte* bufferPtr = buffer)
        {
            uint readResult = NativeMethods.CmGetDeviceInterfacePropertyW(
                deviceInterfacePath,
                in propertyKey,
                out propertyType,
                bufferPtr,
                ref bufferSize,
                ulFlags: 0);

            if (readResult != CrSuccess || propertyType != DevPropTypeString || bufferSize == 0)
            {
                return null;
            }
        }

        return DecodeNullTerminatedUtf16(buffer.AsSpan(0, (int)bufferSize));
    }

    private static unsafe string? TryGetDevNodeStringProperty(uint devInst, DevPropKey propertyKey)
    {
        uint bufferSize = 0;
        uint probeResult = NativeMethods.CmGetDevNodePropertyW(
            devInst,
            in propertyKey,
            out uint propertyType,
            propertyBuffer: null,
            ref bufferSize,
            ulFlags: 0);

        if (probeResult != CrBufferSmall || bufferSize == 0 || propertyType != DevPropTypeString)
        {
            return null;
        }

        byte[] buffer = new byte[bufferSize];
        fixed (byte* bufferPtr = buffer)
        {
            uint readResult = NativeMethods.CmGetDevNodePropertyW(
                devInst,
                in propertyKey,
                out propertyType,
                bufferPtr,
                ref bufferSize,
                ulFlags: 0);

            if (readResult != CrSuccess || propertyType != DevPropTypeString || bufferSize == 0)
            {
                return null;
            }
        }

        return DecodeNullTerminatedUtf16(buffer.AsSpan(0, (int)bufferSize));
    }

    private static unsafe List<string> TryGetDevNodeStringListProperty(uint devInst, DevPropKey propertyKey)
    {
        uint bufferSize = 0;
        uint probeResult = NativeMethods.CmGetDevNodePropertyW(
            devInst,
            in propertyKey,
            out uint propertyType,
            propertyBuffer: null,
            ref bufferSize,
            ulFlags: 0);

        if (probeResult != CrBufferSmall || bufferSize < sizeof(char) || propertyType != DevPropTypeStringList)
        {
            return [];
        }

        byte[] buffer = new byte[bufferSize];
        fixed (byte* bufferPtr = buffer)
        {
            uint readResult = NativeMethods.CmGetDevNodePropertyW(
                devInst,
                in propertyKey,
                out propertyType,
                bufferPtr,
                ref bufferSize,
                ulFlags: 0);

            if (readResult != CrSuccess || propertyType != DevPropTypeStringList || bufferSize < sizeof(char))
            {
                return [];
            }
        }

        ReadOnlySpan<char> chars = MemoryMarshal.Cast<byte, char>(buffer.AsSpan(0, (int)bufferSize));
        return ParseMultiSz(chars);
    }

    private static unsafe Guid? TryGetDevNodeGuidProperty(uint devInst, DevPropKey propertyKey)
    {
        uint bufferSize = (uint)sizeof(Guid);
        Guid value = Guid.Empty;
        uint readResult = NativeMethods.CmGetDevNodePropertyW(
            devInst,
            in propertyKey,
            out uint propertyType,
            (byte*)&value,
            ref bufferSize,
            ulFlags: 0);

        if (readResult != CrSuccess || propertyType != DevPropTypeGuid || bufferSize < (uint)sizeof(Guid))
        {
            return null;
        }

        return value;
    }

    private static unsafe string? ResolveDriverStoreFolderPath(string infFileName, string fileRepositoryRoot)
    {
        _ = NativeMethods.SetupGetInfDriverStoreLocationW(
            infFileName,
            alternatePlatformInfo: nint.Zero,
            localeName: null,
            returnBuffer: null,
            returnBufferSize: 0,
            out uint requiredChars);

        if (requiredChars == 0)
        {
            return null;
        }

        char[] buffer = new char[requiredChars];
        int success;
        uint actualChars;
        fixed (char* bufferPtr = buffer)
        {
            success = NativeMethods.SetupGetInfDriverStoreLocationW(
                infFileName,
                alternatePlatformInfo: nint.Zero,
                localeName: null,
                bufferPtr,
                requiredChars,
                out actualChars);
        }

        if (success == 0)
        {
            return null;
        }

        int charLength = actualChars > 0 && actualChars <= (uint)buffer.Length
            ? (int)actualChars
            : buffer.Length;

        string infFullPath = new(buffer.AsSpan(0, charLength).TrimEnd('\0'));
        if (string.IsNullOrWhiteSpace(infFullPath))
        {
            return null;
        }

        string? folderPath = Path.GetDirectoryName(infFullPath);
        if (string.IsNullOrWhiteSpace(folderPath) || !Directory.Exists(folderPath))
        {
            return null;
        }

        string normalizedFolder = Path.TrimEndingDirectorySeparator(Path.GetFullPath(folderPath));
        string normalizedRepositoryRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(fileRepositoryRoot))
            + Path.DirectorySeparatorChar;
        if (!normalizedFolder.StartsWith(normalizedRepositoryRoot, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (HasAnyReparsePointSegment(normalizedRepositoryRoot, normalizedFolder))
        {
            return null;
        }

        return normalizedFolder;
    }

    private static string? DecodeNullTerminatedUtf16(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < sizeof(char))
        {
            return null;
        }

        ReadOnlySpan<char> chars = MemoryMarshal.Cast<byte, char>(bytes).TrimEnd('\0');
        return chars.IsEmpty ? null : new string(chars);
    }

    private sealed class CopyToVmKeyComparer : IEqualityComparer<(bool IsWow64, string DestName)>
    {
        public static readonly CopyToVmKeyComparer Instance = new();

        public bool Equals((bool IsWow64, string DestName) x, (bool IsWow64, string DestName) y) =>
            x.IsWow64 == y.IsWow64 && string.Equals(x.DestName, y.DestName, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((bool IsWow64, string DestName) obj) =>
            HashCode.Combine(obj.IsWow64, StringComparer.OrdinalIgnoreCase.GetHashCode(obj.DestName));
    }
}
