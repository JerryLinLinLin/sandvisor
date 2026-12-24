using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using Sandvisor.Core.Interop;

namespace Sandvisor.GuestAgent.Services;

public sealed partial class KernelTelemetryCollector
{
    private const uint RegTypeSz = 1u;
    private const uint RegTypeExpandSz = 2u;
    private const uint RegTypeBinary = 3u;
    private const uint RegTypeDword = 4u;
    private const uint RegTypeMultiSz = 7u;
    private const uint RegTypeQword = 11u;

    private static readonly TimeSpan s_deviceMapRefreshCooldown = TimeSpan.FromSeconds(1);

    private static readonly string[] s_noisyFilePathSubstrings =
    [
        @"\Windows\Prefetch",
        @"\Windows\System32\winevt",
        @"\Windows\System32\LogFiles",
        @"\Windows\Logs",
        @"\Windows\WinSxS\Temp",
        @"\Windows\ServiceProfiles\LocalService\AppData\Local\FontCache",
        @"\ProgramData\Microsoft\Windows Defender",
        @"\ProgramData\Microsoft\Search\Data",
        @"\System Volume Information",
        @"\$LogFile",
        @"\$Mft",
        @"\$BitMap",
        @"\$UsnJrnl",
        @"\$Extend",
        @"\$Secure",
        @"\$Directory",
        @"\$Volume",
        @"\$UpCase",
        @"\$AttrDef",
        @"\$BadClus",
        @"\pagefile.sys",
        @"\hiberfil.sys",
        @"\swapfile.sys",
    ];

    private static readonly string[] s_noisyDevicePrefixes =
    [
        @"\Device\NamedPipe",
        @"\Device\Afd",
        @"\Device\ConDrv",
        @"\Device\MountPointManager",
        @"\Device\KsecDD",
        @"\Device\CNG",
        @"\Device\Nsi",
        @"\Device\Null",
        @"\Device\Tcp",
        @"\Device\DeviceApi",
    ];

    private static readonly string[] s_persistenceRegistryMarkers =
    [
        @"CurrentVersion\Run",
        "RunOnce",
        @"\Services\",
        "Winlogon",
        "Image File Execution Options",
        "TaskCache",
        @"Shell\Open\Command",
    ];

    public void RegisterMountPointMapping(string devicePrefix, string mountPointPath)
    {
        if (string.IsNullOrWhiteSpace(devicePrefix)
            || string.IsNullOrWhiteSpace(mountPointPath)
            || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string normalizedPrefix = StripDeviceNamespacePrefix(devicePrefix.Trim()).TrimEnd('\\');
        string normalizedMountPoint = NormalizeMountPointKey(mountPointPath);
        if (string.IsNullOrEmpty(normalizedPrefix) || string.IsNullOrEmpty(normalizedMountPoint))
        {
            return;
        }

        lock (s_deviceMapLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            _explicitMountMappings[normalizedPrefix] = normalizedMountPoint;
            s_explicitMountsByCollector[this] = _explicitMountMappings;
            _ = RefreshDeviceMappingsLocked();
        }
    }

    public void UnregisterMountPoint(string mountPointPath)
    {
        if (string.IsNullOrWhiteSpace(mountPointPath) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string normalizedMountPoint = NormalizeMountPointKey(mountPointPath);
        if (string.IsNullOrEmpty(normalizedMountPoint))
        {
            return;
        }

        lock (s_deviceMapLock)
        {
            if (_explicitMountMappings.Count == 0)
            {
                return;
            }

            List<string>? keysToRemove = null;
            foreach (KeyValuePair<string, string> entry in _explicitMountMappings)
            {
                if (string.Equals(entry.Value, normalizedMountPoint, StringComparison.OrdinalIgnoreCase))
                {
                    keysToRemove ??= [];
                    keysToRemove.Add(entry.Key);
                }
            }

            if (keysToRemove is null)
            {
                return;
            }

            for (int i = 0; i < keysToRemove.Count; i++)
            {
                _explicitMountMappings.Remove(keysToRemove[i]);
            }

            if (_explicitMountMappings.Count == 0)
            {
                s_explicitMountsByCollector.Remove(this);
            }

            _ = RefreshDeviceMappingsLocked();
        }
    }

    public unsafe void RegisterLiveMountPoint(string mountPointPath)
    {
        if (string.IsNullOrWhiteSpace(mountPointPath) || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string normalizedMountPoint = NormalizeMountPointKey(mountPointPath);
        if (string.IsNullOrEmpty(normalizedMountPoint))
        {
            return;
        }

        string mountPointWithSlash = normalizedMountPoint.EndsWith('\\')
            ? normalizedMountPoint
            : string.Concat(normalizedMountPoint, @"\");

        List<string> discoveredPrefixes = [];

        const uint VolumeBufferChars = 512;
        char* volumeBuffer = stackalloc char[(int)VolumeBufferChars];
        if (GuestSystemNative.GetVolumeNameForVolumeMountPointW(mountPointWithSlash, volumeBuffer, VolumeBufferChars))
        {
            string volumeName = ReadNullTerminatedChars(volumeBuffer, (int)VolumeBufferChars);
            if (!string.IsNullOrEmpty(volumeName))
            {
                string dosVolumeName = StripDeviceNamespacePrefix(volumeName).TrimEnd('\\');
                string? dosTarget = GuestSystemNative.TryQueryFirstDosDeviceTarget(dosVolumeName);
                if (!string.IsNullOrEmpty(dosTarget))
                {
                    discoveredPrefixes.Add(dosTarget);
                }
            }
        }

        string openDirectoryPath = normalizedMountPoint.Length == 2 && normalizedMountPoint[1] == ':'
            ? mountPointWithSlash
            : normalizedMountPoint;
        using SafeKernelHandle directoryHandle = GuestSystemNative.CreateFileW(
            openDirectoryPath,
            desiredAccess: 0u,
            GuestSystemNative.FileShareRead | GuestSystemNative.FileShareWrite | GuestSystemNative.FileShareDelete,
            nint.Zero,
            GuestSystemNative.OpenExisting,
            GuestSystemNative.FileFlagBackupSemantics,
            nint.Zero);

        if (!directoryHandle.IsInvalid)
        {
            string? objectName = GuestSystemNative.TryQueryObjectName(directoryHandle);
            if (!string.IsNullOrWhiteSpace(objectName))
            {
                string normalizedObjectName = objectName.Trim().TrimEnd('\\');
                if (normalizedObjectName.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                {
                    discoveredPrefixes.Add(normalizedObjectName);
                }
            }
        }

        lock (s_deviceMapLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            for (int i = 0; i < discoveredPrefixes.Count; i++)
            {
                _explicitMountMappings[discoveredPrefixes[i]] = normalizedMountPoint;
            }

            if (_explicitMountMappings.Count > 0)
            {
                s_explicitMountsByCollector[this] = _explicitMountMappings;
            }

            _ = RefreshDeviceMappingsLocked();
        }
    }

    public static string NormalizeDevicePath(
        string rawPath,
        IReadOnlyDictionary<string, string>? deviceMapOverride = null)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return string.Empty;
        }

        string trimmed = StripDeviceNamespacePrefix(rawPath.Trim());
        if (trimmed.Length >= 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return trimmed;
        }

        if (deviceMapOverride is not null)
        {
            var sortedOverride = new List<KeyValuePair<string, string>>(deviceMapOverride.Count);
            foreach (KeyValuePair<string, string> entry in deviceMapOverride)
            {
                string key = StripDeviceNamespacePrefix(entry.Key.Trim()).TrimEnd('\\');
                string value = NormalizeMountPointKey(entry.Value);
                if (!string.IsNullOrEmpty(key) && !string.IsNullOrEmpty(value))
                {
                    sortedOverride.Add(new KeyValuePair<string, string>(key, value));
                }
            }

            sortedOverride.Sort(static (a, b) => b.Key.Length.CompareTo(a.Key.Length));
            _ = TryApplyDevicePrefixReplacement(trimmed, sortedOverride, out string overrideResult);
            return overrideResult;
        }

        List<KeyValuePair<string, string>> mappings = GetOrBuildDeviceMappings();
        if (TryApplyDevicePrefixReplacement(trimmed, mappings, out string normalized))
        {
            return normalized;
        }

        // Only refresh device mappings for unmapped local disk/volume paths; never trigger
        // expensive volume enumeration for \Device\Mup, \Device\Tcp, \Device\Null, \Device\DeviceApi, etc.
        if ((trimmed.StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase)
                || trimmed.StartsWith(@"\Device\Volume{", StringComparison.OrdinalIgnoreCase))
            && !ShouldFilterNoisyFilePath(trimmed))
        {
            List<KeyValuePair<string, string>>? refreshed = TryRefreshDeviceMappingsRateLimited();
            if (refreshed is not null
                && TryApplyDevicePrefixReplacement(trimmed, refreshed, out string retried))
            {
                return retried;
            }
        }

        return trimmed;
    }

    public static string NormalizeRegistryPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return string.Empty;
        }

        string trimmed = rawPath.Trim();
        if (trimmed.StartsWith(@"\REGISTRY\MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            return string.Concat(@"HKLM\", trimmed[18..]);
        }

        if (string.Equals(trimmed, @"\REGISTRY\MACHINE", StringComparison.OrdinalIgnoreCase))
        {
            return "HKLM";
        }

        const string RegistryUserPrefix = @"\REGISTRY\USER\";
        if (trimmed.StartsWith(RegistryUserPrefix, StringComparison.OrdinalIgnoreCase))
        {
            string remainder = trimmed[RegistryUserPrefix.Length..];
            int slashIndex = remainder.IndexOf('\\');
            string userSegment = slashIndex >= 0 ? remainder[..slashIndex] : remainder;
            string subKey = slashIndex >= 0 ? remainder[(slashIndex + 1)..] : string.Empty;

            if (string.Equals(userSegment, ".DEFAULT", StringComparison.OrdinalIgnoreCase))
            {
                return string.IsNullOrEmpty(subKey) ? @"HKU\.DEFAULT" : string.Concat(@"HKU\.DEFAULT\", subKey);
            }

            if (userSegment.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
            {
                return string.IsNullOrEmpty(subKey)
                    ? @"HKCU\Software\Classes"
                    : string.Concat(@"HKCU\Software\Classes\", subKey);
            }

            return string.IsNullOrEmpty(subKey) ? "HKCU" : string.Concat(@"HKCU\", subKey);
        }

        if (string.Equals(trimmed, @"\REGISTRY\USER", StringComparison.OrdinalIgnoreCase))
        {
            return "HKU";
        }

        return trimmed;
    }

    public static bool IsPersistenceRegistryPath(string normalizedPath)
    {
        if (string.IsNullOrWhiteSpace(normalizedPath))
        {
            return false;
        }

        string trimmed = normalizedPath.Trim();
        if (trimmed.EndsWith(@"\Services", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        for (int i = 0; i < s_persistenceRegistryMarkers.Length; i++)
        {
            if (trimmed.Contains(s_persistenceRegistryMarkers[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool ShouldFilterNoisyFilePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return true;
        }

        string trimmed = path.Trim();
        for (int i = 0; i < s_noisyDevicePrefixes.Length; i++)
        {
            if (trimmed.StartsWith(s_noisyDevicePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        for (int i = 0; i < s_noisyFilePathSubstrings.Length; i++)
        {
            if (trimmed.Contains(s_noisyFilePathSubstrings[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static IReadOnlyList<string> ParseDnsQueryResultAddresses(string? queryResults)
    {
        if (string.IsNullOrWhiteSpace(queryResults))
        {
            return [];
        }

        var addresses = new List<string>();
        string[] segments = queryResults.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < segments.Length; i++)
        {
            string candidate = segments[i];
            if (candidate.StartsWith("type:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (candidate.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase))
            {
                candidate = candidate[7..];
            }

            if (IPAddress.TryParse(candidate, out IPAddress? parsed))
            {
                if (parsed.IsIPv4MappedToIPv6)
                {
                    parsed = parsed.MapToIPv4();
                }

                addresses.Add(parsed.ToString());
            }
        }

        return addresses;
    }

    private static bool ShouldFilterRawDevicePrefix(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return true;
        }

        for (int i = 0; i < s_noisyDevicePrefixes.Length; i++)
        {
            if (rawPath.StartsWith(s_noisyDevicePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private string CombineRegistryKeyPath(ulong baseObject, string baseName, string relativeName)
    {
        string effectiveBase = !string.IsNullOrWhiteSpace(baseName)
            ? baseName.Trim()
            : (baseObject != 0 && _registryKeyObjects.TryGetValue(baseObject, out string? cachedBase)
                ? cachedBase
                : string.Empty);

        string trimmedRelative = relativeName.Trim().TrimStart('\\');
        if (string.IsNullOrEmpty(effectiveBase))
        {
            return relativeName.Trim();
        }

        if (string.IsNullOrEmpty(trimmedRelative))
        {
            return effectiveBase;
        }

        return effectiveBase.EndsWith('\\')
            ? string.Concat(effectiveBase, trimmedRelative)
            : string.Concat(effectiveBase, @"\", trimmedRelative);
    }

    private string ResolveRegistryKeyPath(ulong keyObject, string keyName)
    {
        if (!string.IsNullOrWhiteSpace(keyName))
        {
            return keyName.Trim();
        }

        return keyObject != 0 && _registryKeyObjects.TryGetValue(keyObject, out string? cached)
            ? cached
            : string.Empty;
    }

    private static void CacheFilePath(TwoGenerationCache<ulong, string> cache, ulong key, string path)
    {
        if (key == 0 || string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        cache.Set(key, path);
    }

    private bool ShouldEmitFileAction(FileActionThrottleKey key, long utcTicks)
    {
        if (_recentFileWriteTicks.TryGetValue(key, out long lastTicks)
            && utcTicks - lastTicks is >= 0 and < TimeSpan.TicksPerSecond * 2)
        {
            return false;
        }

        _recentFileWriteTicks.Set(key, utcTicks);
        return true;
    }

    private static string NormalizeWatchPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return string.Empty;
        }

        string cleaned = rawPath.Trim().Trim('"');
        if (string.IsNullOrEmpty(cleaned))
        {
            return string.Empty;
        }

        string normalized = NormalizeDevicePath(cleaned).Replace('/', '\\');
        // Resolving a drive-relative image against the collector's working directory
        // can manufacture a false connection to an earlier write in that directory.
        if (normalized.Length >= 3 && char.IsAsciiLetter(normalized[0]) && normalized[1] == ':' && normalized[2] == '\\')
        {
            try
            {
                normalized = Path.GetFullPath(normalized);
            }
            catch (ArgumentException)
            {
                // Preserve normalized path if it contains characters rejected by GetFullPath.
            }
            catch (NotSupportedException)
            {
                // Preserve normalized path as-is.
            }
            catch (PathTooLongException)
            {
                // Preserve normalized path as-is.
            }
        }

        return normalized;
    }

    private static bool IsDirectoryWatchPath(string rawTrimmed, string normalizedPath)
    {
        if (rawTrimmed.EndsWith('\\') || rawTrimmed.EndsWith('/'))
        {
            return true;
        }

        if (Directory.Exists(normalizedPath))
        {
            return true;
        }

        if (File.Exists(normalizedPath))
        {
            return false;
        }

        return string.IsNullOrEmpty(Path.GetExtension(normalizedPath));
    }

    private static bool IsProcessAlive(int pid)
    {
        if (pid <= 0)
        {
            return false;
        }

        using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)pid);

        if (handle.IsInvalid)
        {
            return false;
        }

        return GuestSystemNative.GetExitCodeProcess(handle, out uint exitCode)
            && exitCode == GuestSystemNative.StillActiveExitCode;
    }

    private static string? TryQueryLiveProcessImagePath(int pid)
    {
        if (pid <= 0)
        {
            return null;
        }

        using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)pid);

        return handle.IsInvalid ? null : TryQueryLiveProcessImagePath(handle);
    }

    private static unsafe string? TryQueryLiveProcessImagePath(SafeKernelHandle handle)
    {
        const uint BufferChars = 512;
        char* pathBuffer = stackalloc char[(int)BufferChars];
        uint size = BufferChars;
        if (!GuestSystemNative.QueryFullProcessImageNameW(handle, 0u, pathBuffer, ref size) || size == 0)
        {
            return null;
        }

        return new string(pathBuffer, 0, (int)size);
    }

    private static bool TryApplyDevicePrefixReplacement(
        string path,
        List<KeyValuePair<string, string>> sortedDeviceMappings,
        out string replaced)
    {
        for (int i = 0; i < sortedDeviceMappings.Count; i++)
        {
            string devicePrefix = sortedDeviceMappings[i].Key;
            if (path.StartsWith(devicePrefix, StringComparison.OrdinalIgnoreCase)
                && (path.Length == devicePrefix.Length || path[devicePrefix.Length] == '\\'))
            {
                replaced = string.Concat(sortedDeviceMappings[i].Value, path[devicePrefix.Length..]);
                return true;
            }
        }

        replaced = path;
        return false;
    }

    private static List<KeyValuePair<string, string>> GetOrBuildDeviceMappings()
    {
        List<KeyValuePair<string, string>>? cached = Volatile.Read(ref s_cachedDeviceMappings);
        if (cached is not null)
        {
            return cached;
        }

        return RefreshDeviceMappings();
    }

    private static List<KeyValuePair<string, string>>? TryRefreshDeviceMappingsRateLimited()
    {
        long lastTimestamp = Volatile.Read(ref s_lastDeviceMapRefreshTimestamp);
        if (lastTimestamp != 0 && Stopwatch.GetElapsedTime(lastTimestamp) < s_deviceMapRefreshCooldown)
        {
            return null;
        }

        lock (s_deviceMapLock)
        {
            lastTimestamp = Volatile.Read(ref s_lastDeviceMapRefreshTimestamp);
            if (lastTimestamp != 0 && Stopwatch.GetElapsedTime(lastTimestamp) < s_deviceMapRefreshCooldown)
            {
                return Volatile.Read(ref s_cachedDeviceMappings);
            }

            return RefreshDeviceMappingsLocked();
        }
    }

    private static List<KeyValuePair<string, string>> RefreshDeviceMappings()
    {
        lock (s_deviceMapLock)
        {
            return RefreshDeviceMappingsLocked();
        }
    }

    private static List<KeyValuePair<string, string>> RefreshDeviceMappingsLocked()
    {
        var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // (a) Explicit mount-point mappings registered via RegisterMountPointMapping / RegisterLiveMountPoint.
        foreach (Dictionary<string, string> collectorMappings in s_explicitMountsByCollector.Values)
        {
            foreach (KeyValuePair<string, string> entry in collectorMappings)
            {
                merged[entry.Key] = entry.Value;
            }
        }

        // (b) Classic DOS drive letters A:..Z:.
        for (char driveLetter = 'A'; driveLetter <= 'Z'; driveLetter++)
        {
            string dosDrive = string.Concat(driveLetter, ":");
            string? devicePath = GuestSystemNative.TryQueryFirstDosDeviceTarget(dosDrive);
            if (!string.IsNullOrEmpty(devicePath))
            {
                _ = merged.TryAdd(devicePath, dosDrive);
            }
        }

        // (c) Live volumes and directory/drive mount points via FindFirstVolumeW + GetVolumePathNamesForVolumeNameW.
        CollectVolumeMountPointMappings(merged);

        var mappings = new List<KeyValuePair<string, string>>(merged);
        mappings.Sort(static (left, right) => right.Key.Length.CompareTo(left.Key.Length));

        Volatile.Write(ref s_cachedDeviceMappings, mappings);
        Volatile.Write(ref s_lastDeviceMapRefreshTimestamp, Stopwatch.GetTimestamp());

        return mappings;
    }

    private static unsafe void CollectVolumeMountPointMappings(Dictionary<string, string> merged)
    {
        const uint VolumeBufferChars = 512;
        char* volumeBuffer = stackalloc char[(int)VolumeBufferChars];
        using SafeFindVolumeHandle findHandle = GuestSystemNative.FindFirstVolumeW(volumeBuffer, VolumeBufferChars);
        if (findHandle.IsInvalid)
        {
            return;
        }

        const uint StackPathNamesChars = 1024;
        char* stackPathNames = stackalloc char[(int)StackPathNamesChars];

        do
        {
            string volumeName = ReadNullTerminatedChars(volumeBuffer, (int)VolumeBufferChars);
            if (string.IsNullOrEmpty(volumeName))
            {
                continue;
            }

            string dosVolumeName = StripDeviceNamespacePrefix(volumeName).TrimEnd('\\');
            string? deviceTarget = GuestSystemNative.TryQueryFirstDosDeviceTarget(dosVolumeName);
            if (string.IsNullOrEmpty(deviceTarget))
            {
                continue;
            }

            if (GuestSystemNative.GetVolumePathNamesForVolumeNameW(
                    volumeName,
                    stackPathNames,
                    StackPathNamesChars,
                    out uint requiredChars))
            {
                AddVolumePathNames(merged, deviceTarget, stackPathNames, (int)StackPathNamesChars);
                continue;
            }

            if (Marshal.GetLastPInvokeError() == GuestSystemNative.ErrorMoreData
                && requiredChars > StackPathNamesChars
                && requiredChars <= 32768u)
            {
                char* heapPathNames = (char*)NativeMemory.Alloc(requiredChars, (nuint)sizeof(char));
                try
                {
                    if (GuestSystemNative.GetVolumePathNamesForVolumeNameW(
                            volumeName,
                            heapPathNames,
                            requiredChars,
                            out _))
                    {
                        AddVolumePathNames(merged, deviceTarget, heapPathNames, (int)requiredChars);
                    }
                }
                finally
                {
                    NativeMemory.Free(heapPathNames);
                }
            }
        }
        while (GuestSystemNative.FindNextVolumeW(findHandle, volumeBuffer, VolumeBufferChars));
    }

    private static unsafe void AddVolumePathNames(
        Dictionary<string, string> merged,
        string deviceTarget,
        char* multiSzBuffer,
        int maxChars)
    {
        int index = 0;
        while (index < maxChars && multiSzBuffer[index] != '\0')
        {
            int start = index;
            while (index < maxChars && multiSzBuffer[index] != '\0')
            {
                index++;
            }

            string rawMountPath = new(multiSzBuffer, start, index - start);
            string normalizedMount = NormalizeMountPointKey(rawMountPath);
            if (!string.IsNullOrEmpty(normalizedMount))
            {
                _ = merged.TryAdd(deviceTarget, normalizedMount);
            }

            index++;
        }
    }

    private static string StripDeviceNamespacePrefix(string path)
    {
        if (path.StartsWith(@"\??\", StringComparison.Ordinal)
            || path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return path[4..];
        }

        return path;
    }

    private static string NormalizeMountPointKey(string mountPointPath)
    {
        if (string.IsNullOrWhiteSpace(mountPointPath))
        {
            return string.Empty;
        }

        return mountPointPath.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
    }

    private static unsafe string ReadNullTerminatedChars(char* buffer, int maxChars)
    {
        int length = 0;
        while (length < maxChars && buffer[length] != '\0')
        {
            length++;
        }

        return length > 0 ? new string(buffer, 0, length) : string.Empty;
    }

    private static string? FormatRegistryValueData(uint valueType, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return null;
        }

        switch (valueType)
        {
            case RegTypeSz:
            case RegTypeExpandSz:
            {
                int charCount = data.Length / sizeof(char);
                if (charCount == 0)
                {
                    return null;
                }

                ReadOnlySpan<char> chars = MemoryMarshal.Cast<byte, char>(data[..(charCount * sizeof(char))]);
                int terminator = chars.IndexOf('\0');
                if (terminator >= 0)
                {
                    chars = chars[..terminator];
                }

                return TruncatePreview(new string(chars));
            }

            case RegTypeMultiSz:
            {
                int charCount = data.Length / sizeof(char);
                if (charCount == 0)
                {
                    return null;
                }

                ReadOnlySpan<char> chars = MemoryMarshal.Cast<byte, char>(data[..(charCount * sizeof(char))]);
                var builder = new StringBuilder();
                int start = 0;
                while (start < chars.Length)
                {
                    int nextNull = chars[start..].IndexOf('\0');
                    ReadOnlySpan<char> segment = nextNull >= 0 ? chars.Slice(start, nextNull) : chars[start..];
                    if (segment.IsEmpty)
                    {
                        break;
                    }

                    if (builder.Length > 0)
                    {
                        builder.Append("; ");
                    }

                    builder.Append(segment);
                    if (builder.Length >= MaxRegistryValuePreviewChars || nextNull < 0)
                    {
                        break;
                    }

                    start += nextNull + 1;
                }

                return TruncatePreview(builder.ToString());
            }

            case RegTypeDword when data.Length == sizeof(uint):
            {
                uint value = BinaryPrimitives.ReadUInt32LittleEndian(data);
                return string.Create(CultureInfo.InvariantCulture, $"0x{value:X8} ({value})");
            }

            case RegTypeQword when data.Length >= sizeof(ulong):
            {
                ulong value = BinaryPrimitives.ReadUInt64LittleEndian(data);
                return string.Create(CultureInfo.InvariantCulture, $"0x{value:X16} ({value})");
            }

            case RegTypeBinary:
            default:
            {
                int previewBytes = Math.Min(data.Length, 32);
                string hex = Convert.ToHexString(data[..previewBytes]);
                return data.Length > previewBytes ? $"{hex}..." : hex;
            }
        }
    }

    private static string TruncatePreview(string value)
    {
        return value.Length <= MaxRegistryValuePreviewChars
            ? value
            : value[..MaxRegistryValuePreviewChars];
    }

    private static DateTimeOffset ConvertFileTimeTimestamp(long rawTimestamp)
    {
        if (rawTimestamp > 0 && rawTimestamp <= MaxValidFileTimeTicks)
        {
            return DateTimeOffset.FromFileTime(rawTimestamp).ToUniversalTime();
        }

        return DateTimeOffset.UtcNow;
    }
}
