using System.Diagnostics;
using System.Runtime.InteropServices;
using Sandvisor.Core.Interop;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Instance-owned NT device-path normalizer that layers per-collector explicit WinFsp / Plan 9 mount
/// mappings on top of a shared, rate-limited OS volume/DOS-drive cache without cross-instance static leakage.
/// </summary>
internal sealed class DevicePathNormalizer
{
    private static readonly TimeSpan s_deviceMapRefreshCooldown = TimeSpan.FromSeconds(1);
    private static readonly Lock s_systemMapLock = new();
    private static List<KeyValuePair<string, string>>? s_cachedSystemMappings;
    private static long s_lastSystemMapRefreshTimestamp;

    private readonly Lock _explicitLock = new();
    private readonly Dictionary<string, string> _explicitMountMappings = new(StringComparer.OrdinalIgnoreCase);
    private List<KeyValuePair<string, string>>? _cachedExplicitMappings;

    public void RegisterMountPointMapping(string devicePrefix, string mountPointPath)
    {
        if (string.IsNullOrWhiteSpace(devicePrefix) || string.IsNullOrWhiteSpace(mountPointPath))
        {
            return;
        }

        string normalizedPrefix = StripDeviceNamespacePrefix(devicePrefix.Trim()).TrimEnd('\\');
        string normalizedMountPoint = NormalizeMountPointKey(mountPointPath);
        if (string.IsNullOrEmpty(normalizedPrefix) || string.IsNullOrEmpty(normalizedMountPoint))
        {
            return;
        }

        lock (_explicitLock)
        {
            _explicitMountMappings[normalizedPrefix] = normalizedMountPoint;
            RebuildExplicitSnapshotLocked();
        }
    }

    public void UnregisterMountPoint(string mountPointPath)
    {
        if (string.IsNullOrWhiteSpace(mountPointPath))
        {
            return;
        }

        string normalizedMountPoint = NormalizeMountPointKey(mountPointPath);
        if (string.IsNullOrEmpty(normalizedMountPoint))
        {
            return;
        }

        lock (_explicitLock)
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

            RebuildExplicitSnapshotLocked();
        }
    }

    public unsafe void RegisterLiveMountPoint(string mountPointPath)
    {
        if (string.IsNullOrWhiteSpace(mountPointPath))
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

        if (discoveredPrefixes.Count == 0)
        {
            return;
        }

        lock (_explicitLock)
        {
            for (int i = 0; i < discoveredPrefixes.Count; i++)
            {
                _explicitMountMappings[discoveredPrefixes[i]] = normalizedMountPoint;
            }

            RebuildExplicitSnapshotLocked();
        }
    }

    public void Clear()
    {
        lock (_explicitLock)
        {
            _explicitMountMappings.Clear();
            Volatile.Write(ref _cachedExplicitMappings, null);
        }
    }

    public string NormalizeDevicePath(
        string rawPath,
        Func<string, bool> isNoisyFilePath,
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

        if (trimmed.StartsWith(@"\Device\HarddiskVolumeShadowCopy", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed;
        }

        if (TryNormalizeSystemRootPrefix(trimmed, out string systemRootPath))
        {
            return systemRootPath;
        }

        if (deviceMapOverride is not null)
        {
            return ApplyOverrideMap(trimmed, deviceMapOverride);
        }

        List<KeyValuePair<string, string>>? explicitMappings = Volatile.Read(ref _cachedExplicitMappings);
        if (explicitMappings is { Count: > 0 }
            && TryApplyDevicePrefixReplacement(trimmed, explicitMappings, out string explicitNormalized))
        {
            return explicitNormalized;
        }

        if (TryNormalizeMupPath(trimmed, out string uncPath))
        {
            return uncPath;
        }

        return NormalizeWithSystemCache(trimmed, isNoisyFilePath);
    }

    public static string NormalizeSystemDevicePath(
        string rawPath,
        Func<string, bool> isNoisyFilePath,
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

        if (trimmed.StartsWith(@"\Device\HarddiskVolumeShadowCopy", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed;
        }

        if (TryNormalizeSystemRootPrefix(trimmed, out string systemRootPath))
        {
            return systemRootPath;
        }

        if (deviceMapOverride is not null)
        {
            return ApplyOverrideMap(trimmed, deviceMapOverride);
        }

        if (TryNormalizeMupPath(trimmed, out string uncPath))
        {
            return uncPath;
        }

        return NormalizeWithSystemCache(trimmed, isNoisyFilePath);
    }

    private static readonly string s_windowsDirWithSlash = ResolveWindowsDirWithSlash();

    private static string ResolveWindowsDirWithSlash()
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir))
        {
            return @"C:\Windows\";
        }

        return string.Concat(winDir.TrimEnd('\\'), @"\");
    }

    private static bool TryNormalizeSystemRootPrefix(string path, out string normalized)
    {
        const string SystemRootPrefix = @"\SystemRoot\";
        if (path.StartsWith(SystemRootPrefix, StringComparison.OrdinalIgnoreCase))
        {
            normalized = string.Concat(s_windowsDirWithSlash, path.AsSpan(SystemRootPrefix.Length));
            return true;
        }

        normalized = path;
        return false;
    }

    public static void RefreshSystemDeviceMappings()
    {
        lock (s_systemMapLock)
        {
            _ = RefreshSystemDeviceMappingsLocked();
        }
    }

    private void RebuildExplicitSnapshotLocked()
    {
        if (_explicitMountMappings.Count == 0)
        {
            Volatile.Write(ref _cachedExplicitMappings, null);
            return;
        }

        var snapshot = new List<KeyValuePair<string, string>>(_explicitMountMappings);
        snapshot.Sort(static (left, right) => right.Key.Length.CompareTo(left.Key.Length));
        Volatile.Write(ref _cachedExplicitMappings, snapshot);
    }

    private static string ApplyOverrideMap(string trimmed, IReadOnlyDictionary<string, string> deviceMapOverride)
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
        if (TryApplyDevicePrefixReplacement(trimmed, sortedOverride, out string overrideResult))
        {
            return overrideResult;
        }

        return TryNormalizeMupPath(trimmed, out string uncPath) ? uncPath : trimmed;
    }

    private static bool TryNormalizeMupPath(string trimmed, out string uncPath)
    {
        const string MupPrefix = @"\Device\Mup\";
        if (trimmed.StartsWith(MupPrefix, StringComparison.OrdinalIgnoreCase)
            && trimmed.Length > MupPrefix.Length)
        {
            ReadOnlySpan<char> remainder = trimmed.AsSpan(MupPrefix.Length);
            if (remainder[0] != ';')
            {
                int slash = remainder.IndexOf('\\');
                if (slash > 0 && slash < remainder.Length - 1)
                {
                    uncPath = string.Concat(@"\\", remainder);
                    return true;
                }
            }
        }

        uncPath = trimmed;
        return false;
    }

    private static string NormalizeWithSystemCache(string trimmed, Func<string, bool> isNoisyFilePath)
    {
        List<KeyValuePair<string, string>> mappings = GetOrBuildSystemDeviceMappings();
        if (TryApplyDevicePrefixReplacement(trimmed, mappings, out string normalized))
        {
            return normalized;
        }

        // Only refresh device mappings for unmapped local disk/volume paths; never trigger
        // expensive volume enumeration for \Device\Mup, \Device\Tcp, \Device\Null, \Device\DeviceApi, etc.
        if ((trimmed.StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase)
                || trimmed.StartsWith(@"\Device\Volume{", StringComparison.OrdinalIgnoreCase))
            && !isNoisyFilePath(trimmed))
        {
            List<KeyValuePair<string, string>>? refreshed = TryRefreshSystemDeviceMappingsRateLimited();
            if (refreshed is not null
                && TryApplyDevicePrefixReplacement(trimmed, refreshed, out string retried))
            {
                return retried;
            }
        }

        return trimmed;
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

    private static List<KeyValuePair<string, string>> GetOrBuildSystemDeviceMappings()
    {
        List<KeyValuePair<string, string>>? cached = Volatile.Read(ref s_cachedSystemMappings);
        if (cached is not null)
        {
            return cached;
        }

        lock (s_systemMapLock)
        {
            return RefreshSystemDeviceMappingsLocked();
        }
    }

    private static List<KeyValuePair<string, string>>? TryRefreshSystemDeviceMappingsRateLimited()
    {
        long lastTimestamp = Volatile.Read(ref s_lastSystemMapRefreshTimestamp);
        if (lastTimestamp != 0 && Stopwatch.GetElapsedTime(lastTimestamp) < s_deviceMapRefreshCooldown)
        {
            return null;
        }

        lock (s_systemMapLock)
        {
            lastTimestamp = Volatile.Read(ref s_lastSystemMapRefreshTimestamp);
            if (lastTimestamp != 0 && Stopwatch.GetElapsedTime(lastTimestamp) < s_deviceMapRefreshCooldown)
            {
                return Volatile.Read(ref s_cachedSystemMappings);
            }

            return RefreshSystemDeviceMappingsLocked();
        }
    }

    private static List<KeyValuePair<string, string>> RefreshSystemDeviceMappingsLocked()
    {
        var merged = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // (a) Classic DOS drive letters A:..Z:.
        for (char driveLetter = 'A'; driveLetter <= 'Z'; driveLetter++)
        {
            string dosDrive = string.Concat(driveLetter, ":");
            string? devicePath = GuestSystemNative.TryQueryFirstDosDeviceTarget(dosDrive);
            if (!string.IsNullOrEmpty(devicePath))
            {
                _ = merged.TryAdd(devicePath, dosDrive);
            }
        }

        // (b) Live volumes and directory/drive mount points via FindFirstVolumeW + GetVolumePathNamesForVolumeNameW.
        CollectVolumeMountPointMappings(merged);

        var mappings = new List<KeyValuePair<string, string>>(merged);
        mappings.Sort(static (left, right) => right.Key.Length.CompareTo(left.Key.Length));

        Volatile.Write(ref s_cachedSystemMappings, mappings);
        Volatile.Write(ref s_lastSystemMapRefreshTimestamp, Stopwatch.GetTimestamp());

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
        while (path.StartsWith(@"\??\", StringComparison.Ordinal)
            || path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            path = path[4..];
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

    internal static unsafe string ReadNullTerminatedChars(char* buffer, int maxChars)
    {
        int length = 0;
        while (length < maxChars && buffer[length] != '\0')
        {
            length++;
        }

        return length > 0 ? new string(buffer, 0, length) : string.Empty;
    }
}
