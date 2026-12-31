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
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _pathNormalizer.RegisterMountPointMapping(devicePrefix, mountPointPath);
    }

    public void UnregisterMountPoint(string mountPointPath)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _pathNormalizer.UnregisterMountPoint(mountPointPath);
    }

    public void RegisterLiveMountPoint(string mountPointPath)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _pathNormalizer.RegisterLiveMountPoint(mountPointPath);
    }

    public string NormalizeDevicePath(string rawPath) =>
        _pathNormalizer.NormalizeDevicePath(rawPath, static path => ShouldFilterNoisyFilePath(path, isDelete: true));

    public static string NormalizeDevicePath(
        string rawPath,
        IReadOnlyDictionary<string, string>? deviceMapOverride = null) =>
        DevicePathNormalizer.NormalizeSystemDevicePath(
            rawPath,
            static path => ShouldFilterNoisyFilePath(path, isDelete: true),
            deviceMapOverride);

    public static string NormalizeRegistryPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return string.Empty;
        }

        string trimmed = rawPath.Trim();
        if (trimmed.StartsWith(@"\REGISTRY\MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            return CanonicalizeControlSetPath(string.Concat(@"HKLM\", trimmed[18..]));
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

            if (userSegment.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
            {
                if (userSegment.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    return string.IsNullOrEmpty(subKey)
                        ? @"HKCU\Software\Classes"
                        : string.Concat(@"HKCU\Software\Classes\", subKey);
                }

                return string.IsNullOrEmpty(subKey) ? "HKCU" : string.Concat(@"HKCU\", subKey);
            }

            return string.IsNullOrEmpty(subKey)
                ? string.Concat(@"HKU\", userSegment)
                : string.Concat(@"HKU\", userSegment, @"\", subKey);
        }

        if (string.Equals(trimmed, @"\REGISTRY\USER", StringComparison.OrdinalIgnoreCase))
        {
            return "HKU";
        }

        return CanonicalizeControlSetPath(trimmed);
    }

    private static string CanonicalizeControlSetPath(string path)
    {
        const string Prefix = @"HKLM\SYSTEM\ControlSet";
        if (path.Length >= Prefix.Length + 3
            && path.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)
            && char.IsAsciiDigit(path[Prefix.Length])
            && char.IsAsciiDigit(path[Prefix.Length + 1])
            && char.IsAsciiDigit(path[Prefix.Length + 2])
            && (path.Length == Prefix.Length + 3 || path[Prefix.Length + 3] == '\\'))
        {
            return string.Concat(@"HKLM\SYSTEM\CurrentControlSet", path[(Prefix.Length + 3)..]);
        }

        return path;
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

    public static bool ShouldFilterNoisyFilePath(string path, bool isDelete = false)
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

        if (isDelete
            && trimmed.Contains(@"\Windows\System32\winevt\Logs\", StringComparison.OrdinalIgnoreCase)
            && trimmed.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (isDelete
            && (trimmed.Contains(@"\System Volume Information", StringComparison.OrdinalIgnoreCase)
                || trimmed.Contains(@"\pagefile.sys", StringComparison.OrdinalIgnoreCase)
                || trimmed.Contains(@"\hiberfil.sys", StringComparison.OrdinalIgnoreCase)
                || trimmed.Contains(@"\swapfile.sys", StringComparison.OrdinalIgnoreCase)))
        {
            return false;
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

    internal static bool IsTier1SensitiveCredentialReadPath(string? normalizedPath)
    {
        if (string.IsNullOrWhiteSpace(normalizedPath))
        {
            return false;
        }

        ReadOnlySpan<char> trimmed = normalizedPath.AsSpan().Trim();
        return trimmed.EndsWith(@"\Windows\System32\config\SAM".AsSpan(), StringComparison.OrdinalIgnoreCase)
            || trimmed.EndsWith(@"\Windows\System32\config\SYSTEM".AsSpan(), StringComparison.OrdinalIgnoreCase)
            || trimmed.EndsWith(@"\Windows\System32\config\SECURITY".AsSpan(), StringComparison.OrdinalIgnoreCase)
            || trimmed.EndsWith(@"\NTDS\ntds.dit".AsSpan(), StringComparison.OrdinalIgnoreCase);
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

    private bool ShouldEmitFileActionLocked(FileActionThrottleKey key, long fileTimeOrUtcTicks)
    {
        if (_recentFileWriteTicks.TryGetValue(key, out long lastTicks)
            && fileTimeOrUtcTicks - lastTicks < TimeSpan.TicksPerSecond * 2)
        {
            return false;
        }

        _recentFileWriteTicks.Set(key, fileTimeOrUtcTicks);
        return true;
    }

    private string NormalizeWatchPath(string rawPath)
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
        if (normalized.Length >= 2
            && char.IsAsciiLetter(normalized[0])
            && normalized[1] == ':'
            && !HasNameEndingInDotOrSpace(normalized))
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

    /// <summary>
    /// Whether a folder or file name in the path ends in a dot or a space. Path functions drop those, but they are
    /// part of the name: any user can create <c>C:\Windows.\System32</c>, which must not be taken for the real one.
    /// </summary>
    private static bool HasNameEndingInDotOrSpace(ReadOnlySpan<char> path)
    {
        foreach (Range range in path.SplitAny('\\', '/'))
        {
            ReadOnlySpan<char> name = path[range];
            if (!name.IsEmpty && name[^1] is '.' or ' ' && name is not ("." or ".."))
            {
                return true;
            }
        }

        return false;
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

    private static unsafe string? TryQueryLiveProcessImagePath(int pid)
    {
        if (pid <= 0)
        {
            return null;
        }

        using SafeKernelHandle handle = GuestSystemNative.OpenProcess(
            GuestSystemNative.ProcessQueryLimitedInformation,
            inheritHandle: false,
            (uint)pid);

        if (handle.IsInvalid)
        {
            return null;
        }

        const uint BufferChars = 512;
        char* pathBuffer = stackalloc char[(int)BufferChars];
        uint size = BufferChars;
        if (!GuestSystemNative.QueryFullProcessImageNameW(handle, 0u, pathBuffer, ref size) || size == 0)
        {
            return null;
        }

        return new string(pathBuffer, 0, (int)size);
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

                return new string(chars[..Math.Min(chars.Length, MaxRegistryValueChars)]);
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
                    if (builder.Length >= MaxRegistryValueChars || nextNull < 0)
                    {
                        break;
                    }

                    start += nextNull + 1;
                }

                return builder.ToString(0, Math.Min(builder.Length, MaxRegistryValueChars));
            }

            case RegTypeDword when data.Length >= sizeof(uint):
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
        return value.Length <= MaxPreviewChars
            ? value
            : value[..MaxPreviewChars];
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
