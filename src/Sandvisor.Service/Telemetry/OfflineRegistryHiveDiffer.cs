using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Text;

namespace Sandvisor.Service.Orchestration;

internal sealed record OfflineRegistryDiffEntry(
    string HiveName,
    string Action,
    string KeyPath,
    string? ValueName,
    string? PreviousValue,
    string? CurrentValue,
    bool IsPersistence,
    bool IsAgentServiceTamper);

internal sealed record OfflineRegistryDiffResult(
    IReadOnlyList<OfflineRegistryDiffEntry> Entries,
    bool GuestAgentServiceTampered,
    string? GuestAgentServiceTamperDetail,
    int ReplayedDirtyHiveCount);

/// <summary>
/// Pure-C# user-mode Windows Registry Hive (<c>regf</c>) and dirty transaction log (<c>.LOG1</c>/<c>.LOG2</c>
/// <c>HvLE</c>) parser and offline persistence/tamper differ.
/// Never calls host kernel registry APIs (<c>RegLoadAppKeyW</c>/<c>RegLoadKeyW</c>) on untrusted guest hives.
/// </summary>
internal sealed class OfflineRegistryHiveDiffer
{
    internal readonly record struct WatchedRegistryPath(
        string RelativeSubkeyPath,
        int MaxSubtreeDepth,
        bool RecordKeyExistenceOnly = false,
        IReadOnlySet<string>? SelectedValueNames = null);

    internal sealed record VolumeRegistrySnapshot(
        Dictionary<string, SnapshotValueRecord> Values,
        HashSet<string> PresentKeys,
        int ReplayedDirtyHiveCount);

    internal readonly record struct SnapshotValueRecord(
        string HiveName,
        string KeyPath,
        string ValueName,
        string ValuePreview,
        bool IsPersistence,
        bool IsAgentServiceKey);

    private readonly record struct ParsedHvleEntry(
        uint SequenceNumber,
        uint HiveBinsDataSize,
        int EntryOffset,
        int EntrySize,
        uint DirtyPagesCount);

    private const uint RegfSignature = 0x66676572u; // "regf"
    private const uint HvleSignature = 0x454C7648u; // "HvLE"
    private const ushort NkSignature = 0x6B6E;      // "nk"
    private const ushort VkSignature = 0x6B76;      // "vk"
    private const ushort LfSignature = 0x666C;      // "lf"
    private const ushort LhSignature = 0x686C;      // "lh"
    private const ushort LiSignature = 0x696C;      // "li"
    private const ushort RiSignature = 0x6972;      // "ri"
    private const ushort DbSignature = 0x6264;      // "db"

    private const int BaseBlockSize = 4096;
    private const int LogBaseBlockSize = 512;
    private const int HvleHeaderSize = 40;
    private const uint InvalidCellOffset = 0xFFFF_FFFFu;

    private const ushort NkFlagCompressedName = 0x0020;
    private const ushort VkFlagCompressedName = 0x0001;
    private const uint VkInlineDataMask = 0x8000_0000u;

    private const uint RegSz = 1;
    private const uint RegExpandSz = 2;
    private const uint RegBinary = 3;
    private const uint RegDword = 4;
    private const uint RegMultiSz = 7;
    private const uint RegQword = 11;

    private const long MaxHiveFileBytes = 256L * 1024 * 1024;
    private const long MaxLogFileBytes = 32L * 1024 * 1024;
    private const int MaxRecursionDepth = 32;
    private const int MaxVisitedKeysPerHive = 20_000;
    private const int MaxSubkeyListEntries = 16_384;
    private const int MaxSubkeyRecords = 4_096;
    private const int MaxValuesPerKey = 4_096;
    private const int MaxKeyNameBytes = 512;
    private const int MaxValueNameBytes = 512;
    private const int MaxValueDataReadBytes = 4_096;
    private const int MaxValueDataDisplayChars = 512;
    private const int MaxDiffEntries = 2_000;
    private const int MaxHvleDirtyPagesPerEntry = 16_384;
    private const int MaxHvleEntriesPerLog = 4_096;
    private const int MaxUserProfilesToInspect = 32;

    // Microsoft REGF HvLE Marvin32 seed bytes: 82 EF 4D 88 7A 4E 55 C5.
    internal const ulong DefaultHvleMarvinSeed = 0x82EF4D887A4E55C5UL;
    private const uint HvleSeedByteOrderLo = 0x884DEF82u;
    private const uint HvleSeedByteOrderHi = 0xC5554E7Au;
    private const uint HvleSeedIntOrderLo = 0x7A4E55C5u;
    private const uint HvleSeedIntOrderHi = 0x82EF4D88u;

    private static readonly HashSet<string> s_serviceWatchedValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "ImagePath",
        "Start",
        "Type",
        "FailureCommand",
        "ServiceDll",
        "DisplayName",
    };

    private static readonly HashSet<string> s_ifeoWatchedValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "Debugger",
        "GlobalFlag",
        "MonitorProcess",
        "VerifierDlls",
    };

    private static readonly HashSet<string> s_autologgerWatchedValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "Start",
        "Status",
        "FileName",
        "LogFileMode",
        "Enabled",
    };

    private static readonly HashSet<string> s_winlogonWatchedValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "Shell",
        "Userinit",
        "GinaDLL",
        "AppSetup",
        "System",
        "DllName",
    };

    private static readonly HashSet<string> s_appInitWatchedValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "AppInit_DLLs",
        "LoadAppInit_DLLs",
        "RequireSignedAppInit_DLLs",
    };

    private static readonly HashSet<string> s_lsaWatchedValues = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authentication Packages",
        "Notification Packages",
        "Security Packages",
        "RunAsPPL",
    };

    private static readonly HashSet<string> s_skippedUserProfileDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        "All Users",
        "Default",
        "Default User",
        "Public",
    };

    private static readonly WatchedRegistryPath[] s_softwareWatchedPaths =
    [
        new(@"Microsoft\Windows\CurrentVersion\Run", MaxSubtreeDepth: 2),
        new(@"Microsoft\Windows\CurrentVersion\RunOnce", MaxSubtreeDepth: 2),
        new(@"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", MaxSubtreeDepth: 2),
        new(@"Microsoft\Windows NT\CurrentVersion\Image File Execution Options", MaxSubtreeDepth: 3, SelectedValueNames: s_ifeoWatchedValues),
        new(@"Microsoft\Windows NT\CurrentVersion\Winlogon", MaxSubtreeDepth: 2, SelectedValueNames: s_winlogonWatchedValues),
        new(@"Microsoft\Windows NT\CurrentVersion\Windows", MaxSubtreeDepth: 1, SelectedValueNames: s_appInitWatchedValues),
        new(@"WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows", MaxSubtreeDepth: 1, SelectedValueNames: s_appInitWatchedValues),
        new(@"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree", MaxSubtreeDepth: 6, RecordKeyExistenceOnly: true),
    ];

    private static readonly WatchedRegistryPath[] s_ntuserWatchedPaths =
    [
        new(@"Software\Microsoft\Windows\CurrentVersion\Run", MaxSubtreeDepth: 2),
        new(@"Software\Microsoft\Windows\CurrentVersion\RunOnce", MaxSubtreeDepth: 2),
        new(@"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", MaxSubtreeDepth: 2),
        new(@"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", MaxSubtreeDepth: 2, SelectedValueNames: s_winlogonWatchedValues),
    ];

    public static OfflineRegistryDiffResult DiffMountedVolumes(
        string? templateVolumeRoot,
        string activeVolumeRoot,
        string? guestAgentServiceName = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(activeVolumeRoot);

        VolumeRegistrySnapshot? baseline = null;
        if (!string.IsNullOrWhiteSpace(templateVolumeRoot) && Directory.Exists(templateVolumeRoot))
        {
            baseline = CaptureVolumeSnapshot(templateVolumeRoot, guestAgentServiceName, cancellationToken);
        }

        VolumeRegistrySnapshot active = CaptureVolumeSnapshot(activeVolumeRoot, guestAgentServiceName, cancellationToken);
        return DiffSnapshots(baseline, active, guestAgentServiceName);
    }

    /// <summary>
    /// Reads <paramref name="valueNames"/> from every direct subkey below <paramref name="parentKeyPaths"/> in one
    /// offline hive. Returns false when the hive is missing, damaged, too large, reached through a reparse point, or
    /// has changes that its log files no longer contain. A parent key that does not exist is not an error.
    /// </summary>
    internal static bool TryReadSubkeyValues(
        string volumeRootPath,
        string relativeHivePath,
        IReadOnlyList<string> parentKeyPaths,
        IReadOnlySet<string> valueNames,
        List<IReadOnlyDictionary<string, string>> results,
        CancellationToken cancellationToken)
    {
        if (!TryResolveSafeRelativeFile(volumeRootPath, relativeHivePath, out string hivePath)
            || LoadHiveWithDirtyLogReplay(hivePath, out _) is not byte[] hiveBytes
            || HasUnappliedChanges(hiveBytes))
        {
            return false;
        }

        var parser = new RegfHiveReader(hiveBytes);
        if (!parser.TryGetRootKeyOffset(out uint rootOffset))
        {
            return false;
        }

        // A crafted hive can list one key thousands of times, so each key counts and is read only once.
        var visitedOffsets = new HashSet<uint>();
        for (int i = 0; i < parentKeyPaths.Count; i++)
        {
            if (!parser.TryResolveSubkeyPath(rootOffset, parentKeyPaths[i], out uint parentOffset))
            {
                continue;
            }

            foreach ((_, uint childOffset) in parser.EnumerateSubkeys(parentOffset))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (!visitedOffsets.Add(childOffset))
                {
                    continue;
                }

                if (visitedOffsets.Count > MaxSubkeyRecords)
                {
                    return false;
                }

                var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach ((string valueName, string value) in parser.EnumerateValues(childOffset, valueNames))
                {
                    values[valueName] = value;
                }

                results.Add(values);
            }
        }

        return true;
    }

    /// <summary>
    /// The two sequence numbers in the hive header differ until all logged changes are written to the hive.
    /// </summary>
    private static bool HasUnappliedChanges(byte[] hiveBytes) =>
        BinaryPrimitives.ReadUInt32LittleEndian(hiveBytes.AsSpan(4, 4))
            != BinaryPrimitives.ReadUInt32LittleEndian(hiveBytes.AsSpan(8, 4));

    internal static VolumeRegistrySnapshot CaptureVolumeSnapshot(
        string volumeRootPath,
        string? guestAgentServiceName = null,
        CancellationToken cancellationToken = default)
    {
        var values = new Dictionary<string, SnapshotValueRecord>(StringComparer.OrdinalIgnoreCase);
        var presentKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int replayedDirtyHives = 0;

        if (string.IsNullOrWhiteSpace(volumeRootPath) || !Directory.Exists(volumeRootPath))
        {
            return new VolumeRegistrySnapshot(values, presentKeys, 0);
        }

        string? normalizedServiceName = string.IsNullOrWhiteSpace(guestAgentServiceName)
            ? null
            : guestAgentServiceName.Trim();

        // 1. SOFTWARE hive
        if (TryResolveSafeRelativeFile(volumeRootPath, @"Windows\System32\config\SOFTWARE", out string softwareHivePath))
        {
            InspectHiveFileIntoSnapshot(
                softwareHivePath,
                hiveName: "SOFTWARE",
                logicalRootPrefix: @"HKLM\SOFTWARE",
                s_softwareWatchedPaths,
                normalizedServiceName,
                values,
                presentKeys,
                ref replayedDirtyHives,
                cancellationToken);
        }

        // 2. SYSTEM hive (ControlSet001 + Select\Current if different)
        if (TryResolveSafeRelativeFile(volumeRootPath, @"Windows\System32\config\SYSTEM", out string systemHivePath))
        {
            InspectSystemHiveIntoSnapshot(
                systemHivePath,
                normalizedServiceName,
                values,
                presentKeys,
                ref replayedDirtyHives,
                cancellationToken);
        }

        // 3. Users\*\NTUSER.DAT hives
        if (!VhdxOfflineDiffer.ContainsReparsePointInRelativePath(volumeRootPath, "Users"))
        {
            string usersDir = Path.Combine(volumeRootPath, "Users");
            if (Directory.Exists(usersDir))
            {
                try
                {
                    int inspectedUsers = 0;
                    foreach (string userDir in Directory.EnumerateDirectories(usersDir))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (inspectedUsers >= MaxUserProfilesToInspect)
                        {
                            break;
                        }

                        string userName = Path.GetFileName(userDir);
                        if (string.IsNullOrWhiteSpace(userName)
                            || s_skippedUserProfileDirs.Contains(userName))
                        {
                            continue;
                        }

                        string relNtUser = Path.Combine("Users", userName, "NTUSER.DAT");
                        if (!TryResolveSafeRelativeFile(volumeRootPath, relNtUser, out string ntUserPath))
                        {
                            continue;
                        }

                        inspectedUsers++;
                        InspectHiveFileIntoSnapshot(
                            ntUserPath,
                            hiveName: $"NTUSER.DAT ({userName})",
                            logicalRootPrefix: $@"HKU\{userName}",
                            s_ntuserWatchedPaths,
                            normalizedServiceName,
                            values,
                            presentKeys,
                            ref replayedDirtyHives,
                            cancellationToken);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Skip inaccessible user profile directories.
                }
            }
        }

        return new VolumeRegistrySnapshot(values, presentKeys, replayedDirtyHives);
    }

    internal static OfflineRegistryDiffResult DiffSnapshots(
        VolumeRegistrySnapshot? baseline,
        VolumeRegistrySnapshot active,
        string? guestAgentServiceName = null)
    {
        ArgumentNullException.ThrowIfNull(active);

        var entries = new List<OfflineRegistryDiffEntry>();
        bool agentServiceTampered = false;
        string? agentServiceTamperDetail = null;
        string? normalizedServiceName = string.IsNullOrWhiteSpace(guestAgentServiceName)
            ? null
            : guestAgentServiceName.Trim();

        if (baseline is not null)
        {
            // Added or Modified values
            foreach (KeyValuePair<string, SnapshotValueRecord> pair in active.Values)
            {
                if (entries.Count >= MaxDiffEntries)
                {
                    break;
                }

                SnapshotValueRecord curr = pair.Value;
                if (!baseline.Values.TryGetValue(pair.Key, out SnapshotValueRecord prev))
                {
                    if (!curr.IsAgentServiceKey
                        && IsUnmodifiedWindowsPerUserServiceInstance(curr, baseline, active))
                    {
                        continue;
                    }

                    bool isAgentTamper = curr.IsAgentServiceKey;
                    entries.Add(new OfflineRegistryDiffEntry(
                        HiveName: curr.HiveName,
                        Action: "Added",
                        KeyPath: curr.KeyPath,
                        ValueName: curr.ValueName,
                        PreviousValue: null,
                        CurrentValue: curr.ValuePreview,
                        IsPersistence: curr.IsPersistence,
                        IsAgentServiceTamper: isAgentTamper));

                    if (isAgentTamper && !agentServiceTampered)
                    {
                        agentServiceTampered = true;
                        agentServiceTamperDetail = $"GuestAgent service value '{curr.ValueName}' was added ({curr.ValuePreview}).";
                    }
                }
                else if (!string.Equals(prev.ValuePreview, curr.ValuePreview, StringComparison.Ordinal))
                {
                    bool isAgentTamper = curr.IsAgentServiceKey;
                    entries.Add(new OfflineRegistryDiffEntry(
                        HiveName: curr.HiveName,
                        Action: "Modified",
                        KeyPath: curr.KeyPath,
                        ValueName: curr.ValueName,
                        PreviousValue: prev.ValuePreview,
                        CurrentValue: curr.ValuePreview,
                        IsPersistence: curr.IsPersistence,
                        IsAgentServiceTamper: isAgentTamper));

                    if (isAgentTamper && !agentServiceTampered)
                    {
                        agentServiceTampered = true;
                        agentServiceTamperDetail = $"GuestAgent service value '{curr.ValueName}' changed from '{prev.ValuePreview}' to '{curr.ValuePreview}'.";
                    }
                }
            }

            // Deleted values
            foreach (KeyValuePair<string, SnapshotValueRecord> pair in baseline.Values)
            {
                if (entries.Count >= MaxDiffEntries)
                {
                    break;
                }

                if (!active.Values.ContainsKey(pair.Key))
                {
                    SnapshotValueRecord prev = pair.Value;
                    if (!prev.IsAgentServiceKey
                        && IsUnmodifiedWindowsPerUserServiceInstance(prev, baseline, baseline))
                    {
                        continue;
                    }

                    bool isAgentTamper = prev.IsAgentServiceKey;
                    entries.Add(new OfflineRegistryDiffEntry(
                        HiveName: prev.HiveName,
                        Action: "Deleted",
                        KeyPath: prev.KeyPath,
                        ValueName: prev.ValueName,
                        PreviousValue: prev.ValuePreview,
                        CurrentValue: null,
                        IsPersistence: prev.IsPersistence,
                        IsAgentServiceTamper: isAgentTamper));

                    if (isAgentTamper && !agentServiceTampered)
                    {
                        agentServiceTampered = true;
                        agentServiceTamperDetail = $"GuestAgent service value '{prev.ValueName}' was deleted (previously '{prev.ValuePreview}').";
                    }
                }
            }

            // Added / Deleted key-only entries (e.g., TaskCache\Tree tasks, SafeBoot subkeys, or deleted GuestAgent service key)
            foreach (string keyPath in active.PresentKeys)
            {
                if (entries.Count >= MaxDiffEntries)
                {
                    break;
                }

                if (!baseline.PresentKeys.Contains(keyPath))
                {
                    if (keyPath.Contains(@"\Schedule\TaskCache\Tree\", StringComparison.OrdinalIgnoreCase))
                    {
                        entries.Add(new OfflineRegistryDiffEntry(
                            HiveName: "SOFTWARE",
                            Action: "Added",
                            KeyPath: keyPath,
                            ValueName: null,
                            PreviousValue: null,
                            CurrentValue: "(Task)",
                            IsPersistence: true,
                            IsAgentServiceTamper: false));
                    }
                    else if (keyPath.Contains(@"\Control\SafeBoot\", StringComparison.OrdinalIgnoreCase))
                    {
                        entries.Add(new OfflineRegistryDiffEntry(
                            HiveName: "SYSTEM",
                            Action: "Added",
                            KeyPath: keyPath,
                            ValueName: null,
                            PreviousValue: null,
                            CurrentValue: "(SafeBootKey)",
                            IsPersistence: true,
                            IsAgentServiceTamper: false));
                    }
                }
            }

            foreach (string keyPath in baseline.PresentKeys)
            {
                if (entries.Count >= MaxDiffEntries)
                {
                    break;
                }

                if (!active.PresentKeys.Contains(keyPath))
                {
                    if (normalizedServiceName is not null
                        && IsGuestAgentServiceKeyPath(keyPath, normalizedServiceName))
                    {
                        agentServiceTampered = true;
                        agentServiceTamperDetail = $"GuestAgent service key '{keyPath}' was deleted from offline SYSTEM hive.";
                        entries.Add(new OfflineRegistryDiffEntry(
                            HiveName: "SYSTEM",
                            Action: "Deleted",
                            KeyPath: keyPath,
                            ValueName: null,
                            PreviousValue: "(ServiceKey)",
                            CurrentValue: null,
                            IsPersistence: true,
                            IsAgentServiceTamper: true));
                    }
                    else if (keyPath.Contains(@"\Control\SafeBoot\", StringComparison.OrdinalIgnoreCase))
                    {
                        entries.Add(new OfflineRegistryDiffEntry(
                            HiveName: "SYSTEM",
                            Action: "Deleted",
                            KeyPath: keyPath,
                            ValueName: null,
                            PreviousValue: "(SafeBootKey)",
                            CurrentValue: null,
                            IsPersistence: true,
                            IsAgentServiceTamper: false));
                    }
                }
            }
        }
        else
        {
            // No template baseline available: still audit GuestAgent service health and obvious Run/RunOnce persistence.
            foreach (SnapshotValueRecord rec in active.Values.Values)
            {
                if (entries.Count >= MaxDiffEntries)
                {
                    break;
                }

                if (rec.IsAgentServiceKey
                    && string.Equals(rec.ValueName, "Start", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(rec.ValuePreview, "4", StringComparison.Ordinal))
                {
                    agentServiceTampered = true;
                    agentServiceTamperDetail = $"GuestAgent service '{normalizedServiceName}' is disabled (Start=4) in offline SYSTEM hive.";
                    entries.Add(new OfflineRegistryDiffEntry(
                        HiveName: rec.HiveName,
                        Action: "Modified",
                        KeyPath: rec.KeyPath,
                        ValueName: rec.ValueName,
                        PreviousValue: null,
                        CurrentValue: rec.ValuePreview,
                        IsPersistence: true,
                        IsAgentServiceTamper: true));
                }
                else if (rec.KeyPath.EndsWith(@"\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase)
                    || rec.KeyPath.EndsWith(@"\CurrentVersion\RunOnce", StringComparison.OrdinalIgnoreCase)
                    || rec.KeyPath.EndsWith(@"\Policies\Explorer\Run", StringComparison.OrdinalIgnoreCase))
                {
                    entries.Add(new OfflineRegistryDiffEntry(
                        HiveName: rec.HiveName,
                        Action: "Present",
                        KeyPath: rec.KeyPath,
                        ValueName: rec.ValueName,
                        PreviousValue: null,
                        CurrentValue: rec.ValuePreview,
                        IsPersistence: true,
                        IsAgentServiceTamper: false));
                }
            }

            if (normalizedServiceName is not null && !agentServiceTampered)
            {
                string expectedKey = $@"HKLM\SYSTEM\ControlSet001\Services\{normalizedServiceName}";
                bool hasSystemHiveData = active.PresentKeys.Any(
                    static k => k.StartsWith(@"HKLM\SYSTEM\", StringComparison.OrdinalIgnoreCase));
                if (hasSystemHiveData && !active.PresentKeys.Contains(expectedKey))
                {
                    agentServiceTampered = true;
                    agentServiceTamperDetail = $"GuestAgent service key '{expectedKey}' is missing from offline SYSTEM hive.";
                    entries.Add(new OfflineRegistryDiffEntry(
                        HiveName: "SYSTEM",
                        Action: "Deleted",
                        KeyPath: expectedKey,
                        ValueName: null,
                        PreviousValue: "(Expected)",
                        CurrentValue: null,
                        IsPersistence: true,
                        IsAgentServiceTamper: true));
                }
            }
        }

        return new OfflineRegistryDiffResult(
            Entries: entries,
            GuestAgentServiceTampered: agentServiceTampered,
            GuestAgentServiceTamperDetail: agentServiceTamperDetail,
            ReplayedDirtyHiveCount: active.ReplayedDirtyHiveCount + (baseline?.ReplayedDirtyHiveCount ?? 0));
    }

    private static bool IsUnmodifiedWindowsPerUserServiceInstance(
        SnapshotValueRecord record,
        VolumeRegistrySnapshot baseline,
        VolumeRegistrySnapshot ownerSnapshot)
    {
        // Windows automatically creates per-user session service instances under
        // HKLM\SYSTEM\ControlSetNNN\Services\<TemplateName>_<HexLuid> on every interactive logon
        // (e.g., AarSvc_4f99a, CDPUserSvc_4f99a, WpnUserService_4f99a). Treat a service instance as
        // OS housekeeping ONLY when:
        //  1. Its name ends with _<4..8 hex chars> and <TemplateName> existed in the baseline hive
        //     with SERVICE_USER_SERVICE (0x40) in Type;
        //  2. The instance itself carries SERVICE_USER_SERVICE | SERVICE_USERSERVICE_INSTANCE (0xC0)
        //     in Type; and
        //  3. Its ImagePath and ServiceDll (if present) match the baseline template unmodified.
        const uint ServiceUserServiceFlag = 0x40u;
        const uint ServiceUserServiceInstanceFlag = 0x80u;
        const uint ServiceUserServiceInstanceMask = ServiceUserServiceFlag | ServiceUserServiceInstanceFlag;

        if (!string.Equals(record.HiveName, "SYSTEM", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        const string ServicesMarker = @"\Services\";
        int servicesIdx = record.KeyPath.IndexOf(ServicesMarker, StringComparison.OrdinalIgnoreCase);
        if (servicesIdx < 0)
        {
            return false;
        }

        int svcNameStart = servicesIdx + ServicesMarker.Length;
        if (svcNameStart >= record.KeyPath.Length)
        {
            return false;
        }

        int nextSlash = record.KeyPath.IndexOf('\\', svcNameStart);
        string serviceName = nextSlash >= 0
            ? record.KeyPath[svcNameStart..nextSlash]
            : record.KeyPath[svcNameStart..];

        int underscoreIdx = serviceName.LastIndexOf('_');
        if (underscoreIdx <= 0 || underscoreIdx >= serviceName.Length - 1)
        {
            return false;
        }

        ReadOnlySpan<char> luidSuffix = serviceName.AsSpan(underscoreIdx + 1);
        if (luidSuffix.Length is < 4 or > 8)
        {
            return false;
        }

        for (int i = 0; i < luidSuffix.Length; i++)
        {
            if (!Uri.IsHexDigit(luidSuffix[i]))
            {
                return false;
            }
        }

        string templateServiceName = serviceName[..underscoreIdx];
        string serviceRootPrefix = record.KeyPath[..svcNameStart];
        string instanceRootKey = string.Concat(serviceRootPrefix, serviceName);
        string templateRootKey = string.Concat(serviceRootPrefix, templateServiceName);

        if (!TryReadSnapshotDword(baseline, templateRootKey, "Type", out uint templateType)
            || (templateType & ServiceUserServiceFlag) == 0u)
        {
            return false;
        }

        // Instance Type must preserve the exact baseline template service type bits and add ONLY
        // SERVICE_USERSERVICE_INSTANCE (0x80).
        if (!TryReadSnapshotDword(ownerSnapshot, instanceRootKey, "Type", out uint instanceType)
            || (instanceType & ServiceUserServiceInstanceMask) != ServiceUserServiceInstanceMask
            || (instanceType & ~ServiceUserServiceInstanceFlag) != (templateType & ~ServiceUserServiceInstanceFlag))
        {
            return false;
        }

        if (!ServiceValueMatchesBaselineTemplate(ownerSnapshot, baseline, instanceRootKey, templateRootKey, "ImagePath")
            || !ServiceValueMatchesBaselineTemplate(ownerSnapshot, baseline, instanceRootKey, templateRootKey, "FailureCommand")
            || !ServiceValueMatchesBaselineTemplate(
                ownerSnapshot,
                baseline,
                string.Concat(instanceRootKey, @"\Parameters"),
                string.Concat(templateRootKey, @"\Parameters"),
                "ServiceDll"))
        {
            return false;
        }

        // Every specific value being filtered (except Type on the instance root, already verified above)
        // must itself exist on the baseline template at the corresponding relative path with the exact
        // same value so newly injected values such as FailureCommand or rogue subkeys are never hidden.
        string relativeSubpath = record.KeyPath.Length > instanceRootKey.Length
            ? record.KeyPath[instanceRootKey.Length..]
            : string.Empty;
        if (relativeSubpath.Length == 0
            && string.Equals(record.ValueName, "Type", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string correspondingTemplateKey = string.Concat(templateRootKey, relativeSubpath);
        string templateLookup = string.Concat(correspondingTemplateKey, "\0", record.ValueName);
        return baseline.Values.TryGetValue(templateLookup, out SnapshotValueRecord baselineRecord)
            && string.Equals(
                baselineRecord.ValuePreview.Trim(),
                record.ValuePreview.Trim(),
                StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryReadSnapshotDword(
        VolumeRegistrySnapshot snapshot,
        string keyPath,
        string valueName,
        out uint value)
    {
        value = 0u;
        string lookup = string.Concat(keyPath, "\0", valueName);
        if (!snapshot.Values.TryGetValue(lookup, out SnapshotValueRecord rec)
            || string.IsNullOrWhiteSpace(rec.ValuePreview))
        {
            return false;
        }

        string preview = rec.ValuePreview.Trim();
        if (preview.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return uint.TryParse(preview.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
        }

        return uint.TryParse(preview, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
    }

    private static bool ServiceValueMatchesBaselineTemplate(
        VolumeRegistrySnapshot instanceSnapshot,
        VolumeRegistrySnapshot baselineSnapshot,
        string instanceKeyPath,
        string templateKeyPath,
        string valueName)
    {
        string instanceLookup = string.Concat(instanceKeyPath, "\0", valueName);
        if (!instanceSnapshot.Values.TryGetValue(instanceLookup, out SnapshotValueRecord instanceVal))
        {
            return true;
        }

        string templateLookup = string.Concat(templateKeyPath, "\0", valueName);
        return baselineSnapshot.Values.TryGetValue(templateLookup, out SnapshotValueRecord templateVal)
            && string.Equals(instanceVal.ValuePreview, templateVal.ValuePreview, StringComparison.OrdinalIgnoreCase);
    }

    internal static byte[]? LoadHiveWithDirtyLogReplay(string hivePath, out bool replayedDirtyLogs)
    {
        replayedDirtyLogs = false;
        if (string.IsNullOrWhiteSpace(hivePath) || !File.Exists(hivePath))
        {
            return null;
        }

        byte[]? hiveBytes = TryReadBoundedFile(hivePath, MaxHiveFileBytes);
        if (hiveBytes is null || hiveBytes.Length < BaseBlockSize)
        {
            return null;
        }

        if (BinaryPrimitives.ReadUInt32LittleEndian(hiveBytes.AsSpan(0, 4)) != RegfSignature)
        {
            return null;
        }

        uint primarySeq = BinaryPrimitives.ReadUInt32LittleEndian(hiveBytes.AsSpan(4, 4));
        uint secondarySeq = BinaryPrimitives.ReadUInt32LittleEndian(hiveBytes.AsSpan(8, 4));
        if (primarySeq == secondarySeq)
        {
            return hiveBytes;
        }

        // Dirty hive: replay valid HvLE transaction log entries from sibling .LOG1 and .LOG2.
        List<(byte[] LogBytes, List<ParsedHvleEntry> Entries)> candidateLogs = [];
        ReadOnlySpan<string> logSuffixes = [".LOG1", ".LOG2"];
        for (int i = 0; i < logSuffixes.Length; i++)
        {
            string logPath = hivePath + logSuffixes[i];
            if (!File.Exists(logPath) || IsReparsePointSafe(logPath))
            {
                continue;
            }

            byte[]? logBytes = TryReadBoundedFile(logPath, MaxLogFileBytes);
            if (logBytes is null)
            {
                continue;
            }

            List<ParsedHvleEntry> parsed = ParseValidHvleEntries(logBytes, secondarySeq);
            if (parsed.Count > 0)
            {
                candidateLogs.Add((logBytes, parsed));
            }
        }

        if (candidateLogs.Count == 0)
        {
            return hiveBytes;
        }

        // Order candidate logs by their starting sequence number so alternating .LOG1/.LOG2 chains replay in order.
        candidateLogs.Sort(static (left, right) => left.Entries[0].SequenceNumber.CompareTo(right.Entries[0].SequenceNumber));

        // If two logs have overlapping/competing starting sequences (not a contiguous handoff),
        // prefer the chain that matches secondarySeq or secondarySeq + 1 and reaches the highest sequence.
        List<(byte[] LogBytes, List<ParsedHvleEntry> Entries)> orderedToApply = SelectOrderedLogChains(candidateLogs, secondarySeq);
        uint lastAppliedSeq = secondarySeq;
        bool appliedAny = false;

        for (int c = 0; c < orderedToApply.Count; c++)
        {
            (byte[] logBytes, List<ParsedHvleEntry> chain) = orderedToApply[c];
            for (int e = 0; e < chain.Count; e++)
            {
                ParsedHvleEntry entry = chain[e];
                if (appliedAny && entry.SequenceNumber <= lastAppliedSeq)
                {
                    continue;
                }

                if (!TryApplyHvleEntry(ref hiveBytes, logBytes, entry))
                {
                    // Stop applying remaining entries from this chain on bounds anomaly.
                    break;
                }

                lastAppliedSeq = entry.SequenceNumber;
                appliedAny = true;
            }
        }

        if (appliedAny)
        {
            replayedDirtyLogs = true;
            BinaryPrimitives.WriteUInt32LittleEndian(hiveBytes.AsSpan(4, 4), lastAppliedSeq);
            BinaryPrimitives.WriteUInt32LittleEndian(hiveBytes.AsSpan(8, 4), lastAppliedSeq);
        }

        return hiveBytes;
    }

    internal static ulong ComputeHvleMarvin32(ReadOnlySpan<byte> data, ulong seed = DefaultHvleMarvinSeed)
    {
        uint lo = (uint)(seed & 0xFFFF_FFFFUL);
        uint hi = (uint)(seed >> 32);
        return ComputeMarvin32Core(data, lo, hi);
    }

    private static ulong ComputeMarvin32Core(ReadOnlySpan<byte> data, uint p0, uint p1)
    {
        int offset = 0;
        int fullLength = data.Length & ~3;
        while (offset < fullLength)
        {
            p0 += BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));
            MarvinBlock(ref p0, ref p1);
            offset += 4;
        }

        uint finalWord = (data.Length & 3) switch
        {
            0 => 0x0000_0080u,
            1 => 0x0000_8000u | data[offset],
            2 => 0x0080_0000u | data[offset] | ((uint)data[offset + 1] << 8),
            _ => 0x8000_0000u | data[offset] | ((uint)data[offset + 1] << 8) | ((uint)data[offset + 2] << 16),
        };

        p0 += finalWord;
        MarvinBlock(ref p0, ref p1);
        MarvinBlock(ref p0, ref p1);

        return p0 | ((ulong)p1 << 32);
    }

    private static void MarvinBlock(ref uint p0, ref uint p1)
    {
        p1 ^= p0;
        p0 = BitOperations.RotateLeft(p0, 20);
        p0 += p1;
        p1 = BitOperations.RotateLeft(p1, 9);
        p1 ^= p0;
        p0 = BitOperations.RotateLeft(p0, 27);
        p0 += p1;
        p1 = BitOperations.RotateLeft(p1, 19);
    }

    private static bool ValidateHvleEntryHashes(ReadOnlySpan<byte> entrySpan)
    {
        if (entrySpan.Length < HvleHeaderSize)
        {
            return false;
        }

        ulong expectedHash1 = BinaryPrimitives.ReadUInt64LittleEndian(entrySpan.Slice(0x18, 8));
        ulong expectedHash2 = BinaryPrimitives.ReadUInt64LittleEndian(entrySpan.Slice(0x20, 8));
        if (expectedHash1 == 0 && expectedHash2 == 0)
        {
            return false;
        }

        ReadOnlySpan<byte> payload = entrySpan[HvleHeaderSize..];
        ReadOnlySpan<byte> headerToHash = entrySpan[..0x20];

        // Standard Windows SymCrypt byte-sequence seed (82 EF 4D 88 7A 4E 55 C5 -> lo=0x884DEF82, hi=0xC5554E7A).
        if (ComputeMarvin32Core(payload, HvleSeedByteOrderLo, HvleSeedByteOrderHi) == expectedHash1
            && ComputeMarvin32Core(headerToHash, HvleSeedByteOrderLo, HvleSeedByteOrderHi) == expectedHash2)
        {
            return true;
        }

        // Alternate integer-order interpretation of 0x82EF4D887A4E55C5 (lo=0x7A4E55C5, hi=0x82EF4D88).
        if (ComputeMarvin32Core(payload, HvleSeedIntOrderLo, HvleSeedIntOrderHi) == expectedHash1
            && ComputeMarvin32Core(headerToHash, HvleSeedIntOrderLo, HvleSeedIntOrderHi) == expectedHash2)
        {
            return true;
        }

        return false;
    }

    private static List<ParsedHvleEntry> ParseValidHvleEntries(byte[] logBytes, uint minSequenceNumber)
    {
        var results = new List<ParsedHvleEntry>();
        if (logBytes.Length < LogBaseBlockSize + HvleHeaderSize)
        {
            return results;
        }

        if (BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(0, 4)) != RegfSignature)
        {
            return results;
        }

        int offset = LogBaseBlockSize;
        uint? previousSeq = null;

        while (results.Count < MaxHvleEntriesPerLog && offset + HvleHeaderSize <= logBytes.Length)
        {
            uint sig = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(offset, 4));
            if (sig != HvleSignature)
            {
                break;
            }

            uint rawEntrySize = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(offset + 0x04, 4));
            if (rawEntrySize < HvleHeaderSize
                || (rawEntrySize & 0x1FFu) != 0
                || rawEntrySize > (uint)(logBytes.Length - offset))
            {
                break;
            }

            int entrySize = (int)rawEntrySize;
            uint seq = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(offset + 0x0C, 4));
            uint hiveBinsDataSize = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(offset + 0x10, 4));
            uint dirtyPagesCount = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(offset + 0x14, 4));

            if (hiveBinsDataSize == 0
                || (hiveBinsDataSize & 0xFFFu) != 0
                || (long)BaseBlockSize + hiveBinsDataSize > MaxHiveFileBytes
                || dirtyPagesCount > MaxHvleDirtyPagesPerEntry)
            {
                break;
            }

            long refTableBytes = (long)dirtyPagesCount * 8L;
            if (HvleHeaderSize + refTableBytes > entrySize)
            {
                break;
            }

            if (previousSeq.HasValue && seq != previousSeq.Value + 1)
            {
                break;
            }

            if (!ValidateHvleEntryHashes(logBytes.AsSpan(offset, entrySize)))
            {
                break;
            }

            if (seq >= minSequenceNumber)
            {
                results.Add(new ParsedHvleEntry(seq, hiveBinsDataSize, offset, entrySize, dirtyPagesCount));
            }

            previousSeq = seq;
            offset += entrySize;
        }

        return results;
    }

    private static List<(byte[] LogBytes, List<ParsedHvleEntry> Entries)> SelectOrderedLogChains(
        List<(byte[] LogBytes, List<ParsedHvleEntry> Entries)> candidates,
        uint secondarySeq)
    {
        if (candidates.Count <= 1)
        {
            return candidates;
        }

        var first = candidates[0];
        var second = candidates[1];
        uint firstEnd = first.Entries[^1].SequenceNumber;
        uint secondStart = second.Entries[0].SequenceNumber;

        // Alternating Windows .LOG1/.LOG2 handoff: apply both sequentially if contiguous.
        if (secondStart == firstEnd + 1)
        {
            return candidates;
        }

        // Otherwise choose the chain starting closest to secondarySeq (or with the higher ending sequence).
        bool firstMatchesStart = first.Entries[0].SequenceNumber == secondarySeq
            || first.Entries[0].SequenceNumber == secondarySeq + 1;
        bool secondMatchesStart = second.Entries[0].SequenceNumber == secondarySeq
            || second.Entries[0].SequenceNumber == secondarySeq + 1;

        if (firstMatchesStart && !secondMatchesStart)
        {
            return [first];
        }

        if (secondMatchesStart && !firstMatchesStart)
        {
            return [second];
        }

        uint secondEnd = second.Entries[^1].SequenceNumber;
        return secondEnd >= firstEnd ? [second] : [first];
    }

    private static bool TryApplyHvleEntry(ref byte[] hiveBytes, byte[] logBytes, ParsedHvleEntry entry)
    {
        int refOffset = entry.EntryOffset + HvleHeaderSize;
        long dataOffsetLong = refOffset + ((long)entry.DirtyPagesCount * 8L);
        int entryEnd = entry.EntryOffset + entry.EntrySize;
        if (dataOffsetLong > entryEnd)
        {
            return false;
        }

        int dataOffset = (int)dataOffsetLong;
        long requiredHiveLength = (long)BaseBlockSize + entry.HiveBinsDataSize;
        if (requiredHiveLength > MaxHiveFileBytes)
        {
            return false;
        }

        // Validate every dirty page reference before mutating the hive buffer.
        int probeDataOffset = dataOffset;
        for (uint i = 0; i < entry.DirtyPagesCount; i++)
        {
            int curRef = refOffset + (int)(i * 8u);
            uint pageHiveOffset = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(curRef, 4));
            uint pageSize = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(curRef + 4, 4));

            if (pageSize == 0
                || pageSize > entryEnd - probeDataOffset
                || (long)BaseBlockSize + pageHiveOffset + pageSize > requiredHiveLength)
            {
                return false;
            }

            probeDataOffset += (int)pageSize;
        }

        if (hiveBytes.Length < requiredHiveLength)
        {
            Array.Resize(ref hiveBytes, (int)requiredHiveLength);
        }

        int copyDataOffset = dataOffset;
        for (uint i = 0; i < entry.DirtyPagesCount; i++)
        {
            int curRef = refOffset + (int)(i * 8u);
            uint pageHiveOffset = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(curRef, 4));
            uint pageSize = BinaryPrimitives.ReadUInt32LittleEndian(logBytes.AsSpan(curRef + 4, 4));

            Buffer.BlockCopy(
                src: logBytes,
                srcOffset: copyDataOffset,
                dst: hiveBytes,
                dstOffset: BaseBlockSize + (int)pageHiveOffset,
                count: (int)pageSize);

            copyDataOffset += (int)pageSize;
        }

        BinaryPrimitives.WriteUInt32LittleEndian(hiveBytes.AsSpan(0x28, 4), entry.HiveBinsDataSize);
        return true;
    }

    private static void InspectSystemHiveIntoSnapshot(
        string systemHivePath,
        string? guestAgentServiceName,
        Dictionary<string, SnapshotValueRecord> values,
        HashSet<string> presentKeys,
        ref int replayedDirtyHives,
        CancellationToken cancellationToken)
    {
        byte[]? hiveBytes = LoadHiveWithDirtyLogReplay(systemHivePath, out bool replayed);
        if (hiveBytes is null)
        {
            return;
        }

        if (replayed)
        {
            replayedDirtyHives++;
        }

        var parser = new RegfHiveReader(hiveBytes);
        if (!parser.TryGetRootKeyOffset(out uint rootOffset))
        {
            return;
        }

        var controlSets = new List<string>(2) { "ControlSet001" };
        if (parser.TryResolveSubkeyPath(rootOffset, "Select", out uint selectOffset)
            && parser.TryReadDwordValue(selectOffset, "Current", out uint currentControlSetNum)
            && currentControlSetNum is >= 1 and <= 999)
        {
            string activeControlSet = string.Create(CultureInfo.InvariantCulture, $"ControlSet{currentControlSetNum:D3}");
            if (!string.Equals(activeControlSet, "ControlSet001", StringComparison.OrdinalIgnoreCase))
            {
                controlSets.Add(activeControlSet);
            }
        }

        var watchedPaths = new List<WatchedRegistryPath>(controlSets.Count * 4);
        for (int i = 0; i < controlSets.Count; i++)
        {
            watchedPaths.Add(new WatchedRegistryPath(
                $@"{controlSets[i]}\Services",
                MaxSubtreeDepth: 3,
                SelectedValueNames: s_serviceWatchedValues));
            watchedPaths.Add(new WatchedRegistryPath(
                $@"{controlSets[i]}\Control\WMI\Autologger",
                MaxSubtreeDepth: 3,
                SelectedValueNames: s_autologgerWatchedValues));
            watchedPaths.Add(new WatchedRegistryPath(
                $@"{controlSets[i]}\Control\Lsa",
                MaxSubtreeDepth: 2,
                SelectedValueNames: s_lsaWatchedValues));
            watchedPaths.Add(new WatchedRegistryPath(
                $@"{controlSets[i]}\Control\SafeBoot",
                MaxSubtreeDepth: 3));
        }

        CollectWatchedPaths(
            parser,
            rootOffset,
            hiveName: "SYSTEM",
            logicalRootPrefix: @"HKLM\SYSTEM",
            watchedPaths,
            guestAgentServiceName,
            values,
            presentKeys,
            cancellationToken);
    }

    private static void InspectHiveFileIntoSnapshot(
        string hivePath,
        string hiveName,
        string logicalRootPrefix,
        IReadOnlyList<WatchedRegistryPath> watchedPaths,
        string? guestAgentServiceName,
        Dictionary<string, SnapshotValueRecord> values,
        HashSet<string> presentKeys,
        ref int replayedDirtyHives,
        CancellationToken cancellationToken)
    {
        byte[]? hiveBytes = LoadHiveWithDirtyLogReplay(hivePath, out bool replayed);
        if (hiveBytes is null)
        {
            return;
        }

        if (replayed)
        {
            replayedDirtyHives++;
        }

        var parser = new RegfHiveReader(hiveBytes);
        if (!parser.TryGetRootKeyOffset(out uint rootOffset))
        {
            return;
        }

        CollectWatchedPaths(
            parser,
            rootOffset,
            hiveName,
            logicalRootPrefix,
            watchedPaths,
            guestAgentServiceName,
            values,
            presentKeys,
            cancellationToken);
    }

    private static void CollectWatchedPaths(
        RegfHiveReader parser,
        uint rootOffset,
        string hiveName,
        string logicalRootPrefix,
        IReadOnlyList<WatchedRegistryPath> watchedPaths,
        string? guestAgentServiceName,
        Dictionary<string, SnapshotValueRecord> values,
        HashSet<string> presentKeys,
        CancellationToken cancellationToken)
    {
        int visitedKeys = 0;
        for (int i = 0; i < watchedPaths.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            WatchedRegistryPath watched = watchedPaths[i];
            if (!parser.TryResolveSubkeyPath(rootOffset, watched.RelativeSubkeyPath, out uint startNkOffset))
            {
                continue;
            }

            string baseKeyPath = $@"{logicalRootPrefix}\{watched.RelativeSubkeyPath}";
            var visitedOffsets = new HashSet<uint>();
            int maxDepth = Math.Min(watched.MaxSubtreeDepth, MaxRecursionDepth);

            TraverseSubtree(
                parser,
                startNkOffset,
                baseKeyPath,
                hiveName,
                depth: 0,
                maxDepth: maxDepth,
                watched,
                guestAgentServiceName,
                visitedOffsets,
                ref visitedKeys,
                values,
                presentKeys,
                cancellationToken);
        }
    }

    private static void TraverseSubtree(
        RegfHiveReader parser,
        uint nkOffset,
        string currentKeyPath,
        string hiveName,
        int depth,
        int maxDepth,
        WatchedRegistryPath watched,
        string? guestAgentServiceName,
        HashSet<uint> visitedOffsets,
        ref int visitedKeys,
        Dictionary<string, SnapshotValueRecord> values,
        HashSet<string> presentKeys,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (depth > maxDepth
            || depth > MaxRecursionDepth
            || visitedKeys >= MaxVisitedKeysPerHive
            || !visitedOffsets.Add(nkOffset))
        {
            return;
        }

        visitedKeys++;
        presentKeys.Add(currentKeyPath);

        bool isAgentServiceKey = guestAgentServiceName is not null
            && IsGuestAgentServiceKeyPath(currentKeyPath, guestAgentServiceName);

        if (!watched.RecordKeyExistenceOnly)
        {
            foreach ((string valueName, string valuePreview) in parser.EnumerateValues(nkOffset))
            {
                if (watched.SelectedValueNames is not null
                    && !isAgentServiceKey
                    && !watched.SelectedValueNames.Contains(valueName))
                {
                    continue;
                }

                string compositeKey = $"{currentKeyPath}\0{valueName}";
                values[compositeKey] = new SnapshotValueRecord(
                    HiveName: hiveName,
                    KeyPath: currentKeyPath,
                    ValueName: valueName,
                    ValuePreview: valuePreview,
                    IsPersistence: true,
                    IsAgentServiceKey: isAgentServiceKey);
            }
        }

        if (depth >= maxDepth || depth >= MaxRecursionDepth)
        {
            return;
        }

        foreach ((string childName, uint childNkOffset) in parser.EnumerateSubkeys(nkOffset))
        {
            if (visitedKeys >= MaxVisitedKeysPerHive)
            {
                break;
            }

            string childPath = $@"{currentKeyPath}\{childName}";
            TraverseSubtree(
                parser,
                childNkOffset,
                childPath,
                hiveName,
                depth + 1,
                maxDepth,
                watched,
                guestAgentServiceName,
                visitedOffsets,
                ref visitedKeys,
                values,
                presentKeys,
                cancellationToken);
        }
    }

    private static bool IsGuestAgentServiceKeyPath(string keyPath, string serviceName)
    {
        if (string.IsNullOrWhiteSpace(keyPath) || string.IsNullOrWhiteSpace(serviceName))
        {
            return false;
        }

        string marker = $@"\Services\{serviceName}";
        int idx = keyPath.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return false;
        }

        int after = idx + marker.Length;
        return after == keyPath.Length || keyPath[after] == '\\';
    }

    internal static bool TryResolveSafeRelativeFile(
        string volumeRootPath,
        string relativePath,
        out string fullFilePath)
    {
        fullFilePath = string.Empty;
        if (VhdxOfflineDiffer.ContainsReparsePointInRelativePath(volumeRootPath, relativePath))
        {
            return false;
        }

        string candidate = Path.Combine(volumeRootPath, relativePath);
        if (!File.Exists(candidate) || IsReparsePointSafe(candidate))
        {
            return false;
        }

        fullFilePath = candidate;
        return true;
    }

    private static bool IsReparsePointSafe(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static byte[]? TryReadBoundedFile(string filePath, long maxBytes)
    {
        try
        {
            using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 65536,
                FileOptions.SequentialScan);

            long length = stream.Length;
            if (length <= 0 || length > maxBytes)
            {
                return null;
            }

            byte[] buffer = new byte[(int)length];
            int totalRead = 0;
            while (totalRead < buffer.Length)
            {
                int read = stream.Read(buffer, totalRead, buffer.Length - totalRead);
                if (read <= 0)
                {
                    break;
                }

                totalRead += read;
            }

            if (totalRead != buffer.Length)
            {
                Array.Resize(ref buffer, totalRead);
            }

            return buffer;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private sealed class RegfHiveReader(byte[] hiveBytes)
    {
        private readonly byte[] _data = hiveBytes;
        private readonly int _binsLimit = ComputeBinsLimit(hiveBytes);

        public bool TryGetRootKeyOffset(out uint rootCellOffset)
        {
            rootCellOffset = InvalidCellOffset;
            if (_data.Length < BaseBlockSize
                || BinaryPrimitives.ReadUInt32LittleEndian(_data.AsSpan(0, 4)) != RegfSignature)
            {
                return false;
            }

            uint candidate = BinaryPrimitives.ReadUInt32LittleEndian(_data.AsSpan(0x24, 4));
            if (!TryGetAllocatedCellBody(candidate, out ReadOnlySpan<byte> body)
                || body.Length < 0x4C
                || BinaryPrimitives.ReadUInt16LittleEndian(body[..2]) != NkSignature)
            {
                return false;
            }

            rootCellOffset = candidate;
            return true;
        }

        public bool TryResolveSubkeyPath(uint startNkOffset, string relativePath, out uint resolvedOffset)
        {
            resolvedOffset = startNkOffset;
            if (string.IsNullOrWhiteSpace(relativePath))
            {
                return true;
            }

            string[] segments = relativePath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length > MaxRecursionDepth)
            {
                return false;
            }

            uint current = startNkOffset;
            for (int i = 0; i < segments.Length; i++)
            {
                if (!TryFindSubkey(current, segments[i], out uint next))
                {
                    resolvedOffset = InvalidCellOffset;
                    return false;
                }

                current = next;
            }

            resolvedOffset = current;
            return true;
        }

        public bool TryReadDwordValue(uint nkOffset, string targetValueName, out uint dwordValue)
        {
            dwordValue = 0;
            if (!TryGetAllocatedCellBody(nkOffset, out ReadOnlySpan<byte> nkBody)
                || nkBody.Length < 0x4C
                || BinaryPrimitives.ReadUInt16LittleEndian(nkBody[..2]) != NkSignature)
            {
                return false;
            }

            uint valueCount = BinaryPrimitives.ReadUInt32LittleEndian(nkBody.Slice(0x24, 4));
            uint valueListOffset = BinaryPrimitives.ReadUInt32LittleEndian(nkBody.Slice(0x28, 4));
            if (valueCount == 0
                || valueListOffset == InvalidCellOffset
                || !TryGetAllocatedCellBody(valueListOffset, out ReadOnlySpan<byte> listBody))
            {
                return false;
            }

            int boundedCount = (int)Math.Min(valueCount, Math.Min((uint)MaxValuesPerKey, (uint)(listBody.Length / 4)));
            for (int i = 0; i < boundedCount; i++)
            {
                uint vkOffset = BinaryPrimitives.ReadUInt32LittleEndian(listBody.Slice(i * 4, 4));
                if (!TryGetAllocatedCellBody(vkOffset, out ReadOnlySpan<byte> vkBody)
                    || !TryParseVkName(vkBody, out string name)
                    || !string.Equals(name, targetValueName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                uint dataType = BinaryPrimitives.ReadUInt32LittleEndian(vkBody.Slice(0x0C, 4));
                if (dataType != RegDword)
                {
                    return false;
                }

                if (TryReadValueRawBytes(vkBody, out ReadOnlySpan<byte> rawBytes) && rawBytes.Length >= 4)
                {
                    dwordValue = BinaryPrimitives.ReadUInt32LittleEndian(rawBytes[..4]);
                    return true;
                }

                return false;
            }

            return false;
        }

        public List<(string Name, uint NkOffset)> EnumerateSubkeys(uint nkOffset)
        {
            var subkeys = new List<(string Name, uint NkOffset)>();
            if (!TryGetAllocatedCellBody(nkOffset, out ReadOnlySpan<byte> nkBody)
                || nkBody.Length < 0x4C
                || BinaryPrimitives.ReadUInt16LittleEndian(nkBody[..2]) != NkSignature)
            {
                return subkeys;
            }

            uint subkeysCount = BinaryPrimitives.ReadUInt32LittleEndian(nkBody.Slice(0x14, 4));
            uint subkeysListOffset = BinaryPrimitives.ReadUInt32LittleEndian(nkBody.Slice(0x1C, 4));
            if (subkeysCount == 0 || subkeysListOffset == InvalidCellOffset)
            {
                return subkeys;
            }

            int maxExpected = (int)Math.Min(subkeysCount, (uint)MaxSubkeyListEntries);
            var visitedLists = new HashSet<uint>();
            CollectSubkeyListEntries(subkeysListOffset, depth: 0, maxExpected, visitedLists, subkeys);
            return subkeys;
        }

        public List<(string Name, string Preview)> EnumerateValues(uint nkOffset, IReadOnlySet<string>? selectedNames = null)
        {
            var results = new List<(string Name, string Preview)>();
            if (!TryGetAllocatedCellBody(nkOffset, out ReadOnlySpan<byte> nkBody)
                || nkBody.Length < 0x4C
                || BinaryPrimitives.ReadUInt16LittleEndian(nkBody[..2]) != NkSignature)
            {
                return results;
            }

            uint valueCount = BinaryPrimitives.ReadUInt32LittleEndian(nkBody.Slice(0x24, 4));
            uint valueListOffset = BinaryPrimitives.ReadUInt32LittleEndian(nkBody.Slice(0x28, 4));
            if (valueCount == 0
                || valueListOffset == InvalidCellOffset
                || !TryGetAllocatedCellBody(valueListOffset, out ReadOnlySpan<byte> listBody))
            {
                return results;
            }

            int boundedCount = (int)Math.Min(valueCount, Math.Min((uint)MaxValuesPerKey, (uint)(listBody.Length / 4)));
            for (int i = 0; i < boundedCount; i++)
            {
                uint vkOffset = BinaryPrimitives.ReadUInt32LittleEndian(listBody.Slice(i * 4, 4));
                if (!TryGetAllocatedCellBody(vkOffset, out ReadOnlySpan<byte> vkBody)
                    || !TryParseVkName(vkBody, out string name)
                    || selectedNames?.Contains(name) == false)
                {
                    continue;
                }

                string preview = FormatVkValuePreview(vkBody);
                results.Add((name, preview));
            }

            return results;
        }

        private bool TryFindSubkey(uint nkOffset, string targetName, out uint matchedNkOffset)
        {
            matchedNkOffset = InvalidCellOffset;
            List<(string Name, uint NkOffset)> subkeys = EnumerateSubkeys(nkOffset);
            for (int i = 0; i < subkeys.Count; i++)
            {
                if (string.Equals(subkeys[i].Name, targetName, StringComparison.OrdinalIgnoreCase))
                {
                    matchedNkOffset = subkeys[i].NkOffset;
                    return true;
                }
            }

            return false;
        }

        private void CollectSubkeyListEntries(
            uint listOffset,
            int depth,
            int maxEntries,
            HashSet<uint> visitedLists,
            List<(string Name, uint NkOffset)> output)
        {
            if (depth > MaxRecursionDepth
                || output.Count >= maxEntries
                || listOffset == InvalidCellOffset
                || !visitedLists.Add(listOffset)
                || !TryGetAllocatedCellBody(listOffset, out ReadOnlySpan<byte> body)
                || body.Length < 4)
            {
                return;
            }

            ushort sig = BinaryPrimitives.ReadUInt16LittleEndian(body[..2]);
            ushort count = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(2, 2));
            if (count == 0)
            {
                return;
            }

            if (sig is LfSignature or LhSignature)
            {
                int bounded = Math.Min(count, Math.Min(maxEntries - output.Count, (body.Length - 4) / 8));
                for (int i = 0; i < bounded; i++)
                {
                    uint childOffset = BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(4 + (i * 8), 4));
                    if (TryReadNkName(childOffset, out string childName))
                    {
                        output.Add((childName, childOffset));
                    }
                }
            }
            else if (sig == LiSignature)
            {
                int bounded = Math.Min(count, Math.Min(maxEntries - output.Count, (body.Length - 4) / 4));
                for (int i = 0; i < bounded; i++)
                {
                    uint childOffset = BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(4 + (i * 4), 4));
                    if (TryReadNkName(childOffset, out string childName))
                    {
                        output.Add((childName, childOffset));
                    }
                }
            }
            else if (sig == RiSignature)
            {
                int bounded = Math.Min(count, Math.Min(MaxSubkeyListEntries, (body.Length - 4) / 4));
                for (int i = 0; i < bounded && output.Count < maxEntries; i++)
                {
                    uint subListOffset = BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(4 + (i * 4), 4));
                    CollectSubkeyListEntries(subListOffset, depth + 1, maxEntries, visitedLists, output);
                }
            }
        }

        private bool TryReadNkName(uint nkOffset, out string keyName)
        {
            keyName = string.Empty;
            if (!TryGetAllocatedCellBody(nkOffset, out ReadOnlySpan<byte> body)
                || body.Length < 0x4C
                || BinaryPrimitives.ReadUInt16LittleEndian(body[..2]) != NkSignature)
            {
                return false;
            }

            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(2, 2));
            ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(0x48, 2));
            if (nameLength == 0
                || nameLength > MaxKeyNameBytes
                || 0x4C + nameLength > body.Length)
            {
                return false;
            }

            ReadOnlySpan<byte> nameBytes = body.Slice(0x4C, nameLength);
            keyName = (flags & NkFlagCompressedName) != 0
                ? Encoding.Latin1.GetString(nameBytes)
                : Encoding.Unicode.GetString(nameBytes);
            return !string.IsNullOrEmpty(keyName);
        }

        private static bool TryParseVkName(ReadOnlySpan<byte> vkBody, out string valueName)
        {
            valueName = "(Default)";
            if (vkBody.Length < 0x14
                || BinaryPrimitives.ReadUInt16LittleEndian(vkBody[..2]) != VkSignature)
            {
                return false;
            }

            ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(vkBody.Slice(2, 2));
            if (nameLength == 0)
            {
                return true;
            }

            if (nameLength > MaxValueNameBytes || 0x14 + nameLength > vkBody.Length)
            {
                return false;
            }

            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(vkBody.Slice(0x10, 2));
            ReadOnlySpan<byte> nameBytes = vkBody.Slice(0x14, nameLength);
            valueName = (flags & VkFlagCompressedName) != 0
                ? Encoding.Latin1.GetString(nameBytes)
                : Encoding.Unicode.GetString(nameBytes);
            return true;
        }

        private string FormatVkValuePreview(ReadOnlySpan<byte> vkBody)
        {
            uint dataType = BinaryPrimitives.ReadUInt32LittleEndian(vkBody.Slice(0x0C, 4));
            if (!TryReadValueRawBytes(vkBody, out ReadOnlySpan<byte> rawBytes))
            {
                return string.Empty;
            }

            if (rawBytes.Length == 0)
            {
                return string.Empty;
            }

            switch (dataType)
            {
                case RegSz:
                case RegExpandSz:
                {
                    int evenLen = rawBytes.Length & ~1;
                    string decoded = Encoding.Unicode.GetString(rawBytes[..evenLen]).TrimEnd('\0');
                    return TruncateDisplay(decoded);
                }

                case RegMultiSz:
                {
                    int evenLen = rawBytes.Length & ~1;
                    string decoded = Encoding.Unicode.GetString(rawBytes[..evenLen]);
                    string[] parts = decoded.Split('\0', StringSplitOptions.RemoveEmptyEntries);
                    return TruncateDisplay(string.Join("; ", parts));
                }

                case RegDword when rawBytes.Length >= 4:
                    return BinaryPrimitives.ReadUInt32LittleEndian(rawBytes[..4]).ToString(CultureInfo.InvariantCulture);

                case RegQword when rawBytes.Length >= 8:
                    return BinaryPrimitives.ReadUInt64LittleEndian(rawBytes[..8]).ToString(CultureInfo.InvariantCulture);

                case RegBinary:
                default:
                {
                    int previewLen = Math.Min(rawBytes.Length, 32);
                    string hex = Convert.ToHexStringLower(rawBytes[..previewLen]);
                    return rawBytes.Length > previewLen
                        ? $"{hex}... ({rawBytes.Length}B)"
                        : hex;
                }
            }
        }

        private bool TryReadValueRawBytes(ReadOnlySpan<byte> vkBody, out ReadOnlySpan<byte> rawBytes)
        {
            rawBytes = default;
            if (vkBody.Length < 0x14)
            {
                return false;
            }

            uint rawDataSize = BinaryPrimitives.ReadUInt32LittleEndian(vkBody.Slice(0x04, 4));
            bool isInline = (rawDataSize & VkInlineDataMask) != 0;
            uint dataSize = rawDataSize & ~VkInlineDataMask;

            if (dataSize == 0)
            {
                rawBytes = ReadOnlySpan<byte>.Empty;
                return true;
            }

            if (isInline)
            {
                if (dataSize > 4)
                {
                    return false;
                }

                rawBytes = vkBody.Slice(0x08, (int)dataSize);
                return true;
            }

            uint dataCellOffset = BinaryPrimitives.ReadUInt32LittleEndian(vkBody.Slice(0x08, 4));
            if (dataCellOffset == InvalidCellOffset
                || !TryGetAllocatedCellBody(dataCellOffset, out ReadOnlySpan<byte> dataCellBody))
            {
                return false;
            }

            // Big-data ("db") cell: read first segment preview safely without allocating unbounded buffers.
            if (dataCellBody.Length >= 8 && BinaryPrimitives.ReadUInt16LittleEndian(dataCellBody[..2]) == DbSignature)
            {
                ushort segmentCount = BinaryPrimitives.ReadUInt16LittleEndian(dataCellBody.Slice(2, 2));
                uint segmentListOffset = BinaryPrimitives.ReadUInt32LittleEndian(dataCellBody.Slice(4, 4));
                if (segmentCount > 0
                    && segmentListOffset != InvalidCellOffset
                    && TryGetAllocatedCellBody(segmentListOffset, out ReadOnlySpan<byte> segListBody)
                    && segListBody.Length >= 4)
                {
                    uint firstSegOffset = BinaryPrimitives.ReadUInt32LittleEndian(segListBody[..4]);
                    if (TryGetAllocatedCellBody(firstSegOffset, out ReadOnlySpan<byte> firstSegBody))
                    {
                        int capped = (int)Math.Min(Math.Min(dataSize, (uint)MaxValueDataReadBytes), (uint)firstSegBody.Length);
                        rawBytes = firstSegBody[..capped];
                        return true;
                    }
                }

                return false;
            }

            int boundedLen = (int)Math.Min(Math.Min(dataSize, (uint)MaxValueDataReadBytes), (uint)dataCellBody.Length);
            rawBytes = dataCellBody[..boundedLen];
            return true;
        }

        private bool TryGetAllocatedCellBody(uint cellOffset, out ReadOnlySpan<byte> body)
        {
            body = default;
            if (cellOffset == InvalidCellOffset || (cellOffset & 0x7u) != 0)
            {
                return false;
            }

            long fileOffsetLong = (long)BaseBlockSize + cellOffset;
            if (fileOffsetLong < BaseBlockSize || fileOffsetLong + 8L > _binsLimit)
            {
                return false;
            }

            int fileOffset = (int)fileOffsetLong;
            int signedSize = BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(fileOffset, 4));
            if (signedSize >= 0 || signedSize == int.MinValue)
            {
                // Unallocated (positive) or invalid zero/MinValue cell.
                return false;
            }

            int cellSize = -signedSize;
            if (cellSize < 8 || fileOffsetLong + cellSize > _binsLimit)
            {
                return false;
            }

            body = _data.AsSpan(fileOffset + 4, cellSize - 4);
            return true;
        }

        private static int ComputeBinsLimit(byte[] hiveBytes)
        {
            if (hiveBytes.Length < BaseBlockSize)
            {
                return hiveBytes.Length;
            }

            uint declaredBinsSize = BinaryPrimitives.ReadUInt32LittleEndian(hiveBytes.AsSpan(0x28, 4));
            if (declaredBinsSize == 0)
            {
                return hiveBytes.Length;
            }

            long declaredEnd = (long)BaseBlockSize + declaredBinsSize;
            return (int)Math.Min(declaredEnd, hiveBytes.Length);
        }

        private static string TruncateDisplay(string value)
        {
            return value.Length <= MaxValueDataDisplayChars
                ? value
                : value[..MaxValueDataDisplayChars];
        }
    }
}
