using System.Collections.Frozen;
using System.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Files written during the session and what follows from them for trust: whether a Windows program without an
/// embedded signature can still be the copy Windows shipped, whether a module in a system folder was dropped
/// there, and who put a plug-in into the temporary folder of a setup program.
/// </summary>
internal sealed partial class ProcessTrustTable
{
    /// <summary>
    /// How long a missing verdict counts as "still coming". Covers hashing the whole large-program budget
    /// (1 GiB) at the slowest rate measured for a cold file, about 110 MB/s, plus delivery.
    /// </summary>
    internal static readonly TimeSpan VerdictWaitLimit = TimeSpan.FromSeconds(15);

    private const int MaxWrittenSystemFiles = 4096;
    private const int MaxRecentSystemModules = 1024;
    private const int MaxDroppedModulesPerProcess = 32;
    private const int MaxWritersPerFile = 8;

    /// <summary>
    /// Limits the time one trust read can take. Modules in system folders come from one or two setup programs, so
    /// a process that depends on more writers than this was built to be expensive and counts as untrusted.
    /// </summary>
    private const int MaxWritersPerRead = 64;

    private const string WindowsFolder = @"C:\WINDOWS";

    /// <summary>
    /// Folders that hold programs shipped with Windows, are owned by TrustedInstaller, give standard users no
    /// write access, and whose file events the guest reports. Matched exactly: subfolders such as
    /// <c>System32\Tasks</c> or <c>System32\spool\drivers\color</c> are writable and are not listed.
    /// </summary>
    private static readonly FrozenSet<string> s_shippedProgramFolders = new HashSet<string>(
        [
            WindowsFolder,
            @"C:\WINDOWS\SYSTEM32",
            @"C:\WINDOWS\SYSTEM32\COM",
            @"C:\WINDOWS\SYSTEM32\DISM",
            @"C:\WINDOWS\SYSTEM32\IME\IMEJP",
            @"C:\WINDOWS\SYSTEM32\IME\IMETC",
            @"C:\WINDOWS\SYSTEM32\IME\SHARED",
            @"C:\WINDOWS\SYSTEM32\OOBE",
            @"C:\WINDOWS\SYSTEM32\OPENSSH",
            @"C:\WINDOWS\SYSTEM32\SPEECH\COMMON",
            @"C:\WINDOWS\SYSTEM32\SPEECH_ONECORE\COMMON",
            @"C:\WINDOWS\SYSTEM32\SYSPREP",
            @"C:\WINDOWS\SYSTEM32\WBEM",
            @"C:\WINDOWS\SYSTEM32\WINDOWSPOWERSHELL\V1.0",
            @"C:\WINDOWS\SYSWOW64",
            @"C:\WINDOWS\SYSWOW64\COM",
            @"C:\WINDOWS\SYSWOW64\DISM",
            @"C:\WINDOWS\SYSWOW64\IME\IMEJP",
            @"C:\WINDOWS\SYSWOW64\IME\IMETC",
            @"C:\WINDOWS\SYSWOW64\IME\SHARED",
            @"C:\WINDOWS\SYSWOW64\SPEECH\COMMON",
            @"C:\WINDOWS\SYSWOW64\SPEECH_ONECORE\COMMON",
            @"C:\WINDOWS\SYSWOW64\WBEM",
            @"C:\WINDOWS\SYSWOW64\WINDOWSPOWERSHELL\V1.0",
            @"C:\WINDOWS\MICROSOFT.NET\FRAMEWORK\V2.0.50727",
            @"C:\WINDOWS\MICROSOFT.NET\FRAMEWORK\V4.0.30319",
            @"C:\WINDOWS\MICROSOFT.NET\FRAMEWORK64\V2.0.50727",
            @"C:\WINDOWS\MICROSOFT.NET\FRAMEWORK64\V4.0.30319",
        ],
        StringComparer.Ordinal).ToFrozenSet(StringComparer.Ordinal);

    private static readonly FrozenSet<string>.AlternateLookup<ReadOnlySpan<char>> s_shippedProgramFolderLookup =
        s_shippedProgramFolders.GetAlternateLookup<ReadOnlySpan<char>>();

    private sealed class FileWriteEvidence
    {
        public List<ProcessTrustRecord> Writers { get; } = [];

        /// <summary>Written by the host, by a process that could not be identified, or by too many processes.</summary>
        public bool HasUnidentifiedWriter { get; set; }
    }

    internal readonly record struct DroppedModule(string NormalizedPath, byte KernelSignatureLevel);

    private readonly record struct SystemModuleLoad(ProcessTrustRecord Process, DroppedModule Module);

    private readonly Dictionary<string, FileWriteEvidence> _writtenSystemFiles = new(StringComparer.Ordinal);
    private readonly Queue<SystemModuleLoad> _recentSystemModules = new();
    private bool _hasUnseenFileWrites;
    private bool _hasEarlierRun;

    /// <summary>Whether the absence of a write event says anything about a file in a Windows folder.</summary>
    private bool IsWriteHistoryComplete => !_hasUnseenFileWrites && !_hasEarlierRun;

    /// <summary>
    /// Records that the guest lost file write events. From here on the absence of a write event proves nothing,
    /// so Windows programs without an embedded signature go back to being reported as unsigned.
    /// </summary>
    public void RecordFileWriteEventLoss()
    {
        lock (_lock)
        {
            _hasUnseenFileWrites = true;
        }
    }

    /// <summary>
    /// Turns a path below an administrative share (<c>\\host\C$\...</c>, <c>\\host\ADMIN$\...</c>) into the local
    /// path behind it. The host is not compared: the guest reaches its own share under many names, and taking a
    /// write to another machine for a local one only ever withholds trust. Not for image paths, where it would
    /// give a program on a network share the standing of a local one.
    /// </summary>
    private static string MapAdminShareToLocalPath(string normalizedPath)
    {
        const string RedirectorPrefix = @"\DEVICE\MUP\";
        const string LongPathPrefix = @"UNC\";
        const string NetworkPrefix = @"\\";

        ReadOnlySpan<char> rest = normalizedPath;
        int prefixLength = rest.StartsWith(RedirectorPrefix, StringComparison.Ordinal) ? RedirectorPrefix.Length
            : rest.StartsWith(LongPathPrefix, StringComparison.Ordinal) ? LongPathPrefix.Length
            : rest.StartsWith(NetworkPrefix, StringComparison.Ordinal) ? NetworkPrefix.Length
            : 0;
        if (prefixLength == 0)
        {
            return normalizedPath;
        }

        // A mapped drive adds the redirector and the drive letter: ;LanmanRedirector\;Z:0000000000012345\host\C$
        rest = rest[prefixLength..];
        while (rest.StartsWith(';'))
        {
            rest = SkipSegment(rest);
        }

        rest = SkipSegment(rest);
        int shareEnd = rest.IndexOf('\\');
        ReadOnlySpan<char> share = shareEnd >= 0 ? rest[..shareEnd] : rest;
        ReadOnlySpan<char> pathOnShare = rest[share.Length..];
        if (share.SequenceEqual("ADMIN$"))
        {
            return string.Concat(WindowsFolder, pathOnShare);
        }

        return share is [>= 'A' and <= 'Z', '$']
            ? string.Concat(share[..1], ":", pathOnShare)
            : normalizedPath;

        static ReadOnlySpan<char> SkipSegment(ReadOnlySpan<char> path)
        {
            int slash = path.IndexOf('\\');
            return slash >= 0 ? path[(slash + 1)..] : [];
        }
    }

    /// <summary>Remembers a write that matters for trust. A process ID of zero stands for the host.</summary>
    private void RecordFileWriteLocked(
        string normalizedPath,
        string? action,
        int writerProcessId = 0,
        ulong writerProcessStartKey = 0ul)
    {
        if (TryGetSystemWriteEvidencePath(normalizedPath, out string systemPath))
        {
            ProcessTrustRecord? writer = ResolveWriterLocked(writerProcessId, writerProcessStartKey);
            _hasUnseenFileWrites |= !TryAddEvidence(_writtenSystemFiles, MaxWrittenSystemFiles, systemPath, writer);

            // Module loads and file writes travel in separate event streams, so the load may have been seen first.
            foreach (SystemModuleLoad load in _recentSystemModules)
            {
                if (IsSameOrBelow(load.Module.NormalizedPath, systemPath))
                {
                    AttachDroppedModule(load.Process, load.Module);
                }
            }
        }

        if (TryGetPluginWriteEvidencePath(normalizedPath, action, out string pluginPath))
        {
            ProcessTrustRecord? writer = ResolveWriterLocked(writerProcessId, writerProcessStartKey);
            _hasUnseenPluginWrites |= !TryAddEvidence(_writtenPluginFiles, MaxWrittenPluginFiles, pluginPath, writer);
        }
    }

    /// <summary>Returns <see langword="false"/> when the evidence could not be kept.</summary>
    private static bool TryAddEvidence(
        Dictionary<string, FileWriteEvidence> writes,
        int capacity,
        string evidencePath,
        ProcessTrustRecord? writer)
    {
        if (!writes.TryGetValue(evidencePath, out FileWriteEvidence? evidence))
        {
            if (writes.Count >= capacity)
            {
                return false;
            }

            evidence = new FileWriteEvidence();
            writes[evidencePath] = evidence;
        }

        AddWriter(evidence, writer);
        return true;
    }

    private static void AddWriter(FileWriteEvidence evidence, ProcessTrustRecord? writer)
    {
        if (writer is null)
        {
            evidence.HasUnidentifiedWriter = true;
        }
        else if (!evidence.Writers.Contains(writer))
        {
            if (evidence.Writers.Count >= MaxWritersPerFile)
            {
                evidence.HasUnidentifiedWriter = true;
                return;
            }

            evidence.Writers.Add(writer);
        }
    }

    private ProcessTrustRecord? ResolveWriterLocked(int processId, ulong processStartKey)
    {
        if (processId <= 4)
        {
            return null;
        }

        return TryFindRecordLocked(processId, processStartKey)
            ?? (processStartKey != 0ul ? GetOrCreateRecordLocked(processId, processStartKey) : null);
    }

    /// <summary>
    /// Selects files directly inside a shipped program folder, anything that can be loaded as a module below a
    /// protected system folder, and folders that contain a shipped program folder (they can be renamed whole).
    /// </summary>
    private static bool TryGetSystemWriteEvidencePath(string normalizedPath, out string evidencePath)
    {
        evidencePath = normalizedPath;
        if (!normalizedPath.StartsWith(WindowsFolder + @"\", StringComparison.Ordinal)
            || normalizedPath is @"C:\WINDOWS\SYSTEM32" or @"C:\WINDOWS\SYSWOW64")
        {
            return false;
        }

        if (TryTrimAtShortName(normalizedPath, out string folder))
        {
            evidencePath = folder;
            return folder == WindowsFolder || TrustDampingPolicy.IsProtectedWindowsSystemDirectory(folder + @"\");
        }

        if (IsInShippedProgramFolder(normalizedPath)
            || (TrustDampingPolicy.IsProtectedWindowsSystemDirectory(normalizedPath)
                && TrustDampingPolicy.HasLoadableModuleExtension(normalizedPath)))
        {
            return true;
        }

        foreach (string shippedFolder in s_shippedProgramFolders)
        {
            if (IsSameOrBelow(shippedFolder, normalizedPath))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsInShippedProgramFolder(string? normalizedPath)
    {
        if (string.IsNullOrEmpty(normalizedPath))
        {
            return false;
        }

        int slash = normalizedPath.LastIndexOf('\\');
        return slash > 0
            && s_shippedProgramFolderLookup.Contains(normalizedPath.AsSpan(0, slash))
            && normalizedPath.AsSpan(slash + 1).IndexOfAny(':', '~') < 0;
    }

    /// <summary>
    /// An 8.3 short name hides which file or folder was written, so such a write counts against everything below
    /// <paramref name="folder"/>, the folder that contains the first short name.
    /// </summary>
    private static bool TryTrimAtShortName(string normalizedPath, out string folder)
    {
        for (int start = @"C:\".Length; start < normalizedPath.Length;)
        {
            int end = normalizedPath.IndexOf('\\', start);
            end = end < 0 ? normalizedPath.Length : end;
            if (IsShortNameAlias(normalizedPath.AsSpan(start, end - start)))
            {
                folder = normalizedPath[..(start - 1)];
                return true;
            }

            start = end + 1;
        }

        folder = string.Empty;
        return false;
    }

    private static bool IsShortNameAlias(ReadOnlySpan<char> name)
    {
        int dot = name.IndexOf('.');
        ReadOnlySpan<char> stem = dot >= 0 ? name[..dot] : name;
        int tilde = stem.LastIndexOf('~');
        return stem.Length <= 8 && tilde >= 0 && tilde < stem.Length - 1 && char.IsAsciiDigit(stem[tilde + 1]);
    }

    private static bool IsSameOrBelow(string normalizedPath, string normalizedAncestor) =>
        normalizedPath.StartsWith(normalizedAncestor, StringComparison.Ordinal)
        && (normalizedPath.Length == normalizedAncestor.Length || normalizedPath[normalizedAncestor.Length] == '\\');

    /// <summary>Finds write evidence for the file itself or for a folder above it that was renamed as a whole.</summary>
    private static bool HasWriteEvidence(
        Dictionary<string, FileWriteEvidence> writes,
        string normalizedPath,
        Func<FileWriteEvidence, bool>? predicate = null)
    {
        if (writes.Count == 0)
        {
            return false;
        }

        Dictionary<string, FileWriteEvidence>.AlternateLookup<ReadOnlySpan<char>> lookup =
            writes.GetAlternateLookup<ReadOnlySpan<char>>();
        ReadOnlySpan<char> current = normalizedPath;
        while (current.Length > 0)
        {
            if (lookup.TryGetValue(current, out FileWriteEvidence? evidence) && (predicate is null || predicate(evidence)))
            {
                return true;
            }

            int slash = current.LastIndexOf('\\');
            current = slash > 0 ? current[..slash] : [];
        }

        return false;
    }

    /// <summary>
    /// A program in a shipped program folder that has no embedded signature and was not written during the
    /// session. Windows signs most of its own programs through catalogs, which cannot be checked from the file
    /// alone, so this is "not verified" and not "unsigned". It never earns a discount.
    /// </summary>
    private bool IsUnverifiedSystemProgramLocked(ProcessTrustRecord rec) =>
        IsUnsignedInShippedFolder(rec) && IsWriteHistoryComplete && !IsWrittenSystemFileLocked(rec.NormalizedImagePath!);

    private static bool IsUnsignedInShippedFolder(ProcessTrustRecord rec) =>
        rec.TrustTier == ImageSignatureTrustTier.Unsigned
        && rec.Anomalies == HostAuthenticodeAnomalies.None
        && IsInShippedProgramFolder(rec.NormalizedImagePath);

    private bool IsWrittenSystemFileLocked(string normalizedPath) => HasWriteEvidence(_writtenSystemFiles, normalizedPath);

    private bool RecordSystemModuleLocked(ProcessTrustRecord process, string normalizedPath, byte kernelSignatureLevel)
    {
        var module = new DroppedModule(normalizedPath, kernelSignatureLevel);
        if (IsWrittenSystemFileLocked(normalizedPath))
        {
            AttachDroppedModule(process, module);
            return HasUntrustedModuleLocked(process, writerResults: []);
        }

        if (_recentSystemModules.Count >= MaxRecentSystemModules)
        {
            _ = _recentSystemModules.Dequeue();
        }

        _recentSystemModules.Enqueue(new SystemModuleLoad(process, module));
        return false;
    }

    private static void AttachDroppedModule(ProcessTrustRecord process, DroppedModule module)
    {
        process.DroppedSystemModules ??= [];
        if (process.DroppedSystemModules.Contains(module))
        {
            return;
        }

        if (process.DroppedSystemModules.Count >= MaxDroppedModulesPerProcess)
        {
            MarkSideloadedModule(process);
            return;
        }

        process.DroppedSystemModules.Add(module);
    }

    private static void MarkSideloadedModule(ProcessTrustRecord process)
    {
        if (process.SignatureValid)
        {
            process.IsMixedTrustLineage = true;
            process.DampingRevoked = true;
        }
        else if (process.TrustTier == ImageSignatureTrustTier.Unknown)
        {
            // Preserve sideload signal until async ProcessExe Tag 7 verification resolves.
            process.HasPendingSideloadProneUnsignedModule = true;
        }
    }

    /// <summary>
    /// Evaluated on demand because the verdict on the process that dropped the module can arrive after the load.
    /// The kernel reports level 1 for a module it found unsigned and level 0 for one it did not check. An
    /// unchecked module counts only when an untrusted process wrote it, so that a signed setup that installs a
    /// shared runtime into System32 does not taint every program that loads it.
    /// </summary>
    /// <param name="process">The process that loaded the modules.</param>
    /// <param name="writerResults">
    /// Which writers were found untrusted during the current read. The processes of one chain mostly load modules
    /// from the same writers. Never kept longer than one read, because verdicts change between reads.
    /// </param>
    private bool HasUntrustedModuleLocked(
        ProcessTrustRecord process,
        Dictionary<ProcessTrustRecord, bool> writerResults)
    {
        if (!process.SignatureValid)
        {
            return false;
        }

        if (HasForeignInstallerPluginLocked(process))
        {
            return true;
        }

        if (process.DroppedSystemModules is null)
        {
            return false;
        }

        Func<FileWriteEvidence, bool> hasUntrustedWriter = evidence => HasUntrustedWriterLocked(evidence, writerResults);
        foreach (DroppedModule module in process.DroppedSystemModules)
        {
            if (module.KernelSignatureLevel == 1
                || HasWriteEvidence(_writtenSystemFiles, module.NormalizedPath, hasUntrustedWriter))
            {
                return true;
            }
        }

        return false;
    }

    private bool HasUntrustedWriterLocked(
        FileWriteEvidence evidence,
        Dictionary<ProcessTrustRecord, bool> writerResults)
    {
        foreach (ProcessTrustRecord writer in evidence.Writers)
        {
            if (!writerResults.TryGetValue(writer, out bool isUntrusted))
            {
                // Dropped modules of the writer and its ancestors are left out: they are what is being evaluated.
                isUntrusted = writerResults.Count >= MaxWritersPerRead
                    || GetChainLinkTrustLocked(writer, writerResults: null) == ChainLinkTrust.Untrusted
                    || GetChainTrustLocked(writer, writerResults: null) == ProcessChainTrust.UntrustedAncestor;
                writerResults.Add(writer, isUntrusted);
            }

            if (isUntrusted)
            {
                return true;
            }
        }

        return false;
    }

    private bool IsVerdictPendingLocked(ProcessTrustRecord rec) =>
        HasNoVerdictLocked(rec)
        && Stopwatch.GetElapsedTime(rec.FirstSeenTimestamp, _timestampProvider()) < VerdictWaitLimit;

    /// <summary>
    /// Whether the parent of a process is unknown only because its start is still being reported. A start that is
    /// never reported stops counting as late after the time that a signature check may take.
    /// </summary>
    private bool IsStartPendingLocked(ProcessTrustRecord rec) =>
        !rec.HasStartRecord
        && Stopwatch.GetElapsedTime(rec.FirstSeenTimestamp, _timestampProvider()) < VerdictWaitLimit;

    private bool HasNoVerdictLocked(ProcessTrustRecord rec) =>
        !rec.HasGuestVerdict
        && rec.TrustTier == ImageSignatureTrustTier.Unknown
        && rec.NormalizedImagePath is [_, ':', '\\', ..]
        && !IsWindowsLauncherLocked(rec);

    private ProcessTrustSnapshot CreateSnapshotLocked(ProcessTrustRecord rec)
    {
        var writerResults = new Dictionary<ProcessTrustRecord, bool>();
        bool isSystemPathUnverified = IsUnverifiedSystemProgramLocked(rec);
        bool isMixedTrust = rec.IsMixedTrustLineage || HasUntrustedModuleLocked(rec, writerResults);
        bool isVerdictPending = IsVerdictPendingLocked(rec);
        return new ProcessTrustSnapshot(
            rec.ProcessId,
            rec.ProcessStartKey,
            rec.ParentProcessId,
            rec.ParentProcessStartKey,
            rec.ImagePath,
            rec.ImageName,
            isSystemPathUnverified ? ImageSignatureTrustTier.Unknown : rec.TrustTier,
            rec.SignatureValid,
            rec.VerifiedPublisherOrg,
            rec.IsHostPreVerified,
            rec.IsLolBin,
            rec.IsVerifiedLocalAppDataBrowser,
            isMixedTrust,
            rec.HasHighSeverityCrossTacticEvidence,
            rec.DampingRevoked
                || rec.HasIncompleteVerdict
                || isMixedTrust
                || (rec.TrustTier == ImageSignatureTrustTier.Unsigned && !isSystemPathUnverified),
            rec.LiveHeaderState,
            rec.Anomalies,
            rec.Marker,
            rec.StaticCapabilityBits,
            rec.StaticStructuralFlags,
            rec.StaticProfile,
            IsVerdictPending: isVerdictPending,
            IsSystemPathUnverified: isSystemPathUnverified,
            ChainTrust: GetChainTrustLocked(rec, writerResults),
            HasOwnInstallerPlugin: rec is { SignatureValid: true, InstallerPlugins.Count: > 0 } && !isMixedTrust,
            rec.OriginalFileName,
            IsVerdictMissing: !isVerdictPending
                && HasNoVerdictLocked(rec)
                && (!IsInShippedProgramFolder(rec.NormalizedImagePath) || IsWrittenSystemFileLocked(rec.NormalizedImagePath!)),
            IsInjectedByOther: IsInjectedByOtherLocked(rec, onlyIfControlled: false, writerResults),
            IsControlledByOther: IsInjectedByOtherLocked(rec, onlyIfControlled: true, writerResults),
            ForeignModuleCheck: GetForeignModuleCheckLocked(rec),
            IsStartPending: IsStartPendingLocked(rec));
    }
}
