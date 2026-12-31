using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Setup programs built with NSIS or Inno Setup unpack unsigned helper DLLs into a private temporary folder and
/// load them. For a validly signed setup that wrote such a DLL itself this is no sign of sideloading, but the
/// unsigned code still costs the setup its discount.
/// </summary>
internal sealed partial class ProcessTrustTable
{
    private const int MaxWrittenPluginFiles = 2048;
    private const int MaxInstallerPluginsPerProcess = 32;

    private const string UsersFolder = @"C:\USERS";

    /// <summary>Appended to a renamed folder to find out whether a setup program's folder can lie below it.</summary>
    private static readonly string[] s_pathsToInstallerFolder =
        [@"\NS.TMP", @"\TEMP\NS.TMP", @"\LOCAL\TEMP\NS.TMP", @"\APPDATA\LOCAL\TEMP\NS.TMP"];

    private readonly Dictionary<string, FileWriteEvidence> _writtenPluginFiles = new(StringComparer.Ordinal);
    private bool _hasUnseenPluginWrites;

    private static bool TryGetPluginWriteEvidencePath(string normalizedPath, string? action, out string evidencePath)
    {
        // Renames count for any name, because a whole folder can be swapped. Deleting plants nothing.
        evidencePath = normalizedPath;
        bool isRename = string.Equals(action, "Renamed", StringComparison.OrdinalIgnoreCase);
        if (string.Equals(action, "Deleted", StringComparison.OrdinalIgnoreCase)
            || (!isRename && !normalizedPath.EndsWith(".DLL", StringComparison.Ordinal)))
        {
            return false;
        }

        if (TryTrimAtShortName(normalizedPath, out string folder))
        {
            evidencePath = folder;
            return folder == UsersFolder || TryGetPathBelowTempFolder(folder + @"\", out _);
        }

        return GetInstallerFolderKind(normalizedPath) != PeInstallerRuntimeMarker.None
            || (isRename && Array.Exists(
                s_pathsToInstallerFolder,
                path => GetInstallerFolderKind(normalizedPath + path) != PeInstallerRuntimeMarker.None));
    }

    /// <summary>
    /// Sets an unsigned module aside when it lies in the private folder of a setup program. Whether it is the
    /// setup's own is decided in <see cref="IsOwnInstallerPluginLocked"/>, once the evidence is complete.
    /// </summary>
    private static bool TryAttachInstallerPlugin(ProcessTrustRecord process, string normalizedModulePath)
    {
        if (!normalizedModulePath.EndsWith(".DLL", StringComparison.Ordinal)
            || GetInstallerFolderKind(normalizedModulePath) == PeInstallerRuntimeMarker.None)
        {
            return false;
        }

        process.InstallerPlugins ??= [];
        if (process.InstallerPlugins.Contains(normalizedModulePath))
        {
            return true;
        }

        if (process.InstallerPlugins.Count >= MaxInstallerPluginsPerProcess)
        {
            return false;
        }

        process.InstallerPlugins.Add(normalizedModulePath);
        return true;
    }

    private bool HasForeignInstallerPluginLocked(ProcessTrustRecord process)
    {
        if (process.InstallerPlugins is null)
        {
            return false;
        }

        foreach (string plugin in process.InstallerPlugins)
        {
            if (!IsOwnInstallerPluginLocked(process, plugin))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// The process must be a verified setup program, or the engine that a verified Inno setup of the same
    /// publisher unpacked and started, and every recorded write to the module must come from one of the two.
    /// A module without any recorded write is not accepted.
    /// </summary>
    private bool IsOwnInstallerPluginLocked(ProcessTrustRecord process, string normalizedModulePath)
    {
        if (_hasUnseenFileWrites
            || _hasUnseenPluginWrites
            || !HasVendorSignature(process)
            || !_writtenPluginFiles.ContainsKey(normalizedModulePath))
        {
            return false;
        }

        PeInstallerRuntimeMarker kind = GetInstallerFolderKind(normalizedModulePath);
        ProcessTrustRecord? setup = FindParentLocked(process, process.ParentProcessId, process.ParentProcessStartKey);
        if (setup is not null
            && !(setup.Marker == kind
                && HasVendorSignature(setup)
                && string.Equals(setup.VerifiedPublisherOrg, process.VerifiedPublisherOrg, StringComparison.Ordinal)))
        {
            setup = null;
        }

        bool isUnpackedInnoEngine = kind == PeInstallerRuntimeMarker.Inno
            && setup is not null
            && GetInstallerFolderKind(process.NormalizedImagePath) == PeInstallerRuntimeMarker.Inno;
        if (process.Marker != kind && !isUnpackedInnoEngine)
        {
            return false;
        }

        return !HasWriteEvidence(
            _writtenPluginFiles,
            normalizedModulePath,
            evidence => evidence.HasUnidentifiedWriter
                || evidence.Writers.Exists(writer => !ReferenceEquals(writer, process) && !ReferenceEquals(writer, setup)));
    }

    private static bool HasVendorSignature(ProcessTrustRecord rec) =>
        rec is
        {
            SignatureValid: true,
            Anomalies: HostAuthenticodeAnomalies.None,
            VerifiedPublisherOrg.Length: > 0,
            TrustTier: ImageSignatureTrustTier.TrustedVendor or ImageSignatureTrustTier.MicrosoftApp,
        };

    /// <summary>
    /// Recognizes <c>ns*.tmp</c> (NSIS) and <c>is-*.tmp</c> (Inno Setup) directly below a user's or the system's
    /// temporary folder, and everything inside them.
    /// </summary>
    private static PeInstallerRuntimeMarker GetInstallerFolderKind(string? normalizedPath)
    {
        if (!TryGetPathBelowTempFolder(normalizedPath, out ReadOnlySpan<char> rest))
        {
            return PeInstallerRuntimeMarker.None;
        }

        int folderEnd = rest.IndexOf('\\');
        ReadOnlySpan<char> folder = folderEnd >= 0 ? rest[..folderEnd] : rest;
        if (!folder.EndsWith(".TMP", StringComparison.Ordinal))
        {
            return PeInstallerRuntimeMarker.None;
        }

        if (folder.StartsWith("IS-", StringComparison.Ordinal))
        {
            return PeInstallerRuntimeMarker.Inno;
        }

        return folder.StartsWith("NS", StringComparison.Ordinal)
            ? PeInstallerRuntimeMarker.Nsis
            : PeInstallerRuntimeMarker.None;
    }

    private static bool TryGetPathBelowTempFolder(string? normalizedPath, out ReadOnlySpan<char> relativePath)
    {
        const string SystemTempFolder = WindowsFolder + @"\TEMP\";
        const string UserTempFolder = @"\APPDATA\LOCAL\TEMP\";

        relativePath = normalizedPath;
        if (relativePath.StartsWith(SystemTempFolder, StringComparison.Ordinal))
        {
            relativePath = relativePath[SystemTempFolder.Length..];
            return true;
        }

        if (!relativePath.StartsWith(UsersFolder + @"\", StringComparison.Ordinal))
        {
            return false;
        }

        relativePath = relativePath[(UsersFolder.Length + 1)..];
        int userEnd = relativePath.IndexOf('\\');
        if (userEnd <= 0 || !relativePath[userEnd..].StartsWith(UserTempFolder, StringComparison.Ordinal))
        {
            return false;
        }

        relativePath = relativePath[(userEnd + UserTempFolder.Length)..];

        // Remote desktop sessions get a numbered folder of their own.
        int sessionEnd = relativePath.IndexOf('\\');
        if (sessionEnd > 0 && !relativePath[..sessionEnd].ContainsAnyExceptInRange('0', '9'))
        {
            relativePath = relativePath[(sessionEnd + 1)..];
        }

        return true;
    }
}
