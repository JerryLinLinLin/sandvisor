using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Storage;

namespace Sandvisor.GuestAgent.Services;

internal readonly record struct GuestGpuVerificationResult(
    bool Ready,
    string Detail);

/// <summary>
/// Manages guest-side GPU-PV driver staging inside the sandbox:
/// <list type="number">
/// <item>Locates the read-only host GPU driver cache volume (SCSI LUN 1) via <c>FindFirstVolumeW</c>
/// and binds it natively to <c>C:\Windows\System32\HostDriverStore\</c> with <c>SetVolumeMountPointW</c>
/// (kernel NTFS — survives GuestAgent restarts, zero WinFsp/Plan 9 dependency).</item>
/// <item>Incrementally syncs <c>CopyToVm*</c> files into guest <c>System32</c>/<c>SysWOW64</c> as
/// physical <c>FileAttributes.Normal</c> copies, skipping protected VC++ CRT binaries.</item>
/// <item>Verifies that <c>vrd.inf</c> (<c>PCI\VEN_1414&amp;DEV_008E</c>) reaches <c>DN_STARTED</c>
/// without Problem Code 43 after host hot-plug, cycling the PnP devnode once if Code 43 occurs.</item>
/// </list>
/// </summary>
internal static partial class GuestGpuDriverService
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

    [StructLayout(LayoutKind.Sequential)]
    private struct SpDevInfoData
    {
        public uint CbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public nuint Reserved;
    }

    private const uint InvalidFileAttributes = 0xFFFFFFFFu;
    private const uint FileAttributeReadOnly = 0x00000001u;
    private const uint FileAttributeDirectory = 0x00000010u;
    private const uint FileAttributeReparsePoint = 0x00000400u;
    private const uint DigcfPresent = 0x00000002u;
    private const uint CrSuccess = 0x00000000u;
    private const uint DnStarted = 0x00000008u;
    private const uint CmProbFailedStart = 10u;
    private const uint CmProbDeviceReportedProblem = 43u;
    private const uint DevPropTypeString = 0x00000012u;

    private const int VolumeDiscoveryTimeoutMs = 3500;
    private const int VolumeDiscoveryPollMs = 100;
    private const int VerifyGpuTimeoutMs = 6000;
    private const int VerifyGpuPollMs = 200;
    private const int PnpRecycleDelayMs = 1000;

    private static readonly Guid s_displayClassGuid = new("4d36e968-e325-11ce-bfc1-08002be10318");
    private static readonly DevPropKey s_devPropKeyDriverInfPath =
        new(new Guid("a8b865dd-2e3d-4094-ad97-e593a70c75d6"), 5);
    private static readonly DevPropKey s_devPropKeyFriendlyName =
        new(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 14);
    private static readonly DevPropKey s_devPropKeyDeviceDesc =
        new(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), 2);

    private static readonly HashSet<string> s_protectedCrtFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "vcruntime140_32.dll",
        "msvcp140.dll",
        "msvcp140_32.dll",
    };

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private static string GetHostDriverStoreMountPath() =>
        Path.Combine(Environment.SystemDirectory, "HostDriverStore");

    private static string GetStampFilePath() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Microsoft",
            "Windows",
            "gpu-driver-stamp.txt");

    public static async Task<string> PrepareGpuDriversAsync(
        string? expectedDriverHash,
        ILogger? logger,
        CancellationToken cancellationToken)
    {
        (string volumeGuidPath, GpuDriverManifest manifest) = await WaitForDriverCacheVolumeAsync(
            expectedDriverHash,
            cancellationToken).ConfigureAwait(false);

        string mountPath = GetHostDriverStoreMountPath();
        ClearMountPathSafely(mountPath);
        Directory.CreateDirectory(mountPath);

        string mountWithSlash = mountPath.EndsWith('\\') ? mountPath : $"{mountPath}\\";
        string volumeWithSlash = volumeGuidPath.EndsWith('\\') ? volumeGuidPath : $"{volumeGuidPath}\\";

        if (!NativeMethods.SetVolumeMountPointW(mountWithSlash, volumeWithSlash))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new IOException(
                $"SetVolumeMountPointW('{mountWithSlash}', '{volumeWithSlash}') failed with Win32 error {error}.",
                new Win32Exception(error));
        }

        int syncedCount = SyncCopyToVmFiles(volumeWithSlash, manifest, logger);
        string summary = string.Create(
            CultureInfo.InvariantCulture,
            $"Mounted HostDriverStore ({manifest.DriverHash}, packages={manifest.PackageFolders.Count}, copyToVmSynced={syncedCount}).");
        return summary;
    }

    public static void CleanupDanglingHostDriverStoreMount()
    {
        string mountPath = GetHostDriverStoreMountPath();
        uint attrs = NativeMethods.GetFileAttributesW(mountPath);
        if (attrs == InvalidFileAttributes || (attrs & FileAttributeReparsePoint) == 0)
        {
            return;
        }

        string mountWithSlash = mountPath.EndsWith('\\') ? mountPath : $"{mountPath}\\";
        _ = NativeMethods.DeleteVolumeMountPointW(mountWithSlash);
        _ = NativeMethods.RemoveDirectoryW(mountPath);
    }

    public static string BuildDiagnosticSummary()
    {
        try
        {
            string mountPath = GetHostDriverStoreMountPath();
            uint attrs = NativeMethods.GetFileAttributesW(mountPath);
            bool mountExists = attrs != InvalidFileAttributes;
            bool isReparse = mountExists && (attrs & FileAttributeReparsePoint) != 0;

            string stampPath = GetStampFilePath();
            string stampSummary = "none";
            if (File.Exists(stampPath))
            {
                try
                {
                    string rawStamp = File.ReadAllText(stampPath, Encoding.UTF8).Trim();
                    int nl = rawStamp.IndexOfAny(['\r', '\n']);
                    stampSummary = nl >= 0 ? rawStamp[..nl].Trim() : rawStamp;
                    if (stampSummary.Length > 120)
                    {
                        stampSummary = stampSummary[..120];
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    stampSummary = $"unreadable ({ex.GetType().Name})";
                }
            }

            (bool anyPresent, bool anyReady, uint problemDevInst, string detail) = ProbeVrdDevices();
            return string.Create(
                CultureInfo.InvariantCulture,
                $"HostDriverStoreExists={mountExists}, IsMountPoint={isReparse}, Stamp='{stampSummary}', VrdPresent={anyPresent}, VrdReady={anyReady}, ProblemDevInst={problemDevInst}, Detail='{detail}'");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return $"Unavailable ({ex.GetType().Name}: {ex.Message})";
        }
    }

    public static async Task<GuestGpuVerificationResult> VerifyGpuReadyAsync(
        ILogger? logger,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        bool recycledOnce = false;
        string lastObservation = "No vrd.inf display adapter detected.";

        while (Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds < VerifyGpuTimeoutMs)
        {
            cancellationToken.ThrowIfCancellationRequested();

            (bool anyPresent, bool anyReady, uint error43DevInst, string detail) = ProbeVrdDevices();
            lastObservation = detail;

            if (anyReady)
            {
                return new GuestGpuVerificationResult(Ready: true, Detail: detail);
            }

            if (anyPresent && error43DevInst != 0 && !recycledOnce)
            {
                recycledOnce = true;
                logger?.LogWarning("GPU-PV vrd.inf reported problem code during verification ({Detail}); cycling PnP device once.", detail);
                _ = NativeMethods.CmDisableDevNode(error43DevInst, 0);
                await Task.Delay(PnpRecycleDelayMs, cancellationToken).ConfigureAwait(false);
                _ = NativeMethods.CmEnableDevNode(error43DevInst, 0);
            }

            await Task.Delay(VerifyGpuPollMs, cancellationToken).ConfigureAwait(false);
        }

        return new GuestGpuVerificationResult(Ready: false, Detail: lastObservation);
    }

    private static async Task<(string VolumeGuidPath, GpuDriverManifest Manifest)> WaitForDriverCacheVolumeAsync(
        string? expectedDriverHash,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (TryFindDriverCacheVolume(expectedDriverHash, out string volumeGuidPath, out GpuDriverManifest? manifest)
                && manifest is not null)
            {
                return (volumeGuidPath, manifest);
            }

            if (Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds >= VolumeDiscoveryTimeoutMs)
            {
                throw new FileNotFoundException(
                    string.IsNullOrWhiteSpace(expectedDriverHash)
                        ? $"Timed out waiting for read-only GPU driver cache volume containing '{GpuDriverCacheManager.ManifestFileName}'."
                        : $"Timed out waiting for read-only GPU driver cache volume matching hash '{expectedDriverHash}'.");
            }

            await Task.Delay(VolumeDiscoveryPollMs, cancellationToken).ConfigureAwait(false);
        }
    }

    private static unsafe bool TryFindDriverCacheVolume(
        string? expectedDriverHash,
        out string matchedVolumeGuidPath,
        out GpuDriverManifest? matchedManifest)
    {
        matchedVolumeGuidPath = string.Empty;
        matchedManifest = null;

        char[] buffer = new char[260];
        fixed (char* bufferPtr = buffer)
        {
            nint findHandle = NativeMethods.FindFirstVolumeW(bufferPtr, (uint)buffer.Length);
            if (findHandle == nint.Zero || findHandle == new nint(-1))
            {
                return false;
            }

            try
            {
                while (true)
                {
                    int nullIdx = Array.IndexOf(buffer, '\0');
                    int len = nullIdx >= 0 ? nullIdx : buffer.Length;
                    if (len > 0)
                    {
                        string volumePath = new(buffer, 0, len);
                        string manifestPath = Path.Combine(volumePath, GpuDriverCacheManager.ManifestFileName);
                        if (File.Exists(manifestPath))
                        {
                            try
                            {
                                string json = File.ReadAllText(manifestPath, s_utf8NoBom);
                                GpuDriverManifest? parsed = JsonSerializer.Deserialize(
                                    json,
                                    GpuDriverManifestJsonContext.Default.GpuDriverManifest);
                                if (parsed is not null
                                    && !string.IsNullOrWhiteSpace(parsed.DriverHash)
                                    && (string.IsNullOrWhiteSpace(expectedDriverHash)
                                        || string.Equals(parsed.DriverHash, expectedDriverHash, StringComparison.OrdinalIgnoreCase)))
                                {
                                    matchedVolumeGuidPath = volumePath;
                                    matchedManifest = parsed;
                                    return true;
                                }
                            }
                            catch (JsonException)
                            {
                                // Ignore malformed manifest on unrelated volume.
                            }
                            catch (IOException)
                            {
                                // Ignore transiently unreadable volume.
                            }
                        }
                    }

                    Array.Clear(buffer);
                    if (!NativeMethods.FindNextVolumeW(findHandle, bufferPtr, (uint)buffer.Length))
                    {
                        break;
                    }
                }
            }
            finally
            {
                _ = NativeMethods.FindVolumeClose(findHandle);
            }
        }

        return false;
    }

    /// <summary>
    /// Safely removes any existing <c>C:\Windows\System32\HostDriverStore</c> entry — whether it is a
    /// dangling/stale volume mount point, a legacy WinFsp junction, or a real non-empty directory tree
    /// left over from an upgraded v1.2.3 persistent sandbox — without ever traversing a reparse point.
    /// </summary>
    internal static void ClearMountPathSafely(string targetPath)
    {
        uint attrs = NativeMethods.GetFileAttributesW(targetPath);
        if (attrs == InvalidFileAttributes)
        {
            return;
        }

        if ((attrs & FileAttributeReparsePoint) != 0)
        {
            if ((attrs & FileAttributeDirectory) != 0)
            {
                string withSlash = targetPath.EndsWith('\\') ? targetPath : $"{targetPath}\\";
                _ = NativeMethods.DeleteVolumeMountPointW(withSlash);
                _ = NativeMethods.RemoveDirectoryW(targetPath);
            }
            else
            {
                File.Delete(targetPath);
            }

            return;
        }

        if ((attrs & FileAttributeDirectory) != 0)
        {
            DeleteRealDirectoryTreeNoReparseFollow(targetPath);
            return;
        }

        if ((attrs & FileAttributeReadOnly) != 0)
        {
            File.SetAttributes(targetPath, FileAttributes.Normal);
        }

        File.Delete(targetPath);
    }

    private static void DeleteRealDirectoryTreeNoReparseFollow(string directoryPath)
    {
        foreach (string entry in Directory.EnumerateFileSystemEntries(directoryPath))
        {
            uint attrs = NativeMethods.GetFileAttributesW(entry);
            if (attrs == InvalidFileAttributes)
            {
                continue;
            }

            if ((attrs & FileAttributeReparsePoint) != 0)
            {
                if ((attrs & FileAttributeDirectory) != 0)
                {
                    string withSlash = entry.EndsWith('\\') ? entry : $"{entry}\\";
                    _ = NativeMethods.DeleteVolumeMountPointW(withSlash);
                    _ = NativeMethods.RemoveDirectoryW(entry);
                }
                else
                {
                    File.Delete(entry);
                }

                continue;
            }

            if ((attrs & FileAttributeDirectory) != 0)
            {
                DeleteRealDirectoryTreeNoReparseFollow(entry);
            }
            else
            {
                if ((attrs & FileAttributeReadOnly) != 0)
                {
                    File.SetAttributes(entry, FileAttributes.Normal);
                }

                File.Delete(entry);
            }
        }

        _ = NativeMethods.RemoveDirectoryW(directoryPath);
    }

    private static int SyncCopyToVmFiles(
        string volumeRootWithSlash,
        GpuDriverManifest manifest,
        ILogger? logger)
    {
        IReadOnlyList<GpuDriverManifestCopyEntry> entries = manifest.CopyToVmEntries ?? [];
        if (entries.Count == 0)
        {
            return 0;
        }

        string system32 = Environment.SystemDirectory;
        string windowsDir = Path.GetDirectoryName(system32) ?? Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string sysWow64 = Path.Combine(windowsDir, "SysWOW64");
        string stampPath = GetStampFilePath();

        if (IsStampUpToDate(stampPath, manifest.DriverHash, entries, system32, sysWow64))
        {
            return 0;
        }

        int copied = 0;
        bool anyCopyFailed = false;
        for (int i = 0; i < entries.Count; i++)
        {
            GpuDriverManifestCopyEntry entry = entries[i];
            if (!GpuDiscovery.IsSafePlainFileName(entry.DestinationFileName)
                || s_protectedCrtFileNames.Contains(entry.DestinationFileName))
            {
                continue;
            }

            string sourcePath = Path.Combine(
                volumeRootWithSlash,
                entry.IsWow64 ? "SysWOW64" : "System32",
                entry.DestinationFileName);

            if (!File.Exists(sourcePath))
            {
                continue;
            }

            string destDir = entry.IsWow64 ? sysWow64 : system32;
            if (!Directory.Exists(destDir))
            {
                continue;
            }

            string destPath = Path.Combine(destDir, entry.DestinationFileName);
            if (!ShouldCopyFile(sourcePath, destPath, entry.Overwrite))
            {
                continue;
            }

            try
            {
                if (File.Exists(destPath))
                {
                    FileAttributes existingAttrs = File.GetAttributes(destPath);
                    if ((existingAttrs & FileAttributes.ReparsePoint) != 0)
                    {
                        File.Delete(destPath);
                    }
                    else if ((existingAttrs & FileAttributes.ReadOnly) != 0)
                    {
                        File.SetAttributes(destPath, FileAttributes.Normal);
                    }
                }

                // Write as FileAttributes.Normal (never ReadOnly) so future driver updates and
                // dxgkrnl!DxgkpCopyFile overwrite attempts succeed cleanly.
                File.Copy(sourcePath, destPath, overwrite: true);
                File.SetAttributes(destPath, FileAttributes.Normal);
                File.SetLastWriteTimeUtc(destPath, File.GetLastWriteTimeUtc(sourcePath));
                copied++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                anyCopyFailed = true;
                logger?.LogWarning(ex, "Skipped CopyToVm target '{DestPath}'.", destPath);
            }
        }

        if (!anyCopyFailed)
        {
            try
            {
                string? stampDir = Path.GetDirectoryName(stampPath);
                if (!string.IsNullOrWhiteSpace(stampDir))
                {
                    Directory.CreateDirectory(stampDir);
                }

                File.WriteAllText(stampPath, manifest.DriverHash, s_utf8NoBom);
            }
            catch (IOException)
            {
                // Non-fatal: next boot will simply re-verify targets.
            }
            catch (UnauthorizedAccessException)
            {
                // Non-fatal: next boot will simply re-verify targets.
            }
        }

        return copied;
    }

    private static bool IsStampUpToDate(
        string stampPath,
        string driverHash,
        IReadOnlyList<GpuDriverManifestCopyEntry> entries,
        string system32,
        string sysWow64)
    {
        if (!File.Exists(stampPath))
        {
            return false;
        }

        try
        {
            string recorded = File.ReadAllText(stampPath, s_utf8NoBom).Trim();
            if (!string.Equals(recorded, driverHash, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        catch (IOException)
        {
            return false;
        }

        for (int i = 0; i < entries.Count; i++)
        {
            GpuDriverManifestCopyEntry entry = entries[i];
            if (!GpuDiscovery.IsSafePlainFileName(entry.DestinationFileName)
                || s_protectedCrtFileNames.Contains(entry.DestinationFileName))
            {
                continue;
            }

            string destDir = entry.IsWow64 ? sysWow64 : system32;
            if (Directory.Exists(destDir) && !File.Exists(Path.Combine(destDir, entry.DestinationFileName)))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ShouldCopyFile(string sourcePath, string destPath, bool overwrite)
    {
        if (!File.Exists(destPath) || overwrite)
        {
            return true;
        }

        string ext = Path.GetExtension(destPath);
        if (string.Equals(ext, ".dll", StringComparison.OrdinalIgnoreCase)
            || string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase))
        {
            FileVersionInfo srcVer = FileVersionInfo.GetVersionInfo(sourcePath);
            FileVersionInfo dstVer = FileVersionInfo.GetVersionInfo(destPath);
            int cmp = CompareFileVersion(srcVer, dstVer);
            if (cmp != 0)
            {
                return cmp > 0;
            }
        }

        return File.GetLastWriteTimeUtc(sourcePath) > File.GetLastWriteTimeUtc(destPath);
    }

    private static int CompareFileVersion(FileVersionInfo left, FileVersionInfo right)
    {
        int c = left.FileMajorPart.CompareTo(right.FileMajorPart);
        if (c != 0)
        {
            return c;
        }

        c = left.FileMinorPart.CompareTo(right.FileMinorPart);
        if (c != 0)
        {
            return c;
        }

        c = left.FileBuildPart.CompareTo(right.FileBuildPart);
        if (c != 0)
        {
            return c;
        }

        return left.FilePrivatePart.CompareTo(right.FilePrivatePart);
    }

    private static unsafe (bool AnyPresent, bool AnyReady, uint ErrorDevInst, string Detail) ProbeVrdDevices()
    {
        nint devInfoSet = NativeMethods.SetupDiGetClassDevsW(
            in s_displayClassGuid,
            enumerator: null,
            hwndParent: nint.Zero,
            DigcfPresent);

        if (devInfoSet == nint.Zero || devInfoSet == new nint(-1))
        {
            return (false, false, 0, $"SetupDiGetClassDevsW failed ({Marshal.GetLastPInvokeError()}).");
        }

        try
        {
            bool anyPresent = false;
            bool anyReady = false;
            uint errorDevInst = 0;
            var details = new List<string>();

            var devInfo = new SpDevInfoData { CbSize = (uint)sizeof(SpDevInfoData) };
            for (uint index = 0; NativeMethods.SetupDiEnumDeviceInfo(devInfoSet, index, ref devInfo); index++)
            {
                string? infPath = TryGetDevicePropertyString(devInfoSet, ref devInfo, s_devPropKeyDriverInfPath);
                if (!string.Equals(infPath, "vrd.inf", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                anyPresent = true;
                string name = TryGetDevicePropertyString(devInfoSet, ref devInfo, s_devPropKeyFriendlyName)
                    ?? TryGetDevicePropertyString(devInfoSet, ref devInfo, s_devPropKeyDeviceDesc)
                    ?? "Virtual Render Driver";

                uint cr = NativeMethods.CmGetDevNodeStatus(out uint status, out uint problem, devInfo.DevInst, 0);
                if (cr == CrSuccess && (status & DnStarted) != 0 && problem == 0)
                {
                    anyReady = true;
                    details.Add($"{name}: OK");
                }
                else
                {
                    if (cr == CrSuccess && problem is CmProbDeviceReportedProblem or CmProbFailedStart && errorDevInst == 0)
                    {
                        errorDevInst = devInfo.DevInst;
                    }

                    details.Add(string.Create(
                        CultureInfo.InvariantCulture,
                        $"{name}: status=0x{status:X} problem={problem} cr={cr}"));
                }
            }

            if (!anyPresent)
            {
                return (false, false, 0, "No vrd.inf display adapter detected.");
            }

            return (anyPresent, anyReady, errorDevInst, string.Join("; ", details));
        }
        finally
        {
            _ = NativeMethods.SetupDiDestroyDeviceInfoList(devInfoSet);
        }
    }

    private static unsafe string? TryGetDevicePropertyString(
        nint devInfoSet,
        ref SpDevInfoData devInfo,
        DevPropKey key)
    {
        byte[] buffer = new byte[512];
        fixed (byte* ptr = buffer)
        {
            if (!NativeMethods.SetupDiGetDevicePropertyW(
                    devInfoSet,
                    ref devInfo,
                    in key,
                    out uint propertyType,
                    ptr,
                    (uint)buffer.Length,
                    out uint requiredSize,
                    0u))
            {
                return null;
            }

            if (propertyType != DevPropTypeString || requiredSize < sizeof(char))
            {
                return null;
            }

            int validBytes = (int)Math.Min((uint)buffer.Length, requiredSize);
            ReadOnlySpan<char> chars = MemoryMarshal.Cast<byte, char>(buffer.AsSpan(0, validBytes)).TrimEnd('\0');
            return chars.IsEmpty ? null : new string(chars);
        }
    }

    private static unsafe partial class NativeMethods
    {
        private const string Kernel32Dll = "kernel32.dll";
        private const string SetupApiDll = "setupapi.dll";
        private const string CfgMgr32Dll = "cfgmgr32.dll";

        [LibraryImport(Kernel32Dll, EntryPoint = "GetFileAttributesW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint GetFileAttributesW(string lpFileName);

        [LibraryImport(Kernel32Dll, EntryPoint = "RemoveDirectoryW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool RemoveDirectoryW(string lpPathName);

        [LibraryImport(Kernel32Dll, EntryPoint = "SetVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool SetVolumeMountPointW(string lpszVolumeMountPoint, string lpszVolumeName);

        [LibraryImport(Kernel32Dll, EntryPoint = "DeleteVolumeMountPointW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool DeleteVolumeMountPointW(string lpszVolumeMountPoint);

        [LibraryImport(Kernel32Dll, EntryPoint = "FindFirstVolumeW", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial nint FindFirstVolumeW(char* lpszVolumeName, uint cchBufferLength);

        [LibraryImport(Kernel32Dll, EntryPoint = "FindNextVolumeW", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool FindNextVolumeW(nint hFindVolume, char* lpszVolumeName, uint cchBufferLength);

        [LibraryImport(Kernel32Dll, EntryPoint = "FindVolumeClose", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool FindVolumeClose(nint hFindVolume);

        [LibraryImport(SetupApiDll, EntryPoint = "SetupDiGetClassDevsW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial nint SetupDiGetClassDevsW(
            in Guid classGuid,
            string? enumerator,
            nint hwndParent,
            uint flags);

        [LibraryImport(SetupApiDll, EntryPoint = "SetupDiEnumDeviceInfo", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool SetupDiEnumDeviceInfo(
            nint deviceInfoSet,
            uint memberIndex,
            ref SpDevInfoData deviceInfoData);

        [LibraryImport(SetupApiDll, EntryPoint = "SetupDiGetDevicePropertyW", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool SetupDiGetDevicePropertyW(
            nint deviceInfoSet,
            ref SpDevInfoData deviceInfoData,
            in DevPropKey propertyKey,
            out uint propertyType,
            byte* propertyBuffer,
            uint propertyBufferSize,
            out uint requiredSize,
            uint flags);

        [LibraryImport(SetupApiDll, EntryPoint = "SetupDiDestroyDeviceInfoList", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static partial bool SetupDiDestroyDeviceInfoList(nint deviceInfoSet);

        [LibraryImport(CfgMgr32Dll, EntryPoint = "CM_Get_DevNode_Status")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint CmGetDevNodeStatus(
            out uint status,
            out uint problemNumber,
            uint devInst,
            uint flags);

        [LibraryImport(CfgMgr32Dll, EntryPoint = "CM_Disable_DevNode")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint CmDisableDevNode(uint devInst, uint flags);

        [LibraryImport(CfgMgr32Dll, EntryPoint = "CM_Enable_DevNode")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial uint CmEnableDevNode(uint devInst, uint flags);
    }
}
