using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Storage;

public sealed record StagedTemplateGuestEnvironment(
    GuestEnvironmentLayout Layout,
    string GuestUsername,
    string ProtectedPasswordBase64);

public sealed partial class BaseImageBuilder
{
    private sealed class MountedIso : IDisposable
    {
        private readonly SafeVirtualDiskHandle _handle;
        private bool _disposed;

        public MountedIso(SafeVirtualDiskHandle handle, string volumeRoot)
        {
            _handle = handle;
            VolumeRoot = volumeRoot;
        }

        public string VolumeRoot { get; }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            DetachAndDispose(_handle);
        }
    }

    private sealed record WimImageMetadata(
        IsoEditionInfo Edition,
        string? EditionId,
        string Architecture,
        string Language);

    public const ulong DefaultBaseImageVirtualSizeBytes = 64UL * 1024 * 1024 * 1024;

    private const int DefaultGuestPasswordLength = 24;
    private const int VolumeMountPollMaxAttempts = 150;
    private const int VolumeMountPollDelayMs = 100;
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;
    private const int ErrorNotAReparsePoint = 4390;
    private const string DefaultGuestLanguage = "en-US";
    private const string EfiSystemPartitionGuid = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
    private const string EfiSystemPartitionGptAttributes = "0x8000000000000000";

    private const string UppercasePasswordChars = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string LowercasePasswordChars = "abcdefghijkmnopqrstuvwxyz";
    private const string DigitPasswordChars = "23456789";
    private const string SymbolPasswordChars = "!@#*-_+?=";
    private const string AllPasswordChars =
        UppercasePasswordChars + LowercasePasswordChars + DigitPasswordChars + SymbolPasswordChars;

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private static readonly string[] s_excludedEditionIdPrefixes =
    [
        "Core",
        "Cloud",
        "Starter",
        "Home",
    ];

    private static readonly string[] s_supportedEditionIdPrefixes =
    [
        "Professional",
        "Enterprise",
        "Education",
        "IoTEnterprise",
        "Server",
    ];

    private static readonly string[] s_supportedNameTokens =
    [
        "Pro",
        "Enterprise",
        "Education",
        "Workstation",
        "专业",
        "企业",
        "教育",
    ];

    private static readonly string[] s_excludedNameTokens =
    [
        "Home",
        "家庭",
        "Core",
    ];

    private readonly VhdxManager _vhdxManager;
    private readonly IDiagnosticSink? _diagnosticSink;

    public BaseImageBuilder()
        : this(new VhdxManager())
    {
    }

    public BaseImageBuilder(VhdxManager vhdxManager, IDiagnosticSink? diagnosticSink = null)
    {
        ArgumentNullException.ThrowIfNull(vhdxManager);
        _vhdxManager = vhdxManager;
        _diagnosticSink = diagnosticSink;
    }

    public async Task<IReadOnlyList<IsoEditionInfo>> InspectIsoEditionsAsync(
        string isoPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(isoPath);

        string fullIsoPath = Path.GetFullPath(isoPath);
        if (!File.Exists(fullIsoPath))
        {
            throw new FileNotFoundException(
                SandvisorLocalizer.Format("ServiceErr.IsoNotFound", fullIsoPath),
                fullIsoPath);
        }

        using MountedIso mountedIso = await MountIsoAsync(fullIsoPath, cancellationToken).ConfigureAwait(false);
        string installImagePath = FindInstallImagePath(mountedIso.VolumeRoot);
        IReadOnlyList<WimImageMetadata> images = await InspectInstallImageAsync(
            installImagePath,
            cancellationToken).ConfigureAwait(false);

        List<IsoEditionInfo> editions = new(images.Count);
        for (int i = 0; i < images.Count; i++)
        {
            editions.Add(images[i].Edition);
        }

        return editions;
    }

    public async Task<BaseImageRecord> BuildBaseImageAsync(
        BuildBaseImageRequest request,
        string outputVhdxPath,
        string workDir,
        IProgress<BuildProgressInfo>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.IsoPath, nameof(request));
        ArgumentException.ThrowIfNullOrWhiteSpace(request.Name, nameof(request));
        ArgumentOutOfRangeException.ThrowIfLessThan(request.ImageIndex, 1, nameof(request));
        ArgumentException.ThrowIfNullOrWhiteSpace(outputVhdxPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(workDir);

        string fullIsoPath = Path.GetFullPath(request.IsoPath);
        string fullOutputVhdxPath = Path.GetFullPath(outputVhdxPath);
        string fullWorkDir = Path.GetFullPath(workDir);

        if (!File.Exists(fullIsoPath))
        {
            throw new FileNotFoundException(
                SandvisorLocalizer.Format("ServiceErr.IsoNotFound", fullIsoPath),
                fullIsoPath);
        }

        if (File.Exists(fullOutputVhdxPath))
        {
            throw new IOException($"Output VHDX path '{fullOutputVhdxPath}' already exists.");
        }

        Directory.CreateDirectory(fullWorkDir);
        string? outputDir = Path.GetDirectoryName(fullOutputVhdxPath);
        if (!string.IsNullOrEmpty(outputDir))
        {
            Directory.CreateDirectory(outputDir);
        }

        string operationId = Guid.NewGuid().ToString("N");
        string partitionScriptPath = Path.Combine(fullWorkDir, $"diskpart-partition-{operationId}.txt");
        string finalizeEspScriptPath = Path.Combine(fullWorkDir, $"diskpart-esp-{operationId}.txt");
        string mountRootDir = Path.Combine(Path.GetTempPath(), $"sandvisor-mnt-{operationId}");
        string efiMountDir = Path.Combine(mountRootDir, "efi");
        string windowsMountDir = Path.Combine(mountRootDir, "win");

        MountedIso? mountedIso = null;
        HostVhdxAttachGate.Lease? vhdxAttachLease = null;
        SafeVirtualDiskHandle? vhdxHandle = null;
        bool vhdxAttached = false;
        bool mountPointsAssigned = false;
        bool buildSucceeded = false;
        List<BuildStepProgress> completedSteps = [];

        void ReportProgress(
            string stageKey,
            int percent,
            IReadOnlyList<string>? stageArgs = null,
            bool isCompleted = false,
            string? error = null)
        {
            string stage = SandvisorLocalizer.FormatOrFallback(stageKey, stageArgs, stageKey);
            progress?.Report(new BuildProgressInfo(
                OperationId: operationId,
                Stage: stage,
                PercentComplete: percent,
                IsCompleted: isCompleted,
                ErrorMessage: error,
                StageKey: stageKey,
                StageArgs: stageArgs,
                CompletedSteps: [.. completedSteps]));
        }

        try
        {
            // Step 1: Mount ISO without assigning a drive letter and validate that the selected edition supports RAIL.
            ReportProgress("BuildStep.MountIso", 5);
            mountedIso = await MountIsoAsync(fullIsoPath, cancellationToken).ConfigureAwait(false);
            string installImagePath = FindInstallImagePath(mountedIso.VolumeRoot);

            WimImageMetadata selectedImage = await InspectSingleInstallImageAsync(
                installImagePath,
                request.ImageIndex,
                cancellationToken).ConfigureAwait(false);

            if (!selectedImage.Edition.IsSupportedForRail)
            {
                throw new NotSupportedException(
                    SandvisorLocalizer.Format("ServiceErr.IsoEditionUnsupported", selectedImage.Edition.ImageName));
            }

            // Step 2: Create 64 GiB dynamic VHDX, attach with NO_DRIVE_LETTER, and mount partitions to temp NTFS directories.
            ReportProgress("BuildStep.MountIso", 12);
            _vhdxManager.CreateDynamicBaseVhdx(fullOutputVhdxPath, DefaultBaseImageVirtualSizeBytes);

            Directory.CreateDirectory(efiMountDir);
            Directory.CreateDirectory(windowsMountDir);

            vhdxAttachLease = await HostVhdxAttachGate.AcquireAsync(cancellationToken).ConfigureAwait(false);
            vhdxHandle = VirtDisk.OpenVhdx(
                fullOutputVhdxPath,
                readOnly: false,
                getInfoOnly: false,
                VirtDisk.OPEN_VIRTUAL_DISK_FLAG.OPEN_VIRTUAL_DISK_FLAG_NONE);

            VirtDisk.Attach(
                vhdxHandle,
                VirtDisk.ATTACH_VIRTUAL_DISK_FLAG.ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
                fullOutputVhdxPath);
            vhdxAttached = true;

            string vhdxPhysicalPath = VirtDisk.GetPhysicalPath(vhdxHandle, fullOutputVhdxPath);
            int diskNumber = ParsePhysicalDriveNumber(vhdxPhysicalPath);

            mountPointsAssigned = true;
            int efiPartitionNumber = await PartitionVhdxWithDiskpartAsync(
                diskNumber,
                efiMountDir,
                windowsMountDir,
                partitionScriptPath,
                cancellationToken).ConfigureAwait(false);

            await WaitForVolumesReadyAsync(efiMountDir, windowsMountDir, cancellationToken).ConfigureAwait(false);

            completedSteps.Add(new BuildStepProgress(
                StepKey: "BuildStep.MountIsoDone",
                Label: SandvisorLocalizer.Get("BuildStep.MountIsoDone")));

            // Step 3: Apply Windows image via DISM with live progress reporting.
            ReportProgress("BuildStep.ApplyImage", 20, [selectedImage.Edition.ImageName, "0"]);
            await ApplyWindowsImageAsync(
                installImagePath,
                selectedImage.Edition.ImageIndex,
                windowsMountDir,
                percent =>
                {
                    int mapped = 20 + (int)Math.Round(percent * 0.62, MidpointRounding.AwayFromZero);
                    string formattedPercent = percent.ToString("F0", CultureInfo.InvariantCulture);
                    ReportProgress(
                        "BuildStep.ApplyImage",
                        Math.Clamp(mapped, 20, 82),
                        [selectedImage.Edition.ImageName, formattedPercent]);
                },
                cancellationToken).ConfigureAwait(false);

            completedSteps.Add(new BuildStepProgress(
                StepKey: "BuildStep.ApplyImageDone",
                Label: SandvisorLocalizer.Format("BuildStep.ApplyImageDone", selectedImage.Edition.ImageName),
                Args: [selectedImage.Edition.ImageName]));

            // Step 4: Install UEFI Class 3 boot files and build offline BCD system store directly via bcdedit.exe
            // (avoids the Windows 11 25H2/26H1 bcdboot.exe 0xC0000035 BCD00000000 hive-name collision bug).
            // Base images remain pure Windows OS disks (zero Unattend.xml, zero GuestAgent, zero VPN, zero WinFsp);
            // all guest-side provisioning and cryptographic randomization happens at the Software Template layer.
            ReportProgress("BuildStep.ConfigureBoot", 86);
            string windowsDirectory = Path.Combine(windowsMountDir, "Windows");
            await InstallUefiBootFilesAsync(
                windowsDirectory,
                efiMountDir,
                selectedImage.Architecture,
                selectedImage.Language,
                cancellationToken).ConfigureAwait(false);

            // Step 5: Remove NTFS mount points, convert EFI partition to official ESP GUID, and detach virtual disks.
            ReportProgress("BuildStep.ConfigureBoot", 94);
            RemoveVolumeMountPoint(efiMountDir);
            RemoveVolumeMountPoint(windowsMountDir);
            mountPointsAssigned = false;

            await FinalizeEfiSystemPartitionAsync(
                diskNumber,
                efiPartitionNumber,
                finalizeEspScriptPath,
                cancellationToken).ConfigureAwait(false);

            VirtDisk.Detach(vhdxHandle, fullOutputVhdxPath);
            vhdxAttached = false;
            vhdxHandle.Dispose();
            vhdxHandle = null;
            vhdxAttachLease.Dispose();
            vhdxAttachLease = null;

            mountedIso.Dispose();
            mountedIso = null;

            (ulong virtualSize, _) = _vhdxManager.GetDiskSizeInfo(fullOutputVhdxPath);
            long fileSizeBytes = new FileInfo(fullOutputVhdxPath).Length;

            var record = new BaseImageRecord(
                Id: $"base-{operationId[..12]}",
                Name: request.Name.Trim(),
                EditionName: selectedImage.Edition.ImageName,
                VhdxPath: fullOutputVhdxPath,
                VirtualSizeBytes: unchecked((long)virtualSize),
                FileSizeBytes: fileSizeBytes,
                GuestUsername: string.Empty,
                ProtectedPasswordBase64: string.Empty,
                CreatedAtUtc: DateTimeOffset.UtcNow,
                GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion,
                Architecture: selectedImage.Architecture,
                ImageLanguage: selectedImage.Language);

            buildSucceeded = true;
            completedSteps.Add(new BuildStepProgress(
                StepKey: "BuildStep.ConfigureBootDone",
                Label: SandvisorLocalizer.Get("BuildStep.ConfigureBootDone")));
            ReportProgress("BuildStep.ConfigureBootDone", 100, isCompleted: true);
            return record;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            string failureKey = ex is OperationCanceledException ? "BuildStep.Canceled" : "BuildStep.Failed";
            ReportProgress(failureKey, 100, isCompleted: true, error: ex.Message);
            throw;
        }
        finally
        {
            if (mountPointsAssigned)
            {
                TryDeleteVolumeMountPointBestEffort(efiMountDir);
                TryDeleteVolumeMountPointBestEffort(windowsMountDir);
            }

            if (vhdxHandle is not null)
            {
                if (vhdxAttached)
                {
                    DetachAndDispose(vhdxHandle);
                }
                else
                {
                    vhdxHandle.Dispose();
                }
            }

            vhdxAttachLease?.Dispose();
            mountedIso?.Dispose();
            TryDeleteMountDirectoryBestEffort(mountRootDir, efiMountDir, windowsMountDir);
            TryDeleteFileBestEffort(partitionScriptPath);
            TryDeleteFileBestEffort(finalizeEspScriptPath);

            if (!buildSucceeded)
            {
                TryDeleteIncompleteVhdxBestEffort(fullOutputVhdxPath);
            }
        }
    }

    public async Task<StagedTemplateGuestEnvironment> StageTemplateGuestEnvironmentAsync(
        string templateVhdxPath,
        string guestAgentBinaryPath,
        string? winFspMsiPath,
        string? processorArchitecture = null,
        string? imageLanguage = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(templateVhdxPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestAgentBinaryPath);

        string fullTemplateVhdxPath = Path.GetFullPath(templateVhdxPath);
        if (!File.Exists(fullTemplateVhdxPath))
        {
            throw new FileNotFoundException(
                $"Template VHDX '{fullTemplateVhdxPath}' does not exist.",
                fullTemplateVhdxPath);
        }

        if (!File.Exists(guestAgentBinaryPath))
        {
            throw new FileNotFoundException(
                $"Required GuestAgent binary '{guestAgentBinaryPath}' does not exist.",
                guestAgentBinaryPath);
        }

        if (!string.IsNullOrWhiteSpace(winFspMsiPath) && !File.Exists(winFspMsiPath))
        {
            throw new FileNotFoundException(
                $"WinFsp installer '{winFspMsiPath}' does not exist.",
                winFspMsiPath);
        }

        using ReadOnlyVhdxVolumeMount volumeMount = await ReadOnlyVhdxVolumeMount
            .AttachReadWriteAsync(fullTemplateVhdxPath, cancellationToken)
            .ConfigureAwait(false);

        return await StageTemplateGuestEnvironmentToRootAsync(
            volumeMount.VolumeRootPath,
            guestAgentBinaryPath,
            winFspMsiPath,
            processorArchitecture,
            imageLanguage,
            cancellationToken).ConfigureAwait(false);
    }

    internal static async Task<StagedTemplateGuestEnvironment> StageTemplateGuestEnvironmentToRootAsync(
        string windowsRoot,
        string guestAgentBinaryPath,
        string? winFspMsiPath,
        string? processorArchitecture = null,
        string? imageLanguage = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(windowsRoot);

        string effectiveArchitecture = string.IsNullOrWhiteSpace(processorArchitecture)
            ? "amd64"
            : processorArchitecture.Trim();
        string effectiveLanguage = string.IsNullOrWhiteSpace(imageLanguage)
            ? DefaultGuestLanguage
            : imageLanguage.Trim();

        GuestEnvironmentLayout guestLayout = GuestEnvironmentLayoutGenerator.Generate();
        string provisionToken = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(5));
        string provisionScriptGuestPath = $@"C:\Windows\Temp\prov_{provisionToken}.cmd";
        string guestUsername = SandvisorConstants.DefaultGuestUsername;
        string guestPassword = GenerateStrongGuestPassword();

        string unattendXml = BuildUnattendXml(
            effectiveArchitecture,
            effectiveLanguage,
            guestUsername,
            guestPassword,
            guestLayout.GuestComputerName,
            provisionScriptGuestPath);

        string pantherDirectory = Path.Combine(windowsRoot, "Windows", "Panther");
        Directory.CreateDirectory(pantherDirectory);
        await File.WriteAllTextAsync(
            Path.Combine(pantherDirectory, "Unattend.xml"),
            unattendXml,
            s_utf8NoBom,
            cancellationToken).ConfigureAwait(false);

        await StageGuestBinariesAndSetupScriptAsync(
            windowsRoot,
            guestAgentBinaryPath,
            winFspMsiPath,
            guestLayout,
            provisionScriptGuestPath,
            cancellationToken).ConfigureAwait(false);

        string protectedPasswordBase64 = ProtectPassword(guestPassword);
        return new StagedTemplateGuestEnvironment(guestLayout, guestUsername, protectedPasswordBase64);
    }

    public static bool IsEditionSupportedForRail(string? editionId, string editionName)
    {
        if (!string.IsNullOrWhiteSpace(editionId))
        {
            string trimmedId = editionId.Trim();

            for (int i = 0; i < s_excludedEditionIdPrefixes.Length; i++)
            {
                if (trimmedId.StartsWith(s_excludedEditionIdPrefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            for (int i = 0; i < s_supportedEditionIdPrefixes.Length; i++)
            {
                if (trimmedId.StartsWith(s_supportedEditionIdPrefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(editionName))
        {
            return false;
        }

        for (int i = 0; i < s_supportedNameTokens.Length; i++)
        {
            if (editionName.Contains(s_supportedNameTokens[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        for (int i = 0; i < s_excludedNameTokens.Length; i++)
        {
            if (editionName.Contains(s_excludedNameTokens[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return false;
    }

    public static string ProtectPassword(string plainTextPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(plainTextPassword);
        return DpapiProtector.ProtectString(plainTextPassword, localMachineScope: true);
    }

    public static string UnprotectPassword(string protectedPasswordBase64)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(protectedPasswordBase64);
        return DpapiProtector.UnprotectString(protectedPasswordBase64);
    }

    public static string ResolveGuestUsername(
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null)
    {
        if (!string.IsNullOrWhiteSpace(template?.GuestUsername))
        {
            return template.GuestUsername.Trim();
        }

        if (!string.IsNullOrWhiteSpace(baseImage?.GuestUsername))
        {
            return baseImage.GuestUsername.Trim();
        }

        return SandvisorConstants.DefaultGuestUsername;
    }

    public static string ResolveProtectedPasswordBase64(
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null)
    {
        if (!string.IsNullOrWhiteSpace(template?.ProtectedPasswordBase64))
        {
            return template.ProtectedPasswordBase64.Trim();
        }

        if (!string.IsNullOrWhiteSpace(baseImage?.ProtectedPasswordBase64))
        {
            return baseImage.ProtectedPasswordBase64.Trim();
        }

        return string.Empty;
    }

    public static string ResolveGuestAgentExecutablePath(
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null)
    {
        if (!string.IsNullOrWhiteSpace(template?.GuestAgentExecutablePath))
        {
            return template.GuestAgentExecutablePath.Trim();
        }

        if (!string.IsNullOrWhiteSpace(baseImage?.GuestAgentExecutablePath))
        {
            return baseImage.GuestAgentExecutablePath.Trim();
        }

        return SandvisorConstants.GuestAgentInstalledPath;
    }

    public static string ResolveGuestAgentServiceName(
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null)
    {
        if (!string.IsNullOrWhiteSpace(template?.GuestAgentServiceName))
        {
            return template.GuestAgentServiceName.Trim();
        }

        if (!string.IsNullOrWhiteSpace(baseImage?.GuestAgentServiceName))
        {
            return baseImage.GuestAgentServiceName.Trim();
        }

        return SandvisorConstants.GuestAgentServiceName;
    }

    public static string ResolveGuestRailTrackerPipeName(
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null)
    {
        if (!string.IsNullOrWhiteSpace(template?.GuestRailTrackerPipeName))
        {
            return template.GuestRailTrackerPipeName.Trim();
        }

        if (!string.IsNullOrWhiteSpace(baseImage?.GuestRailTrackerPipeName))
        {
            return baseImage.GuestRailTrackerPipeName.Trim();
        }

        return SandvisorConstants.GuestRailTrackerPipeName;
    }

    public static string ResolveGuestVpnDirectory(
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null)
    {
        if (!string.IsNullOrWhiteSpace(template?.GuestVpnDirectory))
        {
            return template.GuestVpnDirectory.Trim();
        }

        if (!string.IsNullOrWhiteSpace(template?.GuestVpnTunnelExecutablePath))
        {
            string? parent = Path.GetDirectoryName(template.GuestVpnTunnelExecutablePath.Trim());
            if (!string.IsNullOrWhiteSpace(parent))
            {
                return parent;
            }
        }

        if (!string.IsNullOrWhiteSpace(baseImage?.GuestVpnDirectory))
        {
            return baseImage.GuestVpnDirectory.Trim();
        }

        if (!string.IsNullOrWhiteSpace(baseImage?.GuestVpnTunnelExecutablePath))
        {
            string? parent = Path.GetDirectoryName(baseImage.GuestVpnTunnelExecutablePath.Trim());
            if (!string.IsNullOrWhiteSpace(parent))
            {
                return parent;
            }
        }

        string agentPath = ResolveGuestAgentExecutablePath(template, baseImage);
        return Path.GetDirectoryName(agentPath) ?? @"C:\ProgramData\NetRuntime";
    }

    public static string ResolveGuestVpnTunnelExecutablePath(
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null)
    {
        if (!string.IsNullOrWhiteSpace(template?.GuestVpnTunnelExecutablePath))
        {
            return template.GuestVpnTunnelExecutablePath.Trim();
        }

        if (!string.IsNullOrWhiteSpace(baseImage?.GuestVpnTunnelExecutablePath))
        {
            return baseImage.GuestVpnTunnelExecutablePath.Trim();
        }

        return Path.Combine(ResolveGuestVpnDirectory(template, baseImage), SandvisorConstants.HevSocks5TunnelFileName);
    }

    public static string ResolveGuestVpnAdapterName(
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null)
    {
        if (!string.IsNullOrWhiteSpace(template?.GuestVpnAdapterName))
        {
            return template.GuestVpnAdapterName.Trim();
        }

        if (!string.IsNullOrWhiteSpace(baseImage?.GuestVpnAdapterName))
        {
            return baseImage.GuestVpnAdapterName.Trim();
        }

        return SandvisorConstants.GuestVpnAdapterName;
    }

    [GeneratedRegex(@"^Index\s*:\s*(\d+)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WimIndexRegex();

    [GeneratedRegex(@"^Name\s*:\s*(.+?)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WimNameRegex();

    [GeneratedRegex(@"^Size\s*:\s*([\d,.\s]+)\s*bytes\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WimSizeRegex();

    [GeneratedRegex(@"^Edition\s*:\s*(.+?)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WimEditionRegex();

    [GeneratedRegex(@"^Architecture\s*:\s*(.+?)\s*$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WimArchitectureRegex();

    [GeneratedRegex(@"^Languages\s*:\s*(.*)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WimLanguagesRegex();

    [GeneratedRegex(@"^([a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})+)(?:\s*\((Default)\))?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WimLanguageTagRegex();

    [GeneratedRegex(@"^\s*(?:\*\s+)?\S+\s+(\d+)\s+.+?\s+(\d+)\s*([A-Za-z\p{L}]+)\s+\d+\s*[A-Za-z\p{L}]+\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex DiskpartPartitionRowRegex();

    [GeneratedRegex(@"PhysicalDrive(\d+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex PhysicalDriveRegex();

    [GeneratedRegex(@"(\d{1,3}(?:\.\d+)?)\s*%", RegexOptions.CultureInvariant)]
    private static partial Regex DismProgressRegex();

    private static async Task<MountedIso> MountIsoAsync(
        string fullIsoPath,
        CancellationToken cancellationToken)
    {
        SafeVirtualDiskHandle handle = VirtDisk.OpenIso(fullIsoPath);
        bool attached = false;

        try
        {
            VirtDisk.Attach(
                handle,
                VirtDisk.ATTACH_VIRTUAL_DISK_FLAG.ATTACH_VIRTUAL_DISK_FLAG_READ_ONLY
                    | VirtDisk.ATTACH_VIRTUAL_DISK_FLAG.ATTACH_VIRTUAL_DISK_FLAG_NO_DRIVE_LETTER,
                fullIsoPath);
            attached = true;

            string physicalPath = VirtDisk.GetPhysicalPath(handle, fullIsoPath);
            string deviceName = physicalPath.StartsWith(@"\\.\", StringComparison.Ordinal)
                ? physicalPath[4..]
                : physicalPath;

            string? targetNtDevice = QueryDosDevicePath(deviceName);
            if (string.IsNullOrEmpty(targetNtDevice))
            {
                throw new InvalidOperationException(
                    $"Unable to resolve NT device path for mounted ISO '{fullIsoPath}' ({physicalPath}).");
            }

            string volumeRoot = await WaitForVolumeGuidPathForNtDeviceAsync(
                targetNtDevice,
                fullIsoPath,
                cancellationToken).ConfigureAwait(false);

            return new MountedIso(handle, volumeRoot);
        }
        catch
        {
            if (attached)
            {
                DetachAndDispose(handle);
            }
            else
            {
                handle.Dispose();
            }

            throw;
        }
    }

    private static async Task<string> WaitForVolumeGuidPathForNtDeviceAsync(
        string targetNtDevice,
        string isoPath,
        CancellationToken cancellationToken)
    {
        for (int attempt = 0; attempt < VolumeMountPollMaxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string? volumeGuidPath = FindVolumeGuidPathForNtDevice(targetNtDevice);
            if (!string.IsNullOrEmpty(volumeGuidPath) && Directory.Exists(volumeGuidPath))
            {
                return volumeGuidPath;
            }

            await Task.Delay(VolumeMountPollDelayMs, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            $"Timed out waiting for Windows volume GUID path for mounted ISO '{isoPath}' ({targetNtDevice}).");
    }

    private static unsafe string? FindVolumeGuidPathForNtDevice(string targetNtDevice)
    {
        char[] volumeBuffer = new char[256];

        fixed (char* bufferPtr = volumeBuffer)
        {
            using SafeFindVolumeHandle findHandle = VirtDisk.FindFirstVolume(bufferPtr, (uint)volumeBuffer.Length);
            if (findHandle.IsInvalid)
            {
                return null;
            }

            while (true)
            {
                int nullIndex = Array.IndexOf(volumeBuffer, '\0');
                int length = nullIndex >= 0 ? nullIndex : volumeBuffer.Length;
                if (length > 0)
                {
                    string volumeGuidPath = new(volumeBuffer, 0, length);
                    string volumeDeviceName = ToVolumeDosDeviceName(volumeGuidPath);
                    if (volumeDeviceName.Length > 0)
                    {
                        string? ntPath = QueryDosDevicePath(volumeDeviceName);
                        if (string.Equals(ntPath, targetNtDevice, StringComparison.OrdinalIgnoreCase))
                        {
                            return volumeGuidPath;
                        }
                    }
                }

                Array.Clear(volumeBuffer);
                if (VirtDisk.FindNextVolume(findHandle, bufferPtr, (uint)volumeBuffer.Length) == 0)
                {
                    break;
                }
            }
        }

        return null;
    }

    private static string ToVolumeDosDeviceName(string volumeGuidPath)
    {
        ReadOnlySpan<char> span = volumeGuidPath.AsSpan();
        if (span.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            span = span[4..];
        }

        span = span.TrimEnd('\\');
        return span.Length > 0 ? new string(span) : string.Empty;
    }

    private static unsafe string? QueryDosDevicePath(string dosDeviceName)
    {
        char[] buffer = new char[1024];

        fixed (char* bufferPtr = buffer)
        {
            uint charsWritten = VirtDisk.QueryDosDevice(dosDeviceName, bufferPtr, (uint)buffer.Length);
            if (charsWritten == 0)
            {
                return null;
            }
        }

        int nullIndex = Array.IndexOf(buffer, '\0');
        int length = nullIndex >= 0 ? nullIndex : buffer.Length;
        return length == 0 ? null : new string(buffer, 0, length);
    }

    private static string FindInstallImagePath(string isoRoot)
    {
        string wimPath = Path.Combine(isoRoot, "sources", "install.wim");
        if (File.Exists(wimPath))
        {
            return wimPath;
        }

        string esdPath = Path.Combine(isoRoot, "sources", "install.esd");
        if (File.Exists(esdPath))
        {
            return esdPath;
        }

        throw new FileNotFoundException(
            $"The mounted ISO at '{isoRoot}' does not contain 'sources\\install.wim' or 'sources\\install.esd'.",
            wimPath);
    }

    private static async Task<WimImageMetadata> InspectSingleInstallImageAsync(
        string installImagePath,
        int imageIndex,
        CancellationToken cancellationToken)
    {
        string indexDetailsOutput = await RunSystemToolAsync(
            "dism.exe",
            [
                "/English",
                "/Get-WimInfo",
                $"/WimFile:{installImagePath}",
                $"/Index:{imageIndex.ToString(CultureInfo.InvariantCulture)}",
            ],
            cancellationToken).ConfigureAwait(false);

        List<(int Index, string Name, long SizeBytes)> summaryEntries = ParseWimSummary(indexDetailsOutput);
        if (summaryEntries.Count == 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(imageIndex),
                imageIndex,
                $"Image index {imageIndex} was not found in '{installImagePath}'.");
        }

        (int index, string name, long sizeBytes) = summaryEntries[0];
        (string? editionId, string architecture, string language) = ParseWimIndexDetails(indexDetailsOutput);
        bool isSupportedForRail = IsEditionSupportedForRail(editionId, name);

        return new WimImageMetadata(
            new IsoEditionInfo(index, name, sizeBytes, isSupportedForRail),
            editionId,
            architecture,
            language);
    }

    private static async Task<IReadOnlyList<WimImageMetadata>> InspectInstallImageAsync(
        string installImagePath,
        CancellationToken cancellationToken)
    {
        string summaryOutput = await RunSystemToolAsync(
            "dism.exe",
            ["/English", "/Get-WimInfo", $"/WimFile:{installImagePath}"],
            cancellationToken).ConfigureAwait(false);

        List<(int Index, string Name, long SizeBytes)> summaryEntries = ParseWimSummary(summaryOutput);
        if (summaryEntries.Count == 0)
        {
            throw new InvalidDataException(
                $"No Windows images were detected in '{installImagePath}'.");
        }

        List<WimImageMetadata> results = new(summaryEntries.Count);
        for (int i = 0; i < summaryEntries.Count; i++)
        {
            (int index, string name, long sizeBytes) = summaryEntries[i];
            string indexDetailsOutput = await RunSystemToolAsync(
                "dism.exe",
                [
                    "/English",
                    "/Get-WimInfo",
                    $"/WimFile:{installImagePath}",
                    $"/Index:{index.ToString(CultureInfo.InvariantCulture)}",
                ],
                cancellationToken).ConfigureAwait(false);

            (string? editionId, string architecture, string language) = ParseWimIndexDetails(indexDetailsOutput);
            bool isSupportedForRail = IsEditionSupportedForRail(editionId, name);

            results.Add(new WimImageMetadata(
                new IsoEditionInfo(index, name, sizeBytes, isSupportedForRail),
                editionId,
                architecture,
                language));
        }

        return results;
    }

    private static List<(int Index, string Name, long SizeBytes)> ParseWimSummary(string dismOutput)
    {
        List<(int Index, string Name, long SizeBytes)> entries = [];

        int? currentIndex = null;
        string? currentName = null;
        long currentSize = 0;

        void FlushCurrent()
        {
            if (currentIndex.HasValue && !string.IsNullOrWhiteSpace(currentName))
            {
                entries.Add((currentIndex.Value, currentName, currentSize));
            }
        }

        using var reader = new StringReader(dismOutput);
        while (reader.ReadLine() is string rawLine)
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            Match indexMatch = WimIndexRegex().Match(line);
            if (indexMatch.Success
                && int.TryParse(indexMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedIndex))
            {
                FlushCurrent();
                currentIndex = parsedIndex;
                currentName = null;
                currentSize = 0;
                continue;
            }

            Match nameMatch = WimNameRegex().Match(line);
            if (nameMatch.Success)
            {
                currentName = nameMatch.Groups[1].Value.Trim();
                continue;
            }

            Match sizeMatch = WimSizeRegex().Match(line);
            if (sizeMatch.Success)
            {
                string digitsOnly = ExtractAsciiDigits(sizeMatch.Groups[1].Value);
                if (long.TryParse(digitsOnly, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedSize))
                {
                    currentSize = parsedSize;
                }
            }
        }

        FlushCurrent();
        return entries;
    }

    private static (string? EditionId, string Architecture, string Language) ParseWimIndexDetails(string dismOutput)
    {
        string? editionId = null;
        string architecture = "amd64";
        string? defaultLanguage = null;
        string? firstLanguage = null;
        bool inLanguagesSection = false;

        void ConsiderLanguageLine(string candidate)
        {
            string trimmed = candidate.Trim();
            if (trimmed.Length == 0)
            {
                return;
            }

            Match langMatch = WimLanguageTagRegex().Match(trimmed);
            if (!langMatch.Success)
            {
                return;
            }

            string tag = langMatch.Groups[1].Value;
            if (langMatch.Groups[2].Success)
            {
                defaultLanguage ??= tag;
            }
            else
            {
                firstLanguage ??= tag;
            }
        }

        using var reader = new StringReader(dismOutput);
        while (reader.ReadLine() is string rawLine)
        {
            string line = rawLine.Trim();
            if (line.Length == 0)
            {
                inLanguagesSection = false;
                continue;
            }

            if (inLanguagesSection)
            {
                if (!line.Contains(':', StringComparison.Ordinal))
                {
                    ConsiderLanguageLine(line);
                    continue;
                }

                inLanguagesSection = false;
            }

            Match editionMatch = WimEditionRegex().Match(line);
            if (editionMatch.Success)
            {
                editionId = editionMatch.Groups[1].Value.Trim();
                continue;
            }

            Match archMatch = WimArchitectureRegex().Match(line);
            if (archMatch.Success)
            {
                string rawArch = archMatch.Groups[1].Value.Trim();
                architecture = rawArch.Equals("arm64", StringComparison.OrdinalIgnoreCase) ? "arm64" : "amd64";
                continue;
            }

            Match languagesMatch = WimLanguagesRegex().Match(line);
            if (languagesMatch.Success)
            {
                inLanguagesSection = true;
                ConsiderLanguageLine(languagesMatch.Groups[1].Value);
            }
        }

        string resolvedLanguage = defaultLanguage ?? firstLanguage ?? DefaultGuestLanguage;
        return (editionId, architecture, resolvedLanguage);
    }

    private static string ExtractAsciiDigits(string text)
    {
        var builder = new StringBuilder(text.Length);
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c is >= '0' and <= '9')
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }

    private static int ParsePhysicalDriveNumber(string physicalPath)
    {
        Match match = PhysicalDriveRegex().Match(physicalPath);
        if (!match.Success
            || !int.TryParse(match.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int diskNumber))
        {
            throw new InvalidOperationException(
                $"Unexpected physical disk path '{physicalPath}' returned by GetVirtualDiskPhysicalPath.");
        }

        return diskNumber;
    }

    private static async Task<int> PartitionVhdxWithDiskpartAsync(
        int diskNumber,
        string efiMountDir,
        string windowsMountDir,
        string scriptPath,
        CancellationToken cancellationToken)
    {
        string diskIndex = diskNumber.ToString(CultureInfo.InvariantCulture);
        string normalizedEfiMount = Path.TrimEndingDirectorySeparator(efiMountDir);
        string normalizedWindowsMount = Path.TrimEndingDirectorySeparator(windowsMountDir);

        // Windows 11 diskpart `convert gpt` automatically creates Partition 1 as a 16 MB MSR
        // and refuses `assign mount=` on an `efi` partition type. Create the 260 MB FAT32 System
        // partition as `primary` so it mounts cleanly to an NTFS directory with zero drive letters,
        // then convert it to the official ESP GUID after staging boot files and removing mount points.
        string scriptContent = string.Join(
            "\r\n",
            $"select disk {diskIndex}",
            "online disk noerr",
            "attributes disk clear readonly noerr",
            "clean",
            "convert gpt",
            "create partition primary size=260",
            "format quick fs=fat32 label=\"System\"",
            $"assign mount=\"{normalizedEfiMount}\"",
            "create partition primary",
            "format quick fs=ntfs label=\"Windows\"",
            $"assign mount=\"{normalizedWindowsMount}\"",
            "list partition",
            "exit",
            string.Empty);

        await File.WriteAllTextAsync(scriptPath, scriptContent, s_utf8NoBom, cancellationToken)
            .ConfigureAwait(false);

        string output = await RunSystemToolAsync("diskpart.exe", ["/s", scriptPath], cancellationToken)
            .ConfigureAwait(false);

        return ParseEfiPartitionNumber(output);
    }

    internal static int ParseEfiPartitionNumber(string diskpartOutput)
    {
        List<(int PartitionNumber, int SizeValue, string SizeUnit)> rows = [];
        bool pastTableSeparator = false;

        using var reader = new StringReader(diskpartOutput);
        while (reader.ReadLine() is string rawLine)
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            if (trimmed.StartsWith("---", StringComparison.Ordinal))
            {
                pastTableSeparator = true;
                rows.Clear();
                continue;
            }

            if (!pastTableSeparator)
            {
                continue;
            }

            Match rowMatch = DiskpartPartitionRowRegex().Match(rawLine);
            if (rowMatch.Success
                && int.TryParse(rowMatch.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int partNum)
                && int.TryParse(rowMatch.Groups[2].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int sizeVal))
            {
                rows.Add((partNum, sizeVal, rowMatch.Groups[3].Value));
            }
        }

        for (int i = 0; i < rows.Count; i++)
        {
            (int partNum, int sizeVal, string sizeUnit) = rows[i];
            if (sizeVal is >= 250 and <= 270
                && sizeUnit.Length > 0
                && sizeUnit[0] is 'M' or 'm' or 'М' or 'м')
            {
                return partNum;
            }
        }

        if (rows.Count >= 2)
        {
            // The Windows NTFS partition is always created immediately after the 260 MB FAT32 partition.
            return rows[^2].PartitionNumber;
        }

        throw new InvalidOperationException(
            $"Unable to determine the 260 MB System partition index from diskpart output: {TrimDiagnosticOutput(diskpartOutput, string.Empty)}");
    }

    private static async Task FinalizeEfiSystemPartitionAsync(
        int diskNumber,
        int efiPartitionNumber,
        string scriptPath,
        CancellationToken cancellationToken)
    {
        string diskIndex = diskNumber.ToString(CultureInfo.InvariantCulture);
        string partitionIndex = efiPartitionNumber.ToString(CultureInfo.InvariantCulture);

        string scriptContent = string.Join(
            "\r\n",
            $"select disk {diskIndex}",
            $"select partition {partitionIndex}",
            $"set id={EfiSystemPartitionGuid} override",
            $"gpt attributes={EfiSystemPartitionGptAttributes}",
            "exit",
            string.Empty);

        await File.WriteAllTextAsync(scriptPath, scriptContent, Encoding.ASCII, cancellationToken)
            .ConfigureAwait(false);

        await RunSystemToolAsync("diskpart.exe", ["/s", scriptPath], cancellationToken).ConfigureAwait(false);
    }

    private static async Task WaitForVolumesReadyAsync(
        string efiMountDir,
        string windowsMountDir,
        CancellationToken cancellationToken)
    {
        for (int attempt = 0; attempt < VolumeMountPollMaxAttempts; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (IsVolumeMountPointReady(efiMountDir) && IsVolumeMountPointReady(windowsMountDir))
            {
                return;
            }

            await Task.Delay(VolumeMountPollDelayMs, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            $"Timed out waiting for partitioned VHDX mount points '{efiMountDir}' and '{windowsMountDir}' to become accessible.");
    }

    private static unsafe bool IsVolumeMountPointReady(string mountDirectory)
    {
        if (!Directory.Exists(mountDirectory))
        {
            return false;
        }

        string mountPointWithSlash = EnsureTrailingBackslash(mountDirectory);
        char[] volumeNameBuffer = new char[256];

        fixed (char* bufferPtr = volumeNameBuffer)
        {
            return VirtDisk.GetVolumeNameForVolumeMountPoint(
                mountPointWithSlash,
                bufferPtr,
                (uint)volumeNameBuffer.Length) != 0;
        }
    }

    private static void RemoveVolumeMountPoint(string mountDirectory)
    {
        string mountPointWithSlash = EnsureTrailingBackslash(mountDirectory);
        if (VirtDisk.DeleteVolumeMountPoint(mountPointWithSlash) != 0)
        {
            return;
        }

        int errorCode = Marshal.GetLastPInvokeError();
        if (errorCode is ErrorFileNotFound or ErrorPathNotFound or ErrorNotAReparsePoint)
        {
            return;
        }

        throw new Win32Exception(
            errorCode,
            $"DeleteVolumeMountPointW failed for '{mountPointWithSlash}' (Win32 error {errorCode}).");
    }

    private static void TryDeleteVolumeMountPointBestEffort(string mountDirectory)
    {
        if (!Directory.Exists(mountDirectory))
        {
            return;
        }

        _ = VirtDisk.DeleteVolumeMountPoint(EnsureTrailingBackslash(mountDirectory));
    }

    private static void TryDeleteMountDirectoryBestEffort(
        string mountRootDir,
        string efiMountDir,
        string windowsMountDir)
    {
        TryDeleteVolumeMountPointBestEffort(efiMountDir);
        TryDeleteVolumeMountPointBestEffort(windowsMountDir);

        TryDeleteEmptyNonReparseDirectoryBestEffort(efiMountDir);
        TryDeleteEmptyNonReparseDirectoryBestEffort(windowsMountDir);
        TryDeleteEmptyNonReparseDirectoryBestEffort(mountRootDir);
    }

    private static void TryDeleteEmptyNonReparseDirectoryBestEffort(string directoryPath)
    {
        try
        {
            if (!Directory.Exists(directoryPath))
            {
                return;
            }

            FileAttributes attributes = File.GetAttributes(directoryPath);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }

            Directory.Delete(directoryPath, recursive: false);
        }
        catch (IOException)
        {
            // Best-effort temporary mount directory cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort temporary mount directory cleanup.
        }
    }

    private static string EnsureTrailingBackslash(string directoryPath)
    {
        return directoryPath.EndsWith('\\') ? directoryPath : $"{directoryPath}\\";
    }

    private async Task ApplyWindowsImageAsync(
        string installImagePath,
        int imageIndex,
        string windowsRoot,
        Action<double> onPercentUpdate,
        CancellationToken cancellationToken)
    {
        string dismExe = Path.Combine(Environment.SystemDirectory, "dism.exe");
        var startInfo = new ProcessStartInfo
        {
            FileName = dismExe,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        startInfo.ArgumentList.Add("/English");
        startInfo.ArgumentList.Add("/Apply-Image");
        startInfo.ArgumentList.Add($"/ImageFile:{installImagePath}");
        startInfo.ArgumentList.Add($"/Index:{imageIndex.ToString(CultureInfo.InvariantCulture)}");
        startInfo.ArgumentList.Add($"/ApplyDir:{Path.TrimEndingDirectorySeparator(windowsRoot)}");

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to launch '{dismExe}'.");
        }

        var outputLog = new StringBuilder();
        Task<string> stdErrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        Task stdOutTask = Task.Run(
            async () =>
            {
                char[] readBuffer = new char[256];
                var segment = new StringBuilder();
                double lastReported = -1;

                while (true)
                {
                    int read = await process.StandardOutput
                        .ReadAsync(readBuffer.AsMemory(0, readBuffer.Length), cancellationToken)
                        .ConfigureAwait(false);

                    if (read == 0)
                    {
                        break;
                    }

                    for (int i = 0; i < read; i++)
                    {
                        char ch = readBuffer[i];
                        if (ch is '\r' or '\n')
                        {
                            if (segment.Length > 0)
                            {
                                string text = segment.ToString();
                                segment.Clear();
                                outputLog.AppendLine(text);

                                Match match = DismProgressRegex().Match(text);
                                if (match.Success
                                    && double.TryParse(
                                        match.Groups[1].Value,
                                        NumberStyles.Float,
                                        CultureInfo.InvariantCulture,
                                        out double percent)
                                    && percent >= 0
                                    && percent <= 100
                                    && Math.Abs(percent - lastReported) >= 1.0)
                                {
                                    lastReported = percent;
                                    onPercentUpdate(percent);
                                }
                            }
                        }
                        else
                        {
                            segment.Append(ch);
                        }
                    }
                }

                if (segment.Length > 0)
                {
                    outputLog.AppendLine(segment.ToString());
                }
            },
            cancellationToken);

        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            await Task.WhenAll(stdOutTask, stdErrTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            TryKillProcessTree(process);
            throw;
        }

        string stdErr = await stdErrTask.ConfigureAwait(false);
        if (process.ExitCode != 0)
        {
            string trimmedTail = TrimDiagnosticOutput(outputLog.ToString(), stdErr);
            _diagnosticSink?.LogWarning(
                "BaseImageBuilder",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"dism.exe /Apply-Image failed exitCode={process.ExitCode} outputTail={DiagnosticExceptionFormatter.TruncateSingleLine(trimmedTail, 2048)}"));
            throw new InvalidOperationException(
                $"dism.exe /Apply-Image failed with exit code {process.ExitCode}. "
                + $"Output: {trimmedTail}");
        }

        if (_diagnosticSink?.IsEnabled(DiagnosticLogSeverity.Debug) == true)
        {
            _diagnosticSink.LogDebug(
                "BaseImageBuilder",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"dism.exe /Apply-Image succeeded exitCode=0 tail={DiagnosticExceptionFormatter.TruncateSingleLine(TrimDiagnosticOutput(outputLog.ToString(), stdErr), 512)}"));
        }
    }

    private static async Task InstallUefiBootFilesAsync(
        string windowsDirectory,
        string efiRoot,
        string processorArchitecture,
        string imageLanguage,
        CancellationToken cancellationToken)
    {
        string sourceBootRoot = Path.Combine(windowsDirectory, "Boot");
        string sourceEfiDir = Path.Combine(sourceBootRoot, "EFI");
        if (!Directory.Exists(sourceEfiDir))
        {
            throw new DirectoryNotFoundException(
                $"Applied Windows image is missing UEFI boot binaries at '{sourceEfiDir}'.");
        }

        string targetMicrosoftBootDir = Path.Combine(efiRoot, "EFI", "Microsoft", "Boot");
        string targetDefaultBootDir = Path.Combine(efiRoot, "EFI", "Boot");
        Directory.CreateDirectory(targetMicrosoftBootDir);
        Directory.CreateDirectory(targetDefaultBootDir);

        CopyDirectoryRecursive(sourceEfiDir, targetMicrosoftBootDir);

        string sourceFontsDir = Path.Combine(sourceBootRoot, "Fonts");
        if (Directory.Exists(sourceFontsDir))
        {
            CopyDirectoryRecursive(sourceFontsDir, Path.Combine(targetMicrosoftBootDir, "Fonts"));
        }

        string sourceResourcesDir = Path.Combine(sourceBootRoot, "Resources");
        if (Directory.Exists(sourceResourcesDir))
        {
            CopyDirectoryRecursive(sourceResourcesDir, Path.Combine(targetMicrosoftBootDir, "Resources"));
        }

        string bootMgfwPath = Path.Combine(targetMicrosoftBootDir, "bootmgfw.efi");
        if (!File.Exists(bootMgfwPath))
        {
            throw new FileNotFoundException($"UEFI boot manager was not found at '{bootMgfwPath}'.", bootMgfwPath);
        }

        string defaultEfiFileName = string.Equals(processorArchitecture, "arm64", StringComparison.OrdinalIgnoreCase)
            ? "bootaa64.efi"
            : "bootx64.efi";
        File.Copy(bootMgfwPath, Path.Combine(targetDefaultBootDir, defaultEfiFileName), overwrite: true);

        string bootLocale = !string.IsNullOrWhiteSpace(imageLanguage)
            && Directory.Exists(Path.Combine(targetMicrosoftBootDir, imageLanguage))
            ? imageLanguage
            : DefaultGuestLanguage;

        string bcdPath = Path.Combine(targetMicrosoftBootDir, "BCD");
        if (File.Exists(bcdPath))
        {
            File.Delete(bcdPath);
        }

        // Build and mark the BCD hive on an NTFS temp path first because RegLoadAppKeyW rejects FAT32
        // EFI volumes with ERROR_ACCESS_DENIED (5), then copy the finalized system BCD onto the ESP.
        string tempBcdDir = Path.Combine(Path.GetTempPath(), $"sandvisor-bcd-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempBcdDir);
        string tempBcdPath = Path.Combine(tempBcdDir, "BCD");
        try
        {
            await RunSystemToolAsync("bcdedit.exe", ["/createstore", tempBcdPath], cancellationToken).ConfigureAwait(false);

            // bcdedit /createstore creates a non-system store (Description\System=0), which causes
            // Windows Setup's Sysprep_Online_Specialize_Bcd (spbcd.dll) to fail with 0xC0000098 on first boot.
            // Mark the store as an official Windows system BCD store right after /createstore (before subsequent
            // bcdedit /store commands harden the hive root DACL); bcdedit preserves Description\System=1.
            MarkBcdStoreAsSystemStore(tempBcdPath);

            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/create", "{bootmgr}", "/d", "Windows Boot Manager"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", "{bootmgr}", "device", "boot"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", "{bootmgr}", "path", @"\EFI\Microsoft\Boot\bootmgfw.efi"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", "{bootmgr}", "locale", bootLocale], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", "{bootmgr}", "timeout", "0"], cancellationToken).ConfigureAwait(false);

            string createLoaderOutput = await RunSystemToolAsync(
                "bcdedit.exe",
                ["/store", tempBcdPath, "/create", "/d", "Windows 11", "/application", "osloader"],
                cancellationToken).ConfigureAwait(false);

            int openBrace = createLoaderOutput.IndexOf('{');
            int closeBrace = openBrace >= 0 ? createLoaderOutput.IndexOf('}', openBrace) : -1;
            if (openBrace < 0 || closeBrace <= openBrace)
            {
                throw new InvalidOperationException(
                    $"Failed to parse OS loader GUID from bcdedit output: '{createLoaderOutput}'.");
            }

            string loaderGuid = createLoaderOutput[openBrace..(closeBrace + 1)];
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", loaderGuid, "device", @"locate=\Windows\system32\winload.efi"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", loaderGuid, "osdevice", @"locate=\Windows"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", loaderGuid, "path", @"\Windows\system32\winload.efi"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", loaderGuid, "systemroot", @"\Windows"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", loaderGuid, "locale", bootLocale], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", loaderGuid, "nx", "OptIn"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", loaderGuid, "detecthal", "Yes"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", loaderGuid, "recoveryenabled", "No"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", loaderGuid, "bootstatuspolicy", "IgnoreAllFailures"], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/set", "{bootmgr}", "default", loaderGuid], cancellationToken).ConfigureAwait(false);
            await RunSystemToolAsync("bcdedit.exe", ["/store", tempBcdPath, "/displayorder", loaderGuid, "/addlast"], cancellationToken).ConfigureAwait(false);

            File.Copy(tempBcdPath, bcdPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempBcdDir))
                {
                    Directory.Delete(tempBcdDir, recursive: true);
                }
            }
            catch (IOException)
            {
                // Best-effort temp directory cleanup.
            }
            catch (UnauthorizedAccessException)
            {
                // Best-effort temp directory cleanup.
            }
        }
    }

    private static void CopyDirectoryRecursive(string sourceDir, string destinationDir)
    {
        Directory.CreateDirectory(destinationDir);
        foreach (string filePath in Directory.EnumerateFiles(sourceDir))
        {
            string destinationFile = Path.Combine(destinationDir, Path.GetFileName(filePath));
            File.Copy(filePath, destinationFile, overwrite: true);
        }

        foreach (string subDir in Directory.EnumerateDirectories(sourceDir))
        {
            string destinationSubDir = Path.Combine(destinationDir, Path.GetFileName(subDir));
            CopyDirectoryRecursive(subDir, destinationSubDir);
        }
    }

    private static string GenerateStrongGuestPassword()
    {
        char[] password = new char[DefaultGuestPasswordLength];

        password[0] = UppercasePasswordChars[RandomNumberGenerator.GetInt32(UppercasePasswordChars.Length)];
        password[1] = LowercasePasswordChars[RandomNumberGenerator.GetInt32(LowercasePasswordChars.Length)];
        password[2] = DigitPasswordChars[RandomNumberGenerator.GetInt32(DigitPasswordChars.Length)];
        password[3] = SymbolPasswordChars[RandomNumberGenerator.GetInt32(SymbolPasswordChars.Length)];

        for (int i = 4; i < password.Length; i++)
        {
            password[i] = AllPasswordChars[RandomNumberGenerator.GetInt32(AllPasswordChars.Length)];
        }

        // Fisher-Yates shuffle using CSPRNG so required character classes are uniformly distributed.
        for (int i = password.Length - 1; i > 0; i--)
        {
            int swapIndex = RandomNumberGenerator.GetInt32(i + 1);
            (password[i], password[swapIndex]) = (password[swapIndex], password[i]);
        }

        return new string(password);
    }

    internal static string BuildUnattendXml(
        string processorArchitecture,
        string imageLanguage,
        string guestUsername,
        string guestPassword,
        string computerName,
        string provisionScriptGuestPath)
    {
        string effectiveLanguage = string.IsNullOrWhiteSpace(imageLanguage)
            ? DefaultGuestLanguage
            : imageLanguage.Trim();
        string inputLocale = string.Equals(effectiveLanguage, DefaultGuestLanguage, StringComparison.OrdinalIgnoreCase)
            ? "0409:00000409"
            : effectiveLanguage;

        XNamespace ns = "urn:schemas-microsoft-com:unattend";
        XNamespace wcm = "http://schemas.microsoft.com/WMIConfig/2002/State";

        var document = new XDocument(
            new XDeclaration("1.0", "utf-8", null),
            new XElement(
                ns + "unattend",
                new XAttribute(XNamespace.Xmlns + "wcm", wcm.NamespaceName),
                new XElement(
                    ns + "settings",
                    new XAttribute("pass", "specialize"),
                    new XElement(
                        ns + "component",
                        new XAttribute("name", "Microsoft-Windows-Shell-Setup"),
                        new XAttribute("processorArchitecture", processorArchitecture),
                        new XAttribute("publicKeyToken", "31bf3856ad364e35"),
                        new XAttribute("language", "neutral"),
                        new XAttribute("versionScope", "nonSxS"),
                        new XElement(ns + "ComputerName", computerName),
                        new XElement(ns + "TimeZone", "UTC"),
                        new XElement(ns + "RegisteredOrganization", "Workgroup"),
                        new XElement(ns + "RegisteredOwner", guestUsername)),
                    new XElement(
                        ns + "component",
                        new XAttribute("name", "Microsoft-Windows-TerminalServices-LocalSessionManager"),
                        new XAttribute("processorArchitecture", processorArchitecture),
                        new XAttribute("publicKeyToken", "31bf3856ad364e35"),
                        new XAttribute("language", "neutral"),
                        new XAttribute("versionScope", "nonSxS"),
                        new XElement(ns + "fDenyTSConnections", "false")),
                    new XElement(
                        ns + "component",
                        new XAttribute("name", "Microsoft-Windows-Deployment"),
                        new XAttribute("processorArchitecture", processorArchitecture),
                        new XAttribute("publicKeyToken", "31bf3856ad364e35"),
                        new XAttribute("language", "neutral"),
                        new XAttribute("versionScope", "nonSxS"),
                        new XElement(
                            ns + "RunSynchronous",
                            new XElement(
                                ns + "RunSynchronousCommand",
                                new XAttribute(wcm + "action", "add"),
                                new XElement(ns + "Order", "1"),
                                new XElement(ns + "Description", "Configure display session services"),
                                new XElement(ns + "Path", $@"cmd.exe /c ""{provisionScriptGuestPath}"""))))),
                new XElement(
                    ns + "settings",
                    new XAttribute("pass", "oobeSystem"),
                    new XElement(
                        ns + "component",
                        new XAttribute("name", "Microsoft-Windows-International-Core"),
                        new XAttribute("processorArchitecture", processorArchitecture),
                        new XAttribute("publicKeyToken", "31bf3856ad364e35"),
                        new XAttribute("language", "neutral"),
                        new XAttribute("versionScope", "nonSxS"),
                        new XElement(ns + "InputLocale", inputLocale),
                        new XElement(ns + "SystemLocale", effectiveLanguage),
                        new XElement(ns + "UILanguage", effectiveLanguage),
                        new XElement(ns + "UILanguageFallback", effectiveLanguage),
                        new XElement(ns + "UserLocale", effectiveLanguage)),
                    new XElement(
                        ns + "component",
                        new XAttribute("name", "Microsoft-Windows-Shell-Setup"),
                        new XAttribute("processorArchitecture", processorArchitecture),
                        new XAttribute("publicKeyToken", "31bf3856ad364e35"),
                        new XAttribute("language", "neutral"),
                        new XAttribute("versionScope", "nonSxS"),
                        new XElement(
                            ns + "OOBE",
                            new XElement(ns + "HideEULAPage", "true"),
                            new XElement(ns + "HideLocalAccountScreen", "true"),
                            new XElement(ns + "HideOEMRegistrationScreen", "true"),
                            new XElement(ns + "HideOnlineAccountScreens", "true"),
                            new XElement(ns + "HideWirelessSetupInOOBE", "true"),
                            new XElement(ns + "NetworkLocation", "Work"),
                            new XElement(ns + "ProtectYourPC", "3"),
                            new XElement(ns + "SkipMachineOOBE", "true"),
                            new XElement(ns + "SkipUserOOBE", "true")),
                        new XElement(
                            ns + "UserAccounts",
                            new XElement(
                                ns + "LocalAccounts",
                                new XElement(
                                    ns + "LocalAccount",
                                    new XAttribute(wcm + "action", "add"),
                                    new XElement(ns + "Name", guestUsername),
                                    new XElement(ns + "DisplayName", "Local User"),
                                    new XElement(ns + "Description", "Local administrator account"),
                                    new XElement(ns + "Group", "Administrators"),
                                    new XElement(
                                        ns + "Password",
                                        new XElement(ns + "Value", guestPassword),
                                        new XElement(ns + "PlainText", "true")))))))));

        return $"<?xml version=\"1.0\" encoding=\"utf-8\"?>{Environment.NewLine}{document}";
    }

    internal static async Task StageGuestBinariesAndSetupScriptAsync(
        string windowsRoot,
        string guestAgentBinaryPath,
        string? winFspMsiPath,
        GuestEnvironmentLayout guestLayout,
        string provisionScriptGuestPath,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(guestLayout);

        if (string.IsNullOrWhiteSpace(guestAgentBinaryPath) || !File.Exists(guestAgentBinaryPath))
        {
            throw new FileNotFoundException(
                $"Required GuestAgent binary '{guestAgentBinaryPath ?? "<null>"}' does not exist.",
                guestAgentBinaryPath);
        }

        string guestAgentDir = Path.Combine(
            windowsRoot,
            GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(guestLayout.GuestAgentDirectory));
        Directory.CreateDirectory(guestAgentDir);

        string destinationExe = Path.Combine(guestAgentDir, guestLayout.GuestAgentFileName);
        await PeAuthenticodeStripper.CopyStrippedToFileAsync(guestAgentBinaryPath, destinationExe, cancellationToken)
            .ConfigureAwait(false);

        string? hostAgentDir = Path.GetDirectoryName(Path.GetFullPath(guestAgentBinaryPath));
        if (!string.IsNullOrEmpty(hostAgentDir))
        {
            string hostWintunPath = Path.Combine(hostAgentDir, SandvisorConstants.WintunDllFileName);
            string hostHevPath = Path.Combine(hostAgentDir, SandvisorConstants.HevSocks5TunnelFileName);
            if (File.Exists(hostWintunPath) || File.Exists(hostHevPath))
            {
                string guestVpnDir = Path.Combine(
                    windowsRoot,
                    GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(guestLayout.GuestVpnDirectory));
                Directory.CreateDirectory(guestVpnDir);

                if (File.Exists(hostWintunPath))
                {
                    File.Copy(
                        hostWintunPath,
                        Path.Combine(guestVpnDir, SandvisorConstants.WintunDllFileName),
                        overwrite: true);
                }

                if (File.Exists(hostHevPath))
                {
                    await PeAuthenticodeStripper.CopyStrippedToFileAsync(
                        hostHevPath,
                        Path.Combine(guestVpnDir, guestLayout.GuestVpnTunnelFileName),
                        cancellationToken).ConfigureAwait(false);
                }
            }
        }

        string windowsTempDir = Path.Combine(windowsRoot, "Windows", "Temp");
        Directory.CreateDirectory(windowsTempDir);

        string msiTempFileName = $"pkg_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(5))}.msi";
        string msiGuestPath = $@"C:\Windows\Temp\{msiTempFileName}";
        if (!string.IsNullOrWhiteSpace(winFspMsiPath))
        {
            string destinationMsi = Path.Combine(windowsTempDir, msiTempFileName);
            File.Copy(winFspMsiPath, destinationMsi, overwrite: true);
        }

        string provisionScriptPath = Path.Combine(
            windowsRoot,
            GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(provisionScriptGuestPath));
        string? provisionParent = Path.GetDirectoryName(provisionScriptPath);
        if (!string.IsNullOrWhiteSpace(provisionParent))
        {
            Directory.CreateDirectory(provisionParent);
        }

        string scriptsDir = Path.Combine(windowsRoot, "Windows", "Setup", "Scripts");
        Directory.CreateDirectory(scriptsDir);

        string setupCompletePath = Path.Combine(scriptsDir, "SetupComplete.cmd");
        string guestUser = SandvisorConstants.DefaultGuestUsername;
        string winFspDir = guestLayout.GuestWinFspInstallDirectory.TrimEnd('\\');
        string serviceBinPath = string.Join(
            " ",
            $"\\\"{guestLayout.GuestAgentExecutablePath}\\\"",
            "--service",
            $"--service-name {guestLayout.GuestAgentServiceName}",
            $"--pipe {guestLayout.GuestRailTrackerPipeName}",
            $"--etw-session {guestLayout.GuestEtwSessionName}",
            $"--vpn-exe \\\"{guestLayout.GuestVpnTunnelExecutablePath}\\\"",
            $"--vpn-adapter {guestLayout.GuestVpnAdapterName}");

        string provisionContent = string.Join(
            "\r\n",
            "@echo off",
            "setlocal",
            "reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" /v fDenyTSConnections /t REG_DWORD /d 0 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Terminal Server\\TSAppAllowList\" /v fDisabledAllowList /t REG_DWORD /d 1 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\" /v fInheritInitialProgram /t REG_DWORD /d 1 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\" /v bEnumerateHWBeforeSW /t REG_DWORD /d 1 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\" /v AVC444ModePreferred /t REG_DWORD /d 1 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\" /v AVCHardwareEncodePreferred /t REG_DWORD /d 1 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services\" /v fEnableTimeZoneRedirection /t REG_DWORD /d 0 /f >nul 2>&1",
            "sc.exe config tzautoupdate start= disabled >nul 2>&1",
            "schtasks.exe /Change /TN \"\\Microsoft\\Windows\\Time Zone\\SynchronizeTimeZone\" /DISABLE >nul 2>&1",
            "schtasks.exe /Change /TN \"\\Microsoft\\Windows\\Time Synchronization\\SynchronizeTime\" /DISABLE >nul 2>&1",
            "schtasks.exe /Change /TN \"\\Microsoft\\Windows\\Time Synchronization\\ForceSynchronizeTime\" /DISABLE >nul 2>&1",
            "schtasks.exe /Change /TN \"\\Microsoft\\Windows\\Device Information\\Device User\" /DISABLE >nul 2>&1",
            "reg.exe delete \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\" /v tzsync /f >nul 2>&1",
            "reg.exe delete \"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce\" /v tzsync /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v PromptOnSecureDesktop /t REG_DWORD /d 0 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\" /v EnableFirstLogonAnimation /t REG_DWORD /d 0 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\PasswordLess\\Device\" /v DevicePasswordLessBuildVersion /t REG_DWORD /d 0 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\" /v NoAutoUpdate /t REG_DWORD /d 1 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization\" /v DODownloadMode /t REG_DWORD /d 0 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive\" /v DisableFileSyncNGSC /t REG_DWORD /d 1 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\" /v HideFirstRunExperience /t REG_DWORD /d 1 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\" /v StartupBoostEnabled /t REG_DWORD /d 0 /f >nul 2>&1",
            "reg.exe add \"HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\" /v BackgroundModeEnabled /t REG_DWORD /d 0 /f >nul 2>&1",
            "sc.exe config wuauserv start= disabled >nul 2>&1",
            "sc.exe config UsoSvc start= disabled >nul 2>&1",
            "sc.exe config DoSvc start= disabled >nul 2>&1",
            "sc.exe config edgeupdate start= disabled >nul 2>&1",
            "sc.exe config edgeupdatem start= disabled >nul 2>&1",
            "sc.exe config SysMain start= disabled >nul 2>&1",
            "sc.exe config WSearch start= disabled >nul 2>&1",
            "sc.exe config DiagTrack start= disabled >nul 2>&1",
            "sc.exe config WerSvc start= disabled >nul 2>&1",
            "schtasks.exe /Change /TN \"\\Microsoft\\Windows\\Defrag\\ScheduledDefrag\" /DISABLE >nul 2>&1",
            "schtasks.exe /Change /TN \"\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser\" /DISABLE >nul 2>&1",
            "schtasks.exe /Change /TN \"\\Microsoft\\Windows\\Application Experience\\ProgramDataUpdater\" /DISABLE >nul 2>&1",
            "schtasks.exe /Change /TN \"\\Microsoft\\Windows\\DiskCleanup\\SilentCleanup\" /DISABLE >nul 2>&1",
            "schtasks.exe /Change /TN \"\\Microsoft\\Windows\\Servicing\\StartComponentCleanup\" /DISABLE >nul 2>&1",
            "fsutil.exe behavior set disablelastaccess 1 >nul 2>&1",
            "powercfg.exe /h off >nul 2>&1",
            "reg.exe add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\" /v PagingFiles /t REG_MULTI_SZ /d \"C:\\pagefile.sys 2048 6144\" /f >nul 2>&1",
            "for /f \"tokens=1\" %%V in ('reg.exe query \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\" 2^>nul ^| findstr /i \"OneDrive Edge tzsync\"') do reg.exe delete \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\" /v \"%%V\" /f >nul 2>&1",
            "for /f \"tokens=1\" %%V in ('reg.exe query \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\" 2^>nul ^| findstr /i \"OneDrive Edge tzsync\"') do reg.exe delete \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\" /v \"%%V\" /f >nul 2>&1",
            "for /f \"tokens=1\" %%V in ('reg.exe query \"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run\" 2^>nul ^| findstr /i \"OneDrive Edge tzsync\"') do reg.exe delete \"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run\" /v \"%%V\" /f >nul 2>&1",
            "for /f \"tokens=1\" %%V in ('reg.exe query \"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce\" 2^>nul ^| findstr /i \"OneDrive Edge tzsync\"') do reg.exe delete \"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce\" /v \"%%V\" /f >nul 2>&1",
            "if exist \"C:\\Users\\Default\\NTUSER.DAT\" call :CleanDefaultUserHive",
            $"sc.exe query {guestLayout.GuestAgentServiceName} >nul 2>&1 || sc.exe create {guestLayout.GuestAgentServiceName} binPath= \"{serviceBinPath}\" start= demand DisplayName= \"{guestLayout.GuestAgentDisplayName}\" >nul 2>&1",
            $"sc.exe description {guestLayout.GuestAgentServiceName} \"{guestLayout.GuestAgentDescription}\" >nul 2>&1",
            $"sc.exe config {guestLayout.GuestAgentServiceName} start= demand >nul 2>&1",
            $"sc.exe failure {guestLayout.GuestAgentServiceName} reset= 60 actions= restart/1000/restart/2000/restart/5000 >nul 2>&1",
            $"sc.exe failureflag {guestLayout.GuestAgentServiceName} 1 >nul 2>&1",
            "sc.exe config TermService start= auto >nul 2>&1",
            "netsh.exe advfirewall firewall delete rule name=\"Remote Desktop Service\" >nul 2>&1",
            "netsh.exe advfirewall firewall add rule name=\"Remote Desktop Service\" dir=in action=allow protocol=TCP localport=3389 >nul 2>&1",
            $"if not exist \"{winFspDir}\\bin\\winfsp-x64.dll\" if exist \"{msiGuestPath}\" (",
            $"    msiexec.exe /i \"{msiGuestPath}\" /qn /norestart INSTALLLEVEL=1000 INSTALLDIR=\"{winFspDir}\\\\\" >nul 2>&1",
            ")",
            "endlocal",
            "exit /b 0",
            ":CleanDefaultUserHive",
            "reg.exe load HKU\\DefaultUserTmp \"C:\\Users\\Default\\NTUSER.DAT\" >nul 2>&1",
            "if errorlevel 1 exit /b 0",
            "reg.exe delete \"HKU\\DefaultUserTmp\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v OneDriveSetup /f >nul 2>&1",
            "for /f \"tokens=1\" %%V in ('reg.exe query \"HKU\\DefaultUserTmp\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" 2^>nul ^| findstr /i \"OneDrive Edge tzsync\"') do reg.exe delete \"HKU\\DefaultUserTmp\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\" /v \"%%V\" /f >nul 2>&1",
            "reg.exe delete \"HKU\\DefaultUserTmp\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce\" /va /f >nul 2>&1",
            "reg.exe add \"HKU\\DefaultUserTmp\\Software\\Policies\\Microsoft\\Edge\" /v HideFirstRunExperience /t REG_DWORD /d 1 /f >nul 2>&1",
            "reg.exe add \"HKU\\DefaultUserTmp\\Software\\Policies\\Microsoft\\Edge\" /v StartupBoostEnabled /t REG_DWORD /d 0 /f >nul 2>&1",
            "reg.exe add \"HKU\\DefaultUserTmp\\Software\\Policies\\Microsoft\\Edge\" /v BackgroundModeEnabled /t REG_DWORD /d 0 /f >nul 2>&1",
            "reg.exe unload HKU\\DefaultUserTmp >nul 2>&1",
            "exit /b 0",
            string.Empty);

        string setupCompleteContent = string.Join(
            "\r\n",
            "@echo off",
            "setlocal",
            $"call \"{provisionScriptGuestPath}\"",
            $"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Set-LocalUser -Name '{guestUser}' -PasswordNeverExpires $true\" >nul 2>&1",
            "del /f /q \"C:\\Windows\\Panther\\Unattend.xml\" >nul 2>&1",
            "del /f /q \"C:\\Windows\\Panther\\Unattend\\Unattend.xml\" >nul 2>&1",
            $"del /f /q \"{msiGuestPath}\" >nul 2>&1",
            $"del /f /q \"{provisionScriptGuestPath}\" >nul 2>&1",
            $"sc.exe query {guestLayout.GuestAgentServiceName} >nul 2>&1 || sc.exe create {guestLayout.GuestAgentServiceName} binPath= \"{serviceBinPath}\" start= auto DisplayName= \"{guestLayout.GuestAgentDisplayName}\" >nul 2>&1",
            $"sc.exe config {guestLayout.GuestAgentServiceName} binPath= \"{serviceBinPath}\" start= auto >nul 2>&1",
            "sc.exe start TermService >nul 2>&1",
            $"sc.exe start {guestLayout.GuestAgentServiceName} >nul 2>&1",
            "start \"\" /b cmd.exe /c \"ping -n 2 127.0.0.1 >nul & del /f /q C:\\Windows\\Setup\\Scripts\\SetupComplete.cmd >nul 2>&1\"",
            "endlocal",
            "exit /b 0",
            string.Empty);

        await File.WriteAllTextAsync(provisionScriptPath, provisionContent, s_utf8NoBom, cancellationToken)
            .ConfigureAwait(false);
        await File.WriteAllTextAsync(setupCompletePath, setupCompleteContent, s_utf8NoBom, cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<string> RunSystemToolAsync(
        string toolFileName,
        IReadOnlyList<string> arguments,
        CancellationToken cancellationToken)
    {
        string executablePath = Path.Combine(Environment.SystemDirectory, toolFileName);
        var startInfo = new ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };

        for (int i = 0; i < arguments.Count; i++)
        {
            startInfo.ArgumentList.Add(arguments[i]);
        }

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start '{executablePath}'.");
        }

        Task<string> stdOutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        Task<string> stdErrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            await Task.WhenAll(stdOutTask, stdErrTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            TryKillProcessTree(process);
            throw;
        }

        string stdOut = await stdOutTask.ConfigureAwait(false);
        string stdErr = await stdErrTask.ConfigureAwait(false);

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"{toolFileName} exited with code {process.ExitCode}. "
                + $"Output: {TrimDiagnosticOutput(stdOut, stdErr)}");
        }

        return stdOut;
    }

    private static string TrimDiagnosticOutput(string stdOut, string stdErr)
    {
        string combined = string.IsNullOrWhiteSpace(stdErr)
            ? stdOut.Trim()
            : $"{stdOut.Trim()} {stdErr.Trim()}".Trim();

        const int MaxLength = 1000;
        return combined.Length <= MaxLength ? combined : combined[^MaxLength..];
    }

    private static void TryKillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                _ = process.WaitForExit(5000);
            }
        }
        catch (InvalidOperationException)
        {
            // Process already exited.
        }
        catch (Win32Exception)
        {
            // Process is terminating.
        }
    }

    private static void DetachAndDispose(SafeVirtualDiskHandle? handle)
    {
        if (handle is null)
        {
            return;
        }

        try
        {
            if (!handle.IsInvalid && !handle.IsClosed)
            {
                _ = VirtDisk.DetachVirtualDisk(
                    handle,
                    VirtDisk.DETACH_VIRTUAL_DISK_FLAG.DETACH_VIRTUAL_DISK_FLAG_NONE,
                    providerSpecificFlags: 0);
            }
        }
        finally
        {
            handle.Dispose();
        }
    }

    private static void TryDeleteFileBestEffort(string filePath)
    {
        try
        {
            if (File.Exists(filePath))
            {
                File.Delete(filePath);
            }
        }
        catch (IOException)
        {
            // Best-effort temporary file cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort temporary file cleanup.
        }
    }

    private void TryDeleteIncompleteVhdxBestEffort(string vhdxPath)
    {
        try
        {
            _vhdxManager.DeleteEphemeralDisk(vhdxPath);
        }
        catch (IOException)
        {
            // Best-effort cleanup of incomplete VHDX artifact.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup of incomplete VHDX artifact.
        }
    }

    private static void MarkBcdStoreAsSystemStore(string bcdPath)
    {
        EnableProcessPrivilege("SeBackupPrivilege");
        EnableProcessPrivilege("SeRestorePrivilege");

        const uint KeyReadWrite = 0x00020019 | 0x00020006;
        const uint RegOptionBackupRestore = 0x00000004;
        const uint RegDword = 4;

        int rc = RegLoadAppKeyW(bcdPath, out nint rootKey, KeyReadWrite, dwOptions: 0, reserved: 0);
        if (rc != 0)
        {
            throw new Win32Exception(rc, $"RegLoadAppKeyW failed for BCD store '{bcdPath}' (Win32 error {rc}).");
        }

        try
        {
            rc = RegCreateKeyExW(
                rootKey,
                "Description",
                reserved: 0,
                lpClass: null,
                RegOptionBackupRestore,
                KeyReadWrite,
                lpSecurityAttributes: nint.Zero,
                out nint descriptionKey,
                out _);

            if (rc != 0)
            {
                throw new Win32Exception(rc, $"RegCreateKeyExW('Description') failed for BCD store '{bcdPath}' (Win32 error {rc}).");
            }

            try
            {
                uint one = 1;
                rc = RegSetValueExW(descriptionKey, "System", reserved: 0, RegDword, ref one, cbData: sizeof(uint));
                if (rc != 0)
                {
                    throw new Win32Exception(rc, $"Failed to write BCD Description\\System (Win32 error {rc}).");
                }

                rc = RegSetValueExW(descriptionKey, "TreatAsSystem", reserved: 0, RegDword, ref one, cbData: sizeof(uint));
                if (rc != 0)
                {
                    throw new Win32Exception(rc, $"Failed to write BCD Description\\TreatAsSystem (Win32 error {rc}).");
                }

                _ = RegFlushKey(descriptionKey);
                _ = RegFlushKey(rootKey);
            }
            finally
            {
                _ = RegCloseKey(descriptionKey);
            }
        }
        finally
        {
            _ = RegCloseKey(rootKey);
        }
    }

    private static void EnableProcessPrivilege(string privilegeName)
    {
        const uint TokenAdjustPrivileges = 0x0020;
        const uint TokenQuery = 0x0008;
        const uint SePrivilegeEnabled = 0x00000002;

        if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out nint tokenHandle))
        {
            return;
        }

        try
        {
            if (!LookupPrivilegeValueW(lpSystemName: null, privilegeName, out Luid luid))
            {
                return;
            }

            var privileges = new TokenPrivileges
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = SePrivilegeEnabled,
            };

            _ = AdjustTokenPrivileges(
                tokenHandle,
                disableAllPrivileges: false,
                ref privileges,
                bufferLength: 0,
                previousState: nint.Zero,
                returnLength: nint.Zero);
        }
        finally
        {
            _ = CloseHandle(tokenHandle);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(nint processHandle, uint desiredAccess, out nint tokenHandle);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool LookupPrivilegeValueW(string? lpSystemName, string lpName, out Luid lpLuid);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AdjustTokenPrivileges(
        nint tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TokenPrivileges newState,
        uint bufferLength,
        nint previousState,
        nint returnLength);

    [LibraryImport("kernel32.dll")]
    private static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint hObject);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegLoadAppKeyW(
        string lpFile,
        out nint phkResult,
        uint samDesired,
        uint dwOptions,
        uint reserved);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegCreateKeyExW(
        nint hKey,
        string lpSubKey,
        uint reserved,
        string? lpClass,
        uint dwOptions,
        uint samDesired,
        nint lpSecurityAttributes,
        out nint phkResult,
        out uint lpdwDisposition);

    [LibraryImport("advapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegSetValueExW(
        nint hKey,
        string lpValueName,
        uint reserved,
        uint dwType,
        ref uint lpData,
        uint cbData);

    [LibraryImport("advapi32.dll")]
    private static partial int RegFlushKey(nint hKey);

    [LibraryImport("advapi32.dll")]
    private static partial int RegCloseKey(nint hKey);
}
