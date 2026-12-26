using System.Globalization;
using System.Security.Cryptography;

namespace Sandvisor.Core.Models;

/// <summary>
/// Dual-layer guest environment compatibility policy:
/// <list type="bullet">
/// <item><b>Base Image layer</b> (<see cref="CurrentBaseImageFormatVersion"/>): pure read-only Windows OS disk
/// (DISM + UEFI boot, zero Sandvisor injection). Once built at v2, base images stay valid across component upgrades.</item>
/// <item><b>Template layer</b> (<see cref="CurrentTemplateEnvironmentVersion"/>): randomized GuestAgent, VPN, WinFsp,
/// pipes, ETW, and OS specialization live here. Minor releases hot-update GuestAgent; breaking guest-layout
/// releases bump <see cref="MinimumSupportedTemplateEnvironmentVersion"/> so only templates and derived sandboxes
/// are marked outdated while base images remain reusable without re-importing the Windows ISO.</item>
/// </list>
/// </summary>
public static class GuestEnvironmentCompatibility
{
    public const int LegacyBaseImageFormatVersion = 1;
    public const int CurrentBaseImageFormatVersion = 2;
    public const int MinimumSupportedBaseImageFormatVersion = 2;

    public const int LegacyTemplateEnvironmentVersion = 1;
    public const int CurrentTemplateEnvironmentVersion = 2;
    public const int MinimumSupportedTemplateEnvironmentVersion = 2;

    public static bool IsBaseImageOutdated(BaseImageRecord? baseImage) =>
        baseImage is null || baseImage.GuestEnvironmentVersion < MinimumSupportedBaseImageFormatVersion;

    public static bool IsTemplateOutdated(
        SoftwareTemplateRecord? template,
        IReadOnlyList<BaseImageRecord> baseImages)
    {
        if (template is null
            || template.TemplateEnvironmentVersion < MinimumSupportedTemplateEnvironmentVersion
            || string.IsNullOrWhiteSpace(template.BaseImageId))
        {
            return true;
        }

        BaseImageRecord? parent = FindBaseImage(baseImages, template.BaseImageId);
        return IsBaseImageOutdated(parent);
    }

    public static bool IsTemplateOutdated(
        SandvisorStateDocument? state,
        SoftwareTemplateRecord? template) =>
        state is null || IsTemplateOutdated(template, state.BaseImages);

    public static bool IsSandboxOutdated(
        SandboxProfile? sandbox,
        IReadOnlyList<SoftwareTemplateRecord> templates,
        IReadOnlyList<BaseImageRecord> baseImages)
    {
        if (sandbox is null || string.IsNullOrWhiteSpace(sandbox.TemplateId))
        {
            return true;
        }

        SoftwareTemplateRecord? template = FindTemplate(templates, sandbox.TemplateId);
        return IsTemplateOutdated(template, baseImages);
    }

    public static bool IsSandboxOutdated(
        SandvisorStateDocument? state,
        SandboxProfile? sandbox) =>
        state is null || IsSandboxOutdated(sandbox, state.Templates, state.BaseImages);

    public static bool HasAnyCompatibleBaseImage(SandvisorStateDocument? state)
    {
        if (state is null)
        {
            return false;
        }

        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            if (!IsBaseImageOutdated(state.BaseImages[i]))
            {
                return true;
            }
        }

        return false;
    }

    public static bool HasAnyCompatibleTemplate(SandvisorStateDocument? state)
    {
        if (state is null)
        {
            return false;
        }

        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (!IsTemplateOutdated(state.Templates[i], state.BaseImages))
            {
                return true;
            }
        }

        return false;
    }

    public static bool HasAnyCompatibleSealedTemplate(SandvisorStateDocument? state)
    {
        if (state is null)
        {
            return false;
        }

        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord template = state.Templates[i];
            if (template.IsSealedReadOnly && !IsTemplateOutdated(template, state.BaseImages))
            {
                return true;
            }
        }

        return false;
    }

    public static bool HasOutdatedTemplatesWithoutCompatible(SandvisorStateDocument? state) =>
        state is not null
        && HasAnyCompatibleBaseImage(state)
        && state.Templates.Count > 0
        && !HasAnyCompatibleTemplate(state);

    public static IReadOnlyList<BaseImageRecord> GetCompatibleBaseImages(SandvisorStateDocument state)
    {
        ArgumentNullException.ThrowIfNull(state);

        List<BaseImageRecord> results = [];
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            BaseImageRecord image = state.BaseImages[i];
            if (!IsBaseImageOutdated(image))
            {
                results.Add(image);
            }
        }

        return results;
    }

    public static IReadOnlyList<SoftwareTemplateRecord> GetCompatibleSealedTemplates(SandvisorStateDocument state)
    {
        ArgumentNullException.ThrowIfNull(state);

        List<SoftwareTemplateRecord> results = [];
        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord template = state.Templates[i];
            if (template.IsSealedReadOnly && !IsTemplateOutdated(template, state.BaseImages))
            {
                results.Add(template);
            }
        }

        return results;
    }

    public static IReadOnlyList<SoftwareTemplateRecord> GetDependentTemplatesForBaseImage(
        SandvisorStateDocument state,
        string baseImageId)
    {
        ArgumentNullException.ThrowIfNull(state);

        List<SoftwareTemplateRecord> results = [];
        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord template = state.Templates[i];
            if (string.Equals(template.BaseImageId, baseImageId, StringComparison.OrdinalIgnoreCase))
            {
                results.Add(template);
            }
        }

        return results;
    }

    public static IReadOnlyList<SandboxProfile> GetDependentSandboxesForTemplate(
        SandvisorStateDocument state,
        string templateId)
    {
        ArgumentNullException.ThrowIfNull(state);

        List<SandboxProfile> results = [];
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile sandbox = state.Sandboxes[i];
            if (string.Equals(sandbox.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                results.Add(sandbox);
            }
        }

        return results;
    }

    public static IReadOnlyList<SandboxProfile> GetDependentSandboxesForBaseImage(
        SandvisorStateDocument state,
        string baseImageId)
    {
        ArgumentNullException.ThrowIfNull(state);

        HashSet<string> templateIds = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord template = state.Templates[i];
            if (string.Equals(template.BaseImageId, baseImageId, StringComparison.OrdinalIgnoreCase))
            {
                templateIds.Add(template.Id);
            }
        }

        if (templateIds.Count == 0)
        {
            return [];
        }

        List<SandboxProfile> results = [];
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile sandbox = state.Sandboxes[i];
            if (templateIds.Contains(sandbox.TemplateId))
            {
                results.Add(sandbox);
            }
        }

        return results;
    }

    private static BaseImageRecord? FindBaseImage(IReadOnlyList<BaseImageRecord> baseImages, string baseImageId)
    {
        for (int i = 0; i < baseImages.Count; i++)
        {
            BaseImageRecord candidate = baseImages[i];
            if (string.Equals(candidate.Id, baseImageId, StringComparison.OrdinalIgnoreCase))
            {
                return candidate;
            }
        }

        return null;
    }

    private static SoftwareTemplateRecord? FindTemplate(IReadOnlyList<SoftwareTemplateRecord> templates, string templateId)
    {
        for (int i = 0; i < templates.Count; i++)
        {
            SoftwareTemplateRecord candidate = templates[i];
            if (string.Equals(candidate.Id, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return candidate;
            }
        }

        return null;
    }
}

/// <summary>
/// Captures all randomized in-guest component directories, filenames, service identities,
/// IPC channel names, and OS host metadata generated once when provisioning a base image.
/// </summary>
public sealed record GuestEnvironmentLayout(
    string GuestAgentDirectory,
    string GuestAgentFileName,
    string GuestAgentExecutablePath,
    string GuestAgentServiceName,
    string GuestAgentDisplayName,
    string GuestAgentDescription,
    string GuestRailTrackerPipeName,
    string GuestEtwSessionName,
    string GuestVpnDirectory,
    string GuestVpnTunnelFileName,
    string GuestVpnTunnelExecutablePath,
    string GuestVpnAdapterName,
    string GuestWinFspInstallDirectory,
    string GuestComputerName)
{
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
}

/// <summary>
/// Generates cryptographically randomized, neutral Windows-style installation layouts for each
/// base image so zero product-identifying paths, service names, pipes, or adapter names are baked in.
/// </summary>
public static class GuestEnvironmentLayoutGenerator
{
    private const string ComputerNameAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";
    private const string HookStagingParentRoot = @"C:\ProgramData\Microsoft\Windows";
    private const string LegacyHookStagingDirectory = @"C:\ProgramData\Microsoft\Windows\SysCacheHook";

    private static readonly string[] s_hookStagingFolderPrefixes =
    [
        "DispCache",
        "AppCompatRt",
        "SysDispRt",
        "UiBrokerRt",
        "WinEvtRt",
    ];

    private static readonly string[] s_hookX64Stems =
    [
        "ntdisprt",
        "wdispcore",
        "sesscrt",
        "evtsyncrt",
        "dxcompcore",
    ];

    private static readonly string[] s_hookX86Stems =
    [
        "wowdisp",
        "wdispx86",
        "sesscrt32",
        "evtsync32",
        "dxcompx86",
    ];

    private static readonly string[] s_agentParentRoots =
    [
        @"C:\ProgramData\Microsoft\Windows",
        @"C:\Program Files\Common Files\System",
        @"C:\ProgramData\Microsoft\DeviceSync",
        @"C:\Program Files\Common Files\Microsoft Shared",
    ];

    private static readonly string[] s_agentFolderPrefixes =
    [
        "SysCache",
        "DiagCore",
        "DevBroker",
        "EvtStore",
        "HostSync",
        "SessionCtl",
    ];

    private static readonly string[] s_agentExeStems =
    [
        "sysdisp",
        "ntevtsvc",
        "devbroker",
        "wdispsvc",
        "sesshost",
        "syncagent",
    ];

    private static readonly (string ServicePrefix, string DisplayName, string Description)[] s_serviceTemplates =
    [
        ("SysDispBroker", "System Display Session Broker", "Coordinates background display session state and device events."),
        ("DevSyncHost", "Device Session Synchronization Host", "Manages background device session synchronization and runtime diagnostics."),
        ("WinEvtCoord", "Windows Event Coordination Service", "Maintains local session coordination and background runtime health."),
        ("AppSessCtl", "Application Session Control Service", "Coordinates interactive desktop session messaging and resource tracking."),
        ("HostDispSync", "Display Host Coordination Service", "Synchronizes background desktop session state and power notifications."),
    ];

    private static readonly string[] s_pipePrefixes =
    [
        "msipc.sess",
        "win.disp",
        "nt.broker",
        "sys.coord",
        "rpc.local",
    ];

    private static readonly string[] s_etwPrefixes =
    [
        "SysDiagTrace",
        "PerfMonSess",
        "EvtKernelLog",
        "DevTraceSess",
        "DispPerfTrace",
    ];

    private static readonly string[] s_vpnParentRoots =
    [
        @"C:\ProgramData\NetRuntime",
        @"C:\Program Files\Common Files\NetStack",
        @"C:\ProgramData\Microsoft\NetServices",
        @"C:\Program Files\Common Files\Network",
    ];

    private static readonly string[] s_vpnFolderPrefixes =
    [
        "LinkCore",
        "NetMux",
        "RouteSvc",
        "NdisHost",
        "IpRelay",
    ];

    private static readonly string[] s_vpnExeStems =
    [
        "netmux",
        "iprelay",
        "ndislink",
        "routectl",
        "netbridge",
    ];

    private static readonly string[] s_vpnAdapterPrefixes =
    [
        "Ethernet",
        "Network",
        "LocalNet",
        "LanLink",
    ];

    private static readonly string[] s_winFspFolderPrefixes =
    [
        "FsRuntime",
        "VfsBridge",
        "StorageHost",
        "IoProvider",
        "DiskProxy",
    ];

    public static GuestEnvironmentLayout Generate()
    {
        string agentParent = PickRandom(s_agentParentRoots);
        string agentFolder = $"{PickRandom(s_agentFolderPrefixes)}_{RandomHex(6)}";
        string agentDir = Path.Combine(agentParent, agentFolder);
        string agentFileName = $"{PickRandom(s_agentExeStems)}{RandomHex(6)}.exe";
        string agentExePath = Path.Combine(agentDir, agentFileName);

        (string svcPrefix, string svcDisplay, string svcDesc) = PickRandom(s_serviceTemplates);
        string serviceName = $"{svcPrefix}{RandomHex(6)}";
        string railPipeName = $"{PickRandom(s_pipePrefixes)}.{RandomHex(10)}";
        string etwSessionName = $"{PickRandom(s_etwPrefixes)}_{RandomHex(8)}";

        string vpnParent = PickRandom(s_vpnParentRoots);
        string vpnFolder = $"{PickRandom(s_vpnFolderPrefixes)}_{RandomHex(6)}";
        string vpnDir = Path.Combine(vpnParent, vpnFolder);
        string vpnFileName = $"{PickRandom(s_vpnExeStems)}{RandomHex(6)}.exe";
        string vpnExePath = Path.Combine(vpnDir, vpnFileName);

        int adapterNumber = RandomNumberGenerator.GetInt32(2, 10);
        string vpnAdapterName = string.Create(
            CultureInfo.InvariantCulture,
            $"{PickRandom(s_vpnAdapterPrefixes)}{adapterNumber}");

        string winFspDir = Path.Combine(
            @"C:\Program Files (x86)",
            $"{PickRandom(s_winFspFolderPrefixes)}_{RandomHex(6)}");

        string computerName = $"DESKTOP-{RandomFromAlphabet(ComputerNameAlphabet, 7)}";

        return new GuestEnvironmentLayout(
            GuestAgentDirectory: agentDir,
            GuestAgentFileName: agentFileName,
            GuestAgentExecutablePath: agentExePath,
            GuestAgentServiceName: serviceName,
            GuestAgentDisplayName: svcDisplay,
            GuestAgentDescription: svcDesc,
            GuestRailTrackerPipeName: railPipeName,
            GuestEtwSessionName: etwSessionName,
            GuestVpnDirectory: vpnDir,
            GuestVpnTunnelFileName: vpnFileName,
            GuestVpnTunnelExecutablePath: vpnExePath,
            GuestVpnAdapterName: vpnAdapterName,
            GuestWinFspInstallDirectory: winFspDir,
            GuestComputerName: computerName);
    }

    public static string GenerateHookStagingDirectory()
    {
        string folderName = $"{PickRandom(s_hookStagingFolderPrefixes)}_{RandomHex(8)}";
        return Path.Combine(HookStagingParentRoot, folderName);
    }

    public static bool IsValidHookStagingDirectory(string? candidatePath) =>
        TryNormalizeHookStagingDirectory(candidatePath, out _);

    public static bool TryNormalizeHookStagingDirectory(string? candidatePath, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            return false;
        }

        string trimmed = candidatePath.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
        string expectedPrefix = HookStagingParentRoot + @"\";
        if (!trimmed.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string leaf = trimmed[expectedPrefix.Length..];
        if (leaf.Length == 0
            || leaf.Contains('\\', StringComparison.Ordinal)
            || leaf.Contains(':', StringComparison.Ordinal)
            || leaf.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        int underscoreIndex = leaf.LastIndexOf('_');
        if (underscoreIndex <= 0 || underscoreIndex > 32 || leaf.Length - underscoreIndex - 1 != 8)
        {
            return false;
        }

        for (int i = 0; i < underscoreIndex; i++)
        {
            if (!char.IsAsciiLetterOrDigit(leaf[i]))
            {
                return false;
            }
        }

        for (int i = underscoreIndex + 1; i < leaf.Length; i++)
        {
            if (!char.IsAsciiHexDigit(leaf[i]))
            {
                return false;
            }
        }

        normalizedPath = HookStagingParentRoot + @"\" + leaf;
        return true;
    }

    public static (string X64FileName, string X86FileName) DeriveHookFileNames(string? stagingDirectory)
    {
        string token = TryExtractHookStagingHexToken(stagingDirectory) ?? RandomHex(8);
        byte[] tokenBytes = Convert.FromHexString(token);

        string x64Stem = s_hookX64Stems[tokenBytes[0] % s_hookX64Stems.Length];
        string x86Stem = s_hookX86Stems[tokenBytes[1] % s_hookX86Stems.Length];
        return ($"{x64Stem}_{token[..4]}.dll", $"{x86Stem}_{token[4..8]}.dll");
    }

    public static IReadOnlyList<string> GetGuestInfrastructureExclusionPrefixes(
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage = null,
        string? hookStagingDirectory = null)
    {
        List<string> prefixes = [];

        void TryAddDirectoryPrefix(string? guestPath, bool isFilePath)
        {
            if (string.IsNullOrWhiteSpace(guestPath))
            {
                return;
            }

            string normalized = guestPath.Trim().Trim('"');
            if (isFilePath)
            {
                string? parent = Path.GetDirectoryName(normalized);
                if (string.IsNullOrWhiteSpace(parent))
                {
                    return;
                }

                normalized = parent;
            }

            string relative = ToRelativeVolumePath(normalized);
            if (string.IsNullOrWhiteSpace(relative))
            {
                return;
            }

            if (!relative.EndsWith('\\'))
            {
                relative += @"\";
            }

            for (int i = 0; i < prefixes.Count; i++)
            {
                if (string.Equals(prefixes[i], relative, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }

            prefixes.Add(relative);
        }

        if (template is not null)
        {
            TryAddDirectoryPrefix(template.GuestAgentExecutablePath, isFilePath: true);
            TryAddDirectoryPrefix(template.GuestVpnDirectory, isFilePath: false);
            TryAddDirectoryPrefix(template.GuestVpnTunnelExecutablePath, isFilePath: true);
            TryAddDirectoryPrefix(template.GuestWinFspInstallDirectory, isFilePath: false);
        }

        if (baseImage is not null)
        {
            TryAddDirectoryPrefix(baseImage.GuestAgentExecutablePath, isFilePath: true);
            TryAddDirectoryPrefix(baseImage.GuestVpnDirectory, isFilePath: false);
            TryAddDirectoryPrefix(baseImage.GuestVpnTunnelExecutablePath, isFilePath: true);
            TryAddDirectoryPrefix(baseImage.GuestWinFspInstallDirectory, isFilePath: false);
        }

        TryAddDirectoryPrefix(hookStagingDirectory, isFilePath: false);
        TryAddDirectoryPrefix(LegacyHookStagingDirectory, isFilePath: false);

        return prefixes;
    }

    public static string ToRelativeVolumePath(string guestAbsolutePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guestAbsolutePath);

        string trimmed = guestAbsolutePath.Trim().Trim('"').Replace('/', '\\');
        if (trimmed.Length >= 3
            && char.IsAsciiLetter(trimmed[0])
            && trimmed[1] == ':'
            && trimmed[2] == '\\')
        {
            trimmed = trimmed[3..];
        }
        else if (trimmed.StartsWith('\\'))
        {
            trimmed = trimmed.TrimStart('\\');
        }

        return trimmed.TrimEnd('\\');
    }

    private static string? TryExtractHookStagingHexToken(string? stagingDirectory)
    {
        if (string.IsNullOrWhiteSpace(stagingDirectory))
        {
            return null;
        }

        string trimmed = stagingDirectory.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
        int lastSep = trimmed.LastIndexOf('\\');
        ReadOnlySpan<char> leaf = lastSep >= 0 ? trimmed.AsSpan(lastSep + 1) : trimmed.AsSpan();
        int underscoreIndex = leaf.LastIndexOf('_');
        if (underscoreIndex < 0 || leaf.Length - underscoreIndex - 1 != 8)
        {
            return null;
        }

        ReadOnlySpan<char> tokenSpan = leaf[(underscoreIndex + 1)..];
        for (int i = 0; i < tokenSpan.Length; i++)
        {
            if (!char.IsAsciiHexDigit(tokenSpan[i]))
            {
                return null;
            }
        }

        return tokenSpan.ToString().ToLowerInvariant();
    }

    private static T PickRandom<T>(T[] items) =>
        items[RandomNumberGenerator.GetInt32(items.Length)];

    private static string RandomHex(int charCount)
    {
        int byteCount = (charCount + 1) / 2;
        Span<byte> bytes = stackalloc byte[byteCount];
        RandomNumberGenerator.Fill(bytes);
        string hex = Convert.ToHexStringLower(bytes);
        return hex.Length == charCount ? hex : hex[..charCount];
    }

    private static string RandomFromAlphabet(string alphabet, int length)
    {
        Span<char> chars = stackalloc char[length];
        for (int i = 0; i < length; i++)
        {
            chars[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        }

        return new string(chars);
    }
}
