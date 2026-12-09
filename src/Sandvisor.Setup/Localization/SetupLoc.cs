using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.Setup.Engine;

namespace Sandvisor.Setup.Localization;

public sealed class SetupLoc : ObservableObject
{
    private bool _isChinese;

    public SetupLoc(string? initialLanguage = null)
    {
        if (!string.IsNullOrWhiteSpace(initialLanguage))
        {
            _isChinese = initialLanguage.StartsWith("zh", StringComparison.OrdinalIgnoreCase);
        }
        else
        {
            _isChinese = CultureInfo.CurrentUICulture.Name.StartsWith("zh", StringComparison.OrdinalIgnoreCase);
        }
    }

    public bool IsChinese
    {
        get => _isChinese;
        set
        {
            if (SetProperty(ref _isChinese, value))
            {
                OnPropertyChanged(string.Empty);
            }
        }
    }

    public string CurrentLanguageCode => _isChinese ? "zh-CN" : "en-US";

    public string WindowTitle => _isChinese ? "Sandvisor 安装程序" : "Sandvisor Setup";

    public string ProductName => InstallerEngine.ProductName;

    public string LanguageSwitchLabel => _isChinese ? "EN" : "中文";

    public string LanguageSwitchTooltip => _isChinese ? "Switch to English" : "切换为中文";

    public string ThemeSwitchTooltip => _isChinese ? "切换浅色/深色主题" : "Toggle light or dark theme";

    public string CloseTooltip => _isChinese ? "关闭" : "Close";

    public string BrowseFolderTooltip => _isChinese ? "选择安装目录" : "Browse install folder";

    public string InstallLocationLabel => _isChinese ? "安装位置" : "Install location";

    public string OptionContextMenu => _isChinese
        ? "添加资源管理器右键菜单"
        : "Add File Explorer context menu";

    public string OptionShortcuts => _isChinese
        ? "创建桌面和开始菜单快捷方式"
        : "Create Desktop and Start Menu shortcuts";

    public string ActionInstall => _isChinese ? "安装" : "Install";

    public string ActionUpgrade => _isChinese ? "升级" : "Upgrade";

    public string ActionRepair => _isChinese ? "修复" : "Repair";

    public string ActionReinstall => _isChinese ? "重新安装" : "Reinstall";

    public string ActionUninstall => _isChinese ? "卸载" : "Uninstall";

    public string ActionBack => _isChinese ? "返回" : "Back";

    public string ActionCancel => _isChinese ? "取消" : "Cancel";

    public string ActionLaunch => _isChinese ? "启动 Sandvisor" : "Launch Sandvisor";

    public string ActionDone => _isChinese ? "完成" : "Done";

    public string ActionClose => _isChinese ? "关闭" : "Close";

    public string ActionTryAgain => _isChinese ? "重试" : "Try again";

    public string ActionDetails => _isChinese ? "查看详情" : "Details";

    public string ActionRecheck => _isChinese ? "重新检测" : "Re-check";

    public string CopyCommandTooltip => _isChinese ? "复制命令" : "Copy command";

    public string CopiedCommandTooltip => _isChinese ? "已复制" : "Copied";

    public string PrerequisitesModalTitle => _isChinese ? "系统环境检测" : "System requirements";

    public string PrerequisitesRequiredSection => _isChinese ? "必要条件" : "Required";

    public string PrerequisitesRecommendedSection => _isChinese ? "建议配置" : "Recommended";

    public string InstallBlockedTooltip => _isChinese
        ? "请先满足全部必要系统条件后再安装"
        : "Resolve all required system checks before installing";

    public string UninstallTitle => _isChinese ? "卸载 Sandvisor" : "Uninstall Sandvisor";

    public string UninstallDescription => _isChinese
        ? "将移除 Sandvisor 应用程序、Windows 服务、快捷方式及资源管理器右键菜单。"
        : "Sandvisor, its Windows service, shortcuts, and File Explorer context menu will be removed.";

    public string OptionPurgeData => _isChinese
        ? @"删除沙盒数据与基础镜像 (C:\ProgramData\Sandvisor)"
        : @"Remove sandbox data and base images (C:\ProgramData\Sandvisor)";

    public string OptionPurgeDataHint => _isChinese
        ? "保持未勾选以保留您的 Windows 基础镜像与持久化沙盒。"
        : "Leave unchecked to preserve your Windows base images and persistent sandboxes.";

    public string ProgressInstallingTitle => _isChinese ? "正在安装 Sandvisor..." : "Installing Sandvisor...";

    public string ProgressUpgradingTitle => _isChinese ? "正在升级 Sandvisor..." : "Upgrading Sandvisor...";

    public string ProgressRepairingTitle => _isChinese ? "正在修复 Sandvisor..." : "Repairing Sandvisor...";

    public string ProgressReinstallingTitle => _isChinese ? "正在重新安装 Sandvisor..." : "Reinstalling Sandvisor...";

    public string ProgressUninstallingTitle => _isChinese ? "正在卸载 Sandvisor..." : "Removing Sandvisor...";

    public string CompleteInstalledTitle => _isChinese ? "Sandvisor 已就绪" : "Sandvisor is ready";

    public string CompleteRemovedTitle => _isChinese ? "Sandvisor 已移除" : "Sandvisor has been removed";

    public string CompleteRemovedDataKept => _isChinese
        ? @"程序文件与服务已移除，C:\ProgramData\Sandvisor 中的数据已保留。"
        : @"Program files and services removed. Data in C:\ProgramData\Sandvisor was preserved.";

    public string CompleteRemovedDataPurged => _isChinese
        ? "程序文件、服务及沙盒数据已全部移除。"
        : "Program files, services, and sandbox data have been removed.";

    public string ErrorInstallTitle => _isChinese ? "安装未能完成" : "Installation failed";

    public string ErrorUninstallTitle => _isChinese ? "卸载未能完成" : "Uninstall failed";

    public string RollbackSucceededNote => _isChinese
        ? "已自动回滚并恢复先前的 Sandvisor 安装状态。"
        : "Previous Sandvisor installation was automatically restored.";

    public string RollbackPartialNote => _isChinese
        ? "尝试自动回滚时遇到部分错误，请检查服务与安装目录状态。"
        : "Automatic rollback encountered errors; verify the service and install directory.";

    public string FormatInstalledVersion(string? installedVersion, string targetVersion)
    {
        if (string.IsNullOrWhiteSpace(installedVersion))
        {
            return $"v{targetVersion}";
        }

        bool sameVersion = InstallerEngine.CompareVersions(installedVersion, targetVersion) == 0;

        if (sameVersion)
        {
            return _isChinese
                ? $"已安装 v{targetVersion}"
                : $"Installed v{targetVersion}";
        }

        return _isChinese
            ? $"已安装 v{installedVersion} → v{targetVersion}"
            : $"Installed v{installedVersion} → v{targetVersion}";
    }

    internal string FormatPrerequisiteSummary(PrerequisiteReport report)
    {
        if (!report.CanInstall)
        {
            return _isChinese
                ? $"有 {report.FailedRequiredCount} 项必要条件未满足"
                : report.FailedRequiredCount == 1
                    ? "1 requirement not met"
                    : $"{report.FailedRequiredCount} requirements not met";
        }

        if (report.HasWarnings)
        {
            return _isChinese
                ? $"满足安装条件，有 {report.WarningCount} 项建议"
                : report.WarningCount == 1
                    ? "Ready to install, 1 recommendation"
                    : $"Ready to install, {report.WarningCount} recommendations";
        }

        return _isChinese
            ? "系统满足全部安装条件"
            : "System meets all requirements";
    }

    internal string FormatPrerequisiteTitle(PrerequisiteItem item)
    {
        if (!_isChinese)
        {
            return item.Title;
        }

        return item.Id switch
        {
            PrerequisiteCheckId.WindowsVersion => "Windows 11（64 位）",
            PrerequisiteCheckId.HardwareVirtualization => "硬件虚拟化",
            PrerequisiteCheckId.VirtualMachinePlatform => "虚拟机平台",
            PrerequisiteCheckId.VirtualNetworking => "虚拟网络",
            PrerequisiteCheckId.WindowsComponents => "Windows 磁盘与窗口组件",
            PrerequisiteCheckId.InstallDriveSpace => "安装磁盘空间",
            PrerequisiteCheckId.SandboxStorageSpace => "沙盒存储空间",
            PrerequisiteCheckId.NatAndFirewall => "网络共享与防火墙",
            PrerequisiteCheckId.SystemMemory => "系统内存",
            PrerequisiteCheckId.GpuAcceleration => "显卡加速",
            _ => item.Title,
        };
    }

    internal string FormatPrerequisiteDetail(PrerequisiteItem item)
    {
        if (!_isChinese)
        {
            return item.Detail;
        }

        return item.Reason switch
        {
            PrerequisiteReason.Passed => item.Id switch
            {
                PrerequisiteCheckId.WindowsVersion => $"Windows 11 x64（版本 {item.OsBuildNumber}）",
                PrerequisiteCheckId.HardwareVirtualization => "硬件虚拟化与 Windows 虚拟化引擎已启用",
                PrerequisiteCheckId.VirtualMachinePlatform => "虚拟机平台与主机计算服务已就绪",
                PrerequisiteCheckId.VirtualNetworking => "主机虚拟网络服务可用",
                PrerequisiteCheckId.WindowsComponents => "所需的 Windows 磁盘与窗口组件完整",
                PrerequisiteCheckId.InstallDriveSpace => $"{item.DriveLabel} 盘可用空间 {PrerequisiteChecker.FormatBytes(item.MeasuredBytes)}",
                PrerequisiteCheckId.SandboxStorageSpace => $"{item.DriveLabel} 盘可用空间 {PrerequisiteChecker.FormatBytes(item.MeasuredBytes)}，可用于存放镜像和沙盒",
                PrerequisiteCheckId.NatAndFirewall => "网络共享与 Windows 防火墙服务正常",
                PrerequisiteCheckId.SystemMemory => $"已检测到 {PrerequisiteChecker.FormatBytes(item.MeasuredBytes)} 内存",
                PrerequisiteCheckId.GpuAcceleration => $"检测到 {item.DeviceCount} 个兼容显卡，支持沙盒硬件加速",
                _ => item.Detail,
            },
            PrerequisiteReason.WindowsUnsupportedArchitecture => $"需要 64 位 x64 版 Windows 11（当前为 {item.DetectedArchitecture}）",
            PrerequisiteReason.WindowsBuildTooOld => $"需要 Windows 11 版本 22000 或更高（当前为 {item.OsBuildNumber}）",
            PrerequisiteReason.VirtualizationUnsupportedArchitecture => "需要支持硬件虚拟化的 64 位 x64 处理器",
            PrerequisiteReason.VirtualizationDriverNotRunning => "Windows 虚拟化驱动未运行，请启用虚拟机平台后重启电脑",
            PrerequisiteReason.HypervisorNotRunning => "硬件虚拟化已开启，但 Windows 虚拟化引擎未启动，请以管理员身份运行下方命令后重启电脑",
            PrerequisiteReason.NestedVirtualizationUnavailable => "当前运行在未开启嵌套虚拟化的虚拟机中，请在宿主机启用嵌套虚拟化或在物理电脑上安装",
            PrerequisiteReason.BiosVirtualizationDisabled => "BIOS 或 UEFI 中尚未开启硬件虚拟化（Intel VT-x 或 AMD-V），请进入主板设置开启后重启电脑",
            PrerequisiteReason.SlatNotSupported => "处理器不支持二级地址转换（SLAT），无法运行硬件隔离沙盒",
            PrerequisiteReason.VirtualMachinePlatformMissing => "尚未启用 Windows 虚拟机平台，请以管理员身份运行下方命令后重启电脑",
            PrerequisiteReason.VmComputeDisabled => "Hyper-V 主机计算服务已被禁用，请先恢复启用",
            PrerequisiteReason.HvSocketControlNotRunning => "虚拟机通信驱动未运行，请启用虚拟机平台后重启电脑",
            PrerequisiteReason.VirtualNetworkingMissing => "缺少 Windows 虚拟网络组件，请启用虚拟机平台后重启电脑",
            PrerequisiteReason.HnsDisabled => "主机网络服务已被禁用，请先恢复启用",
            PrerequisiteReason.WindowsComponentsMissing => $"缺少必要的 Windows 系统文件（{item.MissingComponents}），请修复系统文件后重试",
            PrerequisiteReason.InstallDriveUnavailable => "无法访问所选的安装磁盘，请选择有效的本地磁盘路径",
            PrerequisiteReason.InstallDriveLowSpace => $"{item.DriveLabel} 盘仅剩 {PrerequisiteChecker.FormatBytes(item.MeasuredBytes)} 可用空间（至少需要 500 MB）",
            PrerequisiteReason.SandboxStorageUnavailable => @"无法检测 C:\ProgramData 的可用空间",
            PrerequisiteReason.SandboxStorageLowSpace => $"{item.DriveLabel} 盘仅剩 {PrerequisiteChecker.FormatBytes(item.MeasuredBytes)} 可用空间（建议预留 20 GB 或以上）",
            PrerequisiteReason.NatFirewallBfeDisabled => "基础筛选引擎服务已被禁用，可能影响沙盒网络隔离与上网功能",
            PrerequisiteReason.NatFirewallSharedAccessDisabled => "Internet 连接共享服务已被禁用，沙盒可能无法访问外网",
            PrerequisiteReason.NatFirewallComponentsMissing => "Windows 防火墙或网络共享服务未运行，沙盒上网或网络隔离规则可能受限",
            PrerequisiteReason.SystemMemoryUnknown => "无法检测系统内存大小，建议配备 8 GB 或以上内存",
            PrerequisiteReason.SystemMemoryLow => $"当前内存为 {PrerequisiteChecker.FormatBytes(item.MeasuredBytes)}（建议配备 8 GB 或以上内存以流畅运行沙盒）",
            PrerequisiteReason.GpuAccelerationUnavailable => "未检测到支持虚拟化加速的显卡，沙盒将使用软件渲染",
            _ => item.Detail,
        };
    }

    internal string FormatStep(SetupStep step)
    {
        return step switch
        {
            SetupStep.ValidatingPayload => _isChinese ? "正在检查安装包..." : "Validating installer payload...",
            SetupStep.ExtractingFiles => _isChinese ? "正在解压文件..." : "Extracting files...",
            SetupStep.VerifyingIntegrity => _isChinese ? "正在校验文件完整性..." : "Verifying file integrity...",
            SetupStep.StoppingProcesses => _isChinese ? "正在关闭运行中的 Sandvisor..." : "Stopping Sandvisor...",
            SetupStep.StoppingActiveSandboxes => _isChinese
                ? "正在安全关闭运行中的沙盒并停止服务..."
                : "Safely shutting down active sandboxes and stopping service...",
            SetupStep.StoppingService => _isChinese ? "正在停止 SandvisorService..." : "Stopping SandvisorService...",
            SetupStep.BackingUpPrevious => _isChinese ? "正在备份现有版本..." : "Backing up previous installation...",
            SetupStep.DeployingFiles => _isChinese ? "正在部署程序文件..." : "Deploying application files...",
            SetupStep.RegisteringService => _isChinese ? "正在注册 Windows 服务..." : "Registering Windows Service...",
            SetupStep.StartingService => _isChinese ? "正在启动 SandvisorService..." : "Starting SandvisorService...",
            SetupStep.ConfiguringSystem => _isChinese ? "正在配置系统与环境变量..." : "Configuring system registration...",
            SetupStep.CreatingShortcuts => _isChinese ? "正在创建快捷方式..." : "Creating shortcuts...",
            SetupStep.RegisteringContextMenu => _isChinese ? "正在注册右键菜单..." : "Adding File Explorer context menu...",
            SetupStep.RollingBack => _isChinese ? "正在回滚更改..." : "Rolling back changes...",
            SetupStep.RemovingService => _isChinese ? "正在停止并移除 SandvisorService..." : "Removing SandvisorService...",
            SetupStep.RemovingContextMenu => _isChinese ? "正在移除右键菜单..." : "Removing File Explorer context menu...",
            SetupStep.RemovingShortcuts => _isChinese ? "正在移除快捷方式..." : "Removing shortcuts...",
            SetupStep.RemovingRegistry => _isChinese ? "正在清理注册表与 PATH..." : "Cleaning up system registration...",
            SetupStep.RemovingFiles => _isChinese ? "正在移除程序文件..." : "Removing program files...",
            SetupStep.RemovingData => _isChinese ? "正在删除沙盒数据与基础镜像..." : "Removing sandbox data and base images...",
            SetupStep.Completed => _isChinese ? "完成" : "Done",
            _ => string.Empty,
        };
    }
}
