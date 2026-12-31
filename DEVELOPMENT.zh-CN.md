[English](DEVELOPMENT.md) | **简体中文**

# 开发指南

本文说明如何配置本地开发环境、从源码构建 Sandvisor、运行自动化测试、打包安装器、扩展多语言翻译以及发布签名版本。

## 环境要求

- Windows 11 x64（22H2 及以上）
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- Visual Studio 2022 或 Build Tools 的「使用 C++ 的桌面开发」工作负载（构建原生 C17 API 钩子 DLL 及测试程序、Native AOT 发布与打包安装器时需要）
- 开启虚拟机平台（Virtual Machine Platform）或 Hyper-V（仅运行真机虚拟化集成测试时需要）

## 从源码构建

以 Release 模式编译整个解决方案：

```powershell
dotnet build Sandvisor.slnx -c Release
```

CI 中会将所有编译警告视为错误。建议在本地使用与 CI 一致的命令验证：

```powershell
dotnet build Sandvisor.slnx -c Release -p:TreatWarningsAsErrors=true
```

## 运行测试

### 常规回归测试套件（无需管理员权限或 Hyper-V）

先编译原生 C17 用户态钩子 DLL 与测试程序，以便运行完整的实时注入集成测试：

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\src\Sandvisor.Hook\scripts\Build-Hook.ps1 -Configuration Release -BuildTests
```

随后运行常规测试套件，涵盖磁盘差分、IPC 通信、沙盒控制、命令行接口、无头命令执行与双向文件复制、图形界面自动化、模板软件商店、SQLite 行为存储、用户态深度 API 追踪、自动更新校验、本机安全加固、多语言目录一致性校验以及 Avalonia 无头界面交互测试：

```powershell
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "Category!=PrivilegedHyperV"
```

### 虚拟化特权测试套件（需要管理员权限与 Hyper-V）

在管理员权限的 PowerShell 中运行真实虚拟机、虚拟网络与离线磁盘压缩测试：

```powershell
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "Category=PrivilegedHyperV"
```

## 打包独立安装包

编译全部 Native AOT 原生二进制并生成带版本号的独立安装器与 SHA-256 校验文件：

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-Installer.ps1 -Version 1.0.0
```

`Build-Installer.ps1` 会发布全部本机 Native AOT 二进制文件（包含位于独立稀疏包子目录的 `ShellExt/Sandvisor.ShellExt.dll` 与 `Assets/`）及沙盒代理，并自动获取、进行 SHA-256 校验与缓存（`artifacts/vendor-cache/`）内置的 WinFsp MSI 和 VPN 隧道运行时组件（`wintun.dll`、`hev-socks5-tunnel.exe`）。本地构建始终保持完全未签名。如需使用本地自签名开发证书测试 Windows 11 资源管理器右键菜单，请运行 `src/Sandvisor.ShellExt/Package/Register-SandvisorShellExt.ps1`。

产物输出至 `artifacts/installer/`：

- `Sandvisor-Setup-<version>-win-x64.exe`
- `SHA256SUMS.txt`

## 新增界面语言

Sandvisor 采用内嵌 JSON 语言包，并支持标准 BCP-47 匹配与 `en-US` 自动回退：

1. 在以下三个目录中参照 `en-US.json` 新增对应的 `<bcp47>.json` 文件（例如 `zh-TW.json`、`ja-JP.json`）：
   - `src/Sandvisor.Core/Localization/Locales/`（`Sandvisor.ShellExt` 会自动链接嵌入该目录中的全部语言包）
   - `src/Sandvisor.App/Localization/AppLocales/`
   - `src/Sandvisor.Setup/Localization/Locales/`
2. 在 `src/Sandvisor.Core/Localization/SandvisorLocalizer.cs` 的 `s_knownLanguageDescriptors` 中注册该语言的标识、本地显示名与区域前缀；若需区分书写脚本（如 `zh-Hant`），同时在 `SetupLoc.s_knownRules` 与 `ShellExtLocalizer.s_knownRules` 中补充前缀规则；并在 `src/Sandvisor.ShellExt/Package/AppxManifest.xml` 的 `<Resources>` 下新增 `<Resource Language="<bcp47>" />`。
3. 运行常规测试套件，本地化一致性测试会自动校验所有语言包的键名完整性与格式化占位符匹配情况。

## 提交 Pull Request 流程

Pull Request 规范、测试要求、文档同步原则以及必填的 AI 辅助开发声明请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 发布版本、代码签名与多渠道分发

- **本地构建保持未签名**：`Build-Installer.ps1` 仅用于本地构建未签名开发安装包（其 `-StageOnly` 与 `-PackOnly` 开关供 CI 将编译与签名步骤隔离）。
- **预发布版本（Pre-release）**：推送带连字符后缀的 SemVer 标签（如 `v1.6.0-rc.1`）会触发 `.github/workflows/release.yml`，通过受保护的 `release-signing` GitHub Environment 对全部暂存 PE 二进制进行签名（`Sandvisor.App.exe`、`Sandvisor.Service.exe`、`sandvisor.exe`、`ShellExt\Sandvisor.ShellExt.dll`、`e_sqlite3.dll`，以及对 `Sandvisor.GuestAgent.exe`、`hev-socks5-tunnel.exe`、`Sandvisor.Hook.x64.dll` 与 `Sandvisor.Hook.x86.dll` 施加不含产品标识的中性元数据签名，四者在主机端验签后于注入虚拟机时经 `PeAuthenticodeStripper` 在内存中剥离签名），通过 `hev-socks5-tunnel.exe` 签后 Authenticode SHA-256 校验门禁，动态打包并签名 `ShellExt\Sandvisor.ShellExt.msix`，再对最终安装器进行签名（保持第三方原有签名不变），随后自动发布为 GitHub **Pre-release**，不会覆盖 `Latest` 稳定版。
- **正式版本**：推送不带后缀的正式标签（如 `v1.6.0`）会执行相同的校验与签名流程，并自动更新为 `Latest` 正式版。
- **自动更新清单发布**：签名正式版或预发布版推送到 GitHub Releases 后，串行执行的 `publish-update-manifest` 任务会按 SemVer 2.0.0 单调递增校验同步更新 `gh-pages` 分支上的 `updates/prerelease.json`（正式版同时更新 `updates/stable.json`）。之后编辑已发布版本的说明会触发 `.github/workflows/sync-release-notes.yml`，把新内容写入仍指向该版本的清单的 `releaseNotes` 字段。在该 workflow 加入之前打 tag 的版本，可手动运行它并填写 `version` 来同步。
- **Cloudflare R2 正式版镜像（Microsoft Store 直链 CDN）**：仅针对已发布的正式稳定版，`release.yml` 会通过受保护的 `release-cdn` GitHub Environment 调用 `.github/workflows/sync-r2-release.yml`，本地通过 `SHA256SUMS.txt` 复验安装包 SHA-256、仅以不可变保护上传 `v<version>/Sandvisor-Setup-<version>-win-x64.exe` 至 Cloudflare R2（`https://dl.sandvisor.app`；`SHA256SUMS.txt` 保留在 GitHub Releases），并自动验证公网返回无跳转 `200 OK`。该工作流也支持通过 `workflow_dispatch` 手动补同步已发布的正式版标签（无需重新签名）。
- **WinGet 自动发布**：正式稳定版发布后，`release.yml` 会通过受保护的 `winget-publish` GitHub Environment 调用 `.github/workflows/publish-winget.yml`，使用版本固定且经 SHA-256 校验的 `komac` 自动生成并向 `microsoft/winget-pkgs` 提交多文件 Manifest 更新。详见 [docs/winget/release-checklist.md](docs/winget/release-checklist.md)。
- **Microsoft Store 自动提审**：在 R2 镜像完成正式版直链 `200 OK` 校验后，`release.yml` 会通过受保护的 `store-publish` GitHub Environment 调用 `.github/workflows/publish-microsoft-store.yml`，使用经 Authenticode 校验的固定版本 `msstore-cli` 与无密钥 GitHub Actions OIDC 更新 `x64` EXE 包地址并自动提交至 Microsoft Partner Center。详见 [docs/store/release-checklist.md](docs/store/release-checklist.md)。
- **每日软件商店目录同步**：`.github/workflows/catalog-sync.yml` 每日定时（亦支持带可选 `refresh_icons` 与 `strict_validation` 参数的 `workflow_dispatch` 手动触发）通过 `scripts/Sync-SoftwareCatalog.ps1` 与 `scripts/sync_catalog_assets.py` 对照微软签名的 `source2.msix` 校验全部 257 个精选 WinGet ID（最多容忍 10 个上游暂时下架包并输出工作流告警、从发布清单中剔除，超过阈值或启用 `strict_validation` 时中止发布），采集官方多语言描述/元数据及规范化、经 SHA-256 校验的 64×64 PNG 图标并发布至 `gh-pages` 的 `catalog/v2/` 目录，自动清理已移除应用的孤立图标，同时维持旧版 `catalog/v1/manifest.json` 中的 `latestVersion` 更新以兼容历史版本客户端。
- **手动触发测试包**：也可以在 `main` 分支通过 `workflow_dispatch` 手动触发 `.github/workflows/release.yml` 构建，仅上传签名测试产物供下载（或关闭 `sign` 生成未签名测试产物；未签名构建不允许发布为 GitHub Release）。若目标提交已通过 `ci-gate`，工作流会自动跳过重复的回归测试。
