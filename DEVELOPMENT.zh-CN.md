[English](DEVELOPMENT.md) | **简体中文**

# 开发指南

本文说明如何配置本地开发环境、从源码构建 Sandvisor、运行自动化测试、打包安装器、扩展多语言翻译以及发布签名版本。

## 环境要求

- Windows 11 x64（22H2 及以上）
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- Visual Studio 2022 或 Build Tools 的「使用 C++ 的桌面开发」工作负载（构建原生 C17 API 挂钩 DLL 及测试程序、Native AOT 发布与打包安装器时需要）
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

先编译原生 C17 用户态挂钩 DLL 与测试程序，以便运行完整的实时注入集成测试：

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\src\Sandvisor.Hook\scripts\Build-Hook.ps1 -Configuration Release -BuildTests
```

安装程序测试会运行原生安装外壳及其测试工具，因此也需要先编译它们：

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\src\Sandvisor.Sfx\scripts\Build-Sfx.ps1 -Configuration Release -BuildTests
```

再下载一次 7-Zip 库。导出衍生物需要它，下一次编译会把它复制到服务程序旁。脚本会校验 SHA-256，不会安装任何内容：

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Get-SevenZip.ps1
```

随后运行常规测试。测试覆盖磁盘存储、IPC 通信、沙盒控制、命令行、`exec` 与 `cp`、界面自动化和软件商店。行为记录存储、API 追踪、行为检测与评分、自动更新、本机安全、多语言目录以及 Avalonia 界面也在其中：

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

`Build-Installer.ps1` 会发布全部本机 Native AOT 程序与沙盒代理。`ShellExt/Sandvisor.ShellExt.dll` 与 `Assets/` 放在单独的子目录中。脚本还会下载内置的 WinFsp MSI、VPN 隧道组件（`wintun.dll`、`hev-socks5-tunnel.exe`）与 7-Zip 库（`7z.dll`），校验 SHA-256，并缓存到 `artifacts/vendor-cache/`。随后，它把安装器与全部载荷文件压缩为一份 LZMA2 归档，并装入原生的 `Sandvisor.Sfx` 外壳。本地构建始终不带签名。如需使用本地自签名开发证书测试 Windows 11 资源管理器右键菜单，请运行 `src/Sandvisor.ShellExt/Package/Register-SandvisorShellExt.ps1`。

产物输出至 `artifacts/installer/`：

- `Sandvisor-Setup-<version>-win-x64.exe`
- `SHA256SUMS.txt`

## 新增界面语言

Sandvisor 采用内嵌 JSON 语言包，并支持标准 BCP-47 匹配与 `en-US` 自动回退：

1. 在以下三个目录中参照 `en-US.json` 新增对应的 `<bcp47>.json` 文件（例如 `zh-TW.json`、`ja-JP.json`）：
   - `src/Sandvisor.Core/Localization/Locales/`（`Sandvisor.ShellExt` 会自动链接嵌入该目录中的全部语言包）
   - `src/Sandvisor.App/Localization/AppLocales/`
   - `src/Sandvisor.Setup/Localization/Locales/`
2. 在 `src/Sandvisor.Core/Localization/SandvisorLocalizer.cs` 的 `s_knownLanguageDescriptors` 中添加语言代码、显示名称与区域前缀。如果该语言需要区分书写形式（如 `zh-Hant`），还需在 `SetupLoc.s_knownRules` 与 `ShellExtLocalizer.s_knownRules` 中添加前缀规则。最后在 `src/Sandvisor.ShellExt/Package/AppxManifest.xml` 的 `<Resources>` 下添加 `<Resource Language="<bcp47>" />`。
3. 运行常规测试套件，本地化一致性测试会自动校验所有语言包的键名完整性与格式化占位符匹配情况。

## 提交 Pull Request 流程

Pull Request 规范、测试要求、文档同步原则以及必填的 AI 辅助开发声明请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 发布版本、代码签名与多渠道分发

- **本地构建保持未签名**：`Build-Installer.ps1` 只生成未签名的安装包，供开发和测试使用。CI 使用其 `-StageOnly`、`-StageSupportOnly`、`-BuildSetupOnly` 与 `-PackOnly -UseStagedSetup` 开关，把编译步骤与签名步骤分开。
- **预发布版本（Pre-release）**：推送带后缀的 SemVer 标签（如 `v1.6.0-rc.1`）会启动 `.github/workflows/release.yml`。所有签名都在受保护的 `release-signing` GitHub Environment 中进行，第三方原有签名保持不变。工作流签名 `Sandvisor.App.exe`、`Sandvisor.Service.exe`、`sandvisor.exe`、`ShellExt\Sandvisor.ShellExt.dll`、`e_sqlite3.dll` 与 `7z.dll`。它也签名 `Sandvisor.GuestAgent.exe`、`hev-socks5-tunnel.exe`、`Sandvisor.Hook.x64.dll` 与 `Sandvisor.Hook.x86.dll`，但签名中不附带产品说明与网址。本机先验证这四个文件的签名，再由 `PeAuthenticodeStripper` 在内存中去除签名，然后才送入虚拟机。签名完成后，工作流校验 `hev-socks5-tunnel.exe` 的 Authenticode SHA-256（计算时不包括签名本身），再打包并签名 `ShellExt\Sandvisor.ShellExt.msix`。内部安装器在打包前签名，最终安装包在打包后签名。结果发布为 GitHub **Pre-release**，不会替换 `Latest`。
- **正式版本**：推送不带后缀的正式标签（如 `v1.6.0`）会执行相同的校验与签名流程，并自动更新为 `Latest` 正式版。
- **自动更新清单发布**：签名版本发布到 GitHub Releases 后，`publish-update-manifest` 任务更新 `gh-pages` 分支上的 `updates/prerelease.json`。正式版还会更新 `updates/stable.json`。该任务一次只运行一个，并按 SemVer 2.0.0 规则拒绝用旧版本替换新版本。以后如果编辑已发布版本的说明，`.github/workflows/sync-release-notes.yml` 会把新内容写入仍指向该版本的更新清单的 `releaseNotes` 字段。对于在该工作流加入之前打标签的版本，可以手动启动它，并填写 `version` 参数。
- **Cloudflare R2 正式版镜像（Microsoft Store 直链 CDN）**：此步骤只用于已发布的正式版。`release.yml` 在受保护的 `release-cdn` GitHub Environment 中调用 `.github/workflows/sync-r2-release.yml`。工作流先用 `SHA256SUMS.txt` 校验安装包，再把 `v<version>/Sandvisor-Setup-<version>-win-x64.exe` 上传到 Cloudflare R2（`https://dl.sandvisor.app`）。已上传的文件不会被覆盖，`SHA256SUMS.txt` 仍保留在 GitHub Releases。最后，工作流确认公开地址直接返回 `200 OK`，没有跳转。也可以通过 `workflow_dispatch` 手动上传已发布的正式版，无需重新签名。
- **WinGet 自动发布**：正式版发布后，`release.yml` 在受保护的 `winget-publish` GitHub Environment 中调用 `.github/workflows/publish-winget.yml`。工作流使用版本固定且经过 SHA-256 校验的 `komac` 生成清单，并提交到 `microsoft/winget-pkgs`。详见 [docs/winget/release-checklist.md](docs/winget/release-checklist.md)。
- **Microsoft Store 自动提交**：R2 镜像对正式版返回 `200 OK` 后，此步骤才会开始。`release.yml` 在受保护的 `store-publish` GitHub Environment 中调用 `.github/workflows/publish-microsoft-store.yml`。工作流使用版本固定且经过 Authenticode 校验的 `msstore-cli`，并通过 GitHub Actions OIDC 登录，因此不需要保存密钥。它更新 `x64` EXE 安装包地址，并提交到 Microsoft Partner Center。详见 [docs/store/release-checklist.md](docs/store/release-checklist.md)。
- **每日软件商店目录同步**：`.github/workflows/catalog-sync.yml` 每天自动运行，也可以通过 `workflow_dispatch` 手动启动，并选择 `refresh_icons` 与 `strict_validation` 参数。它使用 `scripts/Sync-SoftwareCatalog.ps1` 与 `scripts/sync_catalog_assets.py`，对照微软签名的 `source2.msix` 检查全部 257 个精选 WinGet ID。最多允许 10 个软件包在来源中缺失，这些软件包不会写入发布的目录，工作流会显示警告。缺失更多时，或启用 `strict_validation` 后有任何缺失时，运行会停止。工作流收集官方说明与 64×64 PNG 图标，用 SHA-256 校验图标，再发布到 `gh-pages` 的 `catalog/v2/` 目录。已移除应用的图标会被删除。为了兼容旧版客户端，它还会更新 `catalog/v1/manifest.json` 中的 `latestVersion`。
- **手动生成测试包**：也可以在 `main` 分支通过 `workflow_dispatch` 启动 `.github/workflows/release.yml`，生成带签名的测试包。设置 `sign=false` 时，测试包不带签名，也不能发布为 GitHub Release。如果目标提交已经通过 `ci-gate`，工作流不会重复运行回归测试。
