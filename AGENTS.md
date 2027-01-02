# AGENTS.md

Condensed index, codebase map, and engineering rules for coding agents working on **Sandvisor** (Apache-2.0 Windows 11 hardware-isolated application sandbox built on Hyper-V HCS/HCN, Native AOT `.NET 10` / `C# 14`, and Avalonia 12).

- **Build Baseline**: `Sandvisor.slnx`, `Directory.Build.props` (`net10.0-windows`, `LangVersion=14`, `Nullable=enable`, `AnalysisLevel=10.0-recommended`, `EnforceCodeStyleInBuild=true`, `BuiltInComInteropSupport=false`), `Directory.Packages.props` (Central Package Management), `.editorconfig` (UTF-8, LF, 4-space C#, 2-space XAML/XML).
- **Skills**: Project skills live in `.claude/skills/` (indexed by `.agents/skills.json`). Read the relevant `SKILL.md` **before** editing that area.

---

## 1. Skill & Reference Routing (Read Before Editing)

| Task / Area | Read First |
| --- | --- |
| Any C# code, MSBuild, `.editorconfig`, Native AOT, P/Invoke, COM, HCS/HCN | `.claude/skills/dotnet10-coding-standards/SKILL.md` |
| Native C17 hook DLL (`src/Sandvisor.Hook`), Zydis, SEH, CFG/CET/SAFESEH | `.claude/skills/msvc-c17-coding-standards/SKILL.md` |
| Desktop or installer UI (`Sandvisor.UI`, `Sandvisor.App`, `Sandvisor.Setup`), styles, icons, UX copy, locales | `.claude/skills/sandvisor-ui/SKILL.md` + `.claude/skills/ui-icons/SKILL.md` (add `.claude/skills/impeccable/SKILL.md` only for requested visual critique or redesign) |
| Automated tests (`tests/Sandvisor.Tests`) | `.claude/skills/sandvisor-testing/SKILL.md` |
| Comprehensive live full-functionality E2E testing on the local Windows 11 host *(ONLY when explicitly requested by the user; do NOT load for normal dev or xUnit tests)* | `.claude/skills/sandvisor-live-e2e-regression/SKILL.md` |
| Versioning, GitHub Release notes, `state.json`, SQLite telemetry schema, VHDX chains, GuestAgent updates, `.vmrs` saved state, `Sandvisor.Setup` upgrades | `.claude/skills/sandvisor-upgrade-lifecycle/SKILL.md` |
| Preparing, reviewing, or opening any Pull Request | `.claude/skills/sandvisor-pr-workflow/SKILL.md` + `.github/PULL_REQUEST_TEMPLATE.md` + `CONTRIBUTING.md` |
| Architecture whitepapers & technical docs (`docs/*.md`, `docs/architecture/*.md`, SVGs) | `.claude/skills/technical-architecture-writing/SKILL.md` + `.claude/skills/humanizer/SKILL.md` + `.claude/skills/ui-icons/SKILL.md` |
| Web/marketing landing pages only *(do not apply to Avalonia desktop UI)* | `.claude/skills/taste-skill/SKILL.md` |
| Build, security & architecture references | `DEVELOPMENT.md`, `SECURITY.md`, `docs/architecture/README.md`, `docs/feature-list.md` |

---

## 2. Codebase Map

### Projects (`Sandvisor.slnx`)

| Project | Output / AOT | Responsibility & Key Folders |
| --- | --- | --- |
| `src/Sandvisor.Core` | Library (`IsAotCompatible`) | Shared models, IPC/Plan 9/HvSocket/GUI protocols, Win32/HCS/HCN/VHDX/WFP interop, storage, GPU-PV cache, auto-update client, embedded AI skills, Software Store catalog client, safety scoring, AI model clients & report engine, static file analysis, SemVer, localization (`Detection/`, `Diagnostics/`, `Interop/`, `Localization/`, `Models/`, `Networking/`, `Protocols/`, `Shell/`, `Skills/`, `Software/`, `StaticAnalysis/`, `Storage/`, `Updates/`, `Versioning/`, `Virtualization/`) |
| `src/Sandvisor.Matcher` | Library (`IsAotCompatible`) | Detection rule engine and embedded JSON rule packs with 4-locale rule text (`Matching/`, `OpenRules/`, `Rules/`) |
| `src/Sandvisor.Service` | Exe (`PublishAot`) | `LocalSystem` Windows Service: Named Pipe IPC server, UAC admin leases, VM/template/base-image & Software Store orchestration, headless `exec`/`cp` & GUI automation routing, Warm Standby pool, VPN bridge, SQLite telemetry & VHDX offline differ, detection pipeline & process trust, update staging (`Detection/`, `Diagnostics/`, `Hosting/`, `Ipc/`, `Networking/`, `Orchestration/`, `Telemetry/`) |
| `src/Sandvisor.GuestAgent` | WinExe (`PublishAot`) | In-guest agent: HvSocket control server, RAIL process launcher & RDP bridge, Plan 9 WinFsp mount host, guest VPN & GPU driver service, headless exec/cp & WinGet software manager, interactive `--gui-helper` & one-shot `SYSTEM+UIAccess` UAC automation worker, ETW kernel behavior telemetry, API hook injection & ring consumer (`Gui/`, `Hooks/`, `Resources/`, `Services/`, `Telemetry/`, `WinFsp/`) |
| `src/Sandvisor.Cli` | Exe (`PublishAot`) | Full-featured English CLI (`sandvisor.exe`) for sandbox lifecycle, headless `exec`/`cp`, multi-sandbox `gui`/`gui uac`, telemetry, templates, AI skill management, diagnostics, and shell menu registration (`Commands/`, `Infrastructure/`, `Program.cs`) |
| `src/Sandvisor.UI` | Library (`IsAotCompatible`) | Standalone AOT-compatible Avalonia design system: tokens, motion, per-control styles, reusable primitives (`Controls/`, `Themes/SandvisorTheme.axaml`, `Themes/Tokens.axaml`, `Themes/Motion.axaml`, `Themes/Controls/`) |
| `src/Sandvisor.App` | WinExe (`PublishAot`) | Thin zero-Avalonia Win32 tray daemon + on-demand `--ui` Avalonia 12 app, out-of-process RAIL seamless window host, Behavior Inspector, Win11 toasts (`Controls/`, `Inspector/`, `Localization/`, `Rail/`, `Services/`, `Styles/`, `Tray/`, `ViewModels/`, `Views/`) |
| `src/Sandvisor.Setup` | WinExe (`PublishAot`) | Manifest-verified installer (runs inside the `Sandvisor.Sfx` wrapper), upgrader (`--update`), uninstaller, prerequisite checker, SCM & rollback engine (`Engine/`, `Interop/`, `Localization/`, `Styles/`, `ViewModels/`, `Views/`) |
| `src/Sandvisor.ShellExt` | Native DLL (`PublishAot`) | Windows 11 modern sparse-MSIX File Explorer `IExplorerCommand` COM extension (`ComExports.cs`, `ComInterfaces.cs`, `SandvisorExplorerCommands.cs`, `ShellExtLocalizer.cs`, `Package/AppxManifest.xml`) |
| `src/Sandvisor.Hook` | Native C17 DLL (x64 & x86) | Zero-CRT, `ntdll.lib`-only injected user-mode API tracing engine (`Sandvisor.Hook.x64.dll`, `Sandvisor.Hook.x86.dll`) with ordinal-only `@1` (`NONAME`) neutral exports (`src/sv_hook_x64.def`, `src/sv_hook_x86.def`), Hook ABI v2 opaque magics, Early-Bird APC self-defense (`LdrAddRefDll` pinning, bootstrap/stub self-erasure, `NtProtectVirtualMemory` & `NtUnmapViewOfSection(Ex)` self-protection), adaptive ring buffer, TLV v2 encoder, Go `.gopclntab` & deep `.NET` hooks, and hardened x64 `ProcessInstrumentationCallback` (`src/`, `include/`, `scripts/Build-Hook.ps1`) |
| `src/Sandvisor.Sfx` | Native C17 EXE (x64, not in `Sandvisor.slnx`) | Zero-CRT self-extracting wrapper around `Sandvisor.Setup` and the payload, deterministic LZMA2 packer, and native tests (`src/`, `include/`, `tests/`, `third_party/`, `scripts/Build-Sfx.ps1`) |
| `tools/Sandvisor.HookGen` | Generator CLI (`net10.0`) | Code generator & `--check` parity verifier reading `specs/hooks/` to emit C17 hook IDs, GuestAgent TLV metadata, and test coverage manifest |
| `tests/Sandvisor.Tests` | xUnit v3 | Integration-first regression, Avalonia headless UI, live x64/WoW64 hook injection, and privileged Hyper-V suites (`Integration/`, `Helpers/`, `TestAppBuilder.cs`) |

### Subsystem Quick Lookup

| Subsystem | Key Files |
| --- | --- |
| IPC & Privilege Boundaries | `src/Sandvisor.Core/Models/IpcProtocol.cs`, `src/Sandvisor.Core/Protocols/IpcFraming.cs`, `src/Sandvisor.Core/Interop/AuthenticodeVerifier.cs`, `src/Sandvisor.Core/Interop/PipeSecurityHelper.cs`, `src/Sandvisor.Core/Interop/DirectoryAclHelper.cs`, `src/Sandvisor.Service/Ipc/NamedPipeIpcServer.cs`, `src/Sandvisor.Service/Orchestration/AdminSessionLeaseManager.cs`, `src/Sandvisor.App/Services/NamedPipeBackendClient.cs` |
| VM, Template & Base Image Lifecycle | `src/Sandvisor.Core/Models/SandboxModels.cs`, `src/Sandvisor.Core/Models/GuestEnvironmentLayout.cs`, `src/Sandvisor.Core/Protocols/SandvisorConfigStore.cs`, `src/Sandvisor.Core/Virtualization/HcsComputeManager.cs`, `src/Sandvisor.Service/Orchestration/SandboxOrchestrator.cs`, `src/Sandvisor.Service/Orchestration/SandboxRuntimeCoordinator.cs`, `src/Sandvisor.Service/Orchestration/BaseImageProvisioningService.cs`, `src/Sandvisor.Service/Orchestration/TemplateProvisioningService.cs`, `src/Sandvisor.Service/Orchestration/WarmStandbyPool.cs`, `src/Sandvisor.Service/Orchestration/GuestControlClient.cs` |
| Service Start, Stop & PC Shutdown | `src/Sandvisor.Service/Program.cs`, `src/Sandvisor.Service/Hosting/`, `src/Sandvisor.Setup/Engine/ServiceControlManager.cs` |
| VHDX Storage & GPU-PV Cache | `src/Sandvisor.Core/Storage/VhdxManager.cs`, `src/Sandvisor.Core/Storage/BaseImageBuilder.cs`, `src/Sandvisor.Core/Storage/GpuDriverCacheManager.cs`, `src/Sandvisor.Core/Storage/HostVhdxAttachGate.cs`, `src/Sandvisor.Core/Storage/ReadOnlyVhdxVolumeMount.cs`, `src/Sandvisor.Service/Orchestration/SandboxStorageCoordinator.cs` |
| Networking, Isolation & VPN | `src/Sandvisor.Core/Networking/HcnNetworkManager.cs`, `src/Sandvisor.Core/Networking/WfpIsolationManager.cs`, `src/Sandvisor.Core/Networking/VpnTunnelMux.cs`, `src/Sandvisor.Core/Networking/HostVpnAdapterDiscovery.cs`, `src/Sandvisor.Service/Networking/HostVpnTunnelBridge.cs`, `src/Sandvisor.GuestAgent/Services/GuestVpnTunnelService.cs`, `src/Sandvisor.App/Controls/NetworkConfigEditor.axaml` |
| RAIL Seamless Windows & Tray Host | `src/Sandvisor.App/Tray/TrayDaemonHost.cs`, `src/Sandvisor.App/Rail/OutOfProcessRailController.cs`, `src/Sandvisor.App/Rail/RailSessionHost.cs`, `src/Sandvisor.App/Rail/RailWorkerHost.cs`, `src/Sandvisor.App/Rail/SandboxBorderManager.cs`, `src/Sandvisor.GuestAgent/Services/RailProcessLauncher.cs`, `src/Sandvisor.GuestAgent/Services/GuestRdpBridge.cs` |
| Behavior Telemetry & Inspector | `src/Sandvisor.GuestAgent/Telemetry/KernelTelemetryCollector.cs`, `src/Sandvisor.Service/Telemetry/SandboxTelemetryCoordinator.cs`, `src/Sandvisor.Service/Telemetry/SandboxTelemetryDatabase.cs`, `src/Sandvisor.Service/Telemetry/TelemetryFilterSqlBuilder.cs`, `src/Sandvisor.Service/Telemetry/VhdxOfflineDiffer.cs`, `src/Sandvisor.Core/Storage/NtfsVolumeReader.cs`, `src/Sandvisor.Service/Telemetry/MemoryCaptureFile.cs`, `src/Sandvisor.Service/Telemetry/ArtifactExportArchive.cs`, `src/Sandvisor.Service/Telemetry/EncryptedZipWriter.cs`, `src/Sandvisor.App/Inspector/InspectorViewModel.cs`, `src/Sandvisor.App/Inspector/BehaviorGraphCanvas.cs` |
| Behavior Detection, Safety Score & AI Reports | `src/Sandvisor.Matcher/OpenRules/`, `src/Sandvisor.Matcher/Rules/`, `src/Sandvisor.Service/Detection/SandboxDetectionPipeline.cs`, `src/Sandvisor.Service/Detection/DetectionEventAdapter.cs`, `src/Sandvisor.Service/Detection/ProcessTrustTable.cs`, `src/Sandvisor.Service/Detection/RulePackManager.cs`, `src/Sandvisor.Service/Detection/ModelVaultStore.cs`, `src/Sandvisor.Core/Detection/`, `src/Sandvisor.Core/StaticAnalysis/`, `src/Sandvisor.App/ViewModels/RulePacksModalViewModel.cs`, `src/Sandvisor.App/ViewModels/AiModelsModalViewModel.cs` |
| Template Software Store & Inventory | `src/Sandvisor.Core/Models/SoftwareCatalogModels.cs`, `src/Sandvisor.Core/Software/CatalogFeedClient.cs`, `src/Sandvisor.Core/Software/CabinetDecompressor.cs`, `src/Sandvisor.Core/Software/WingetMergedManifestParser.cs`, `src/Sandvisor.Core/Software/TemplateSoftwareMerger.cs`, `src/Sandvisor.App/Services/SoftwareCatalogService.cs`, `src/Sandvisor.App/Services/WingetIndexReader.cs`, `src/Sandvisor.App/ViewModels/SoftwareStoreViewModel.cs`, `src/Sandvisor.App/ViewModels/StoreDetailDrawerViewModel.cs`, `src/Sandvisor.App/Views/SoftwareStoreView.axaml` *(one store shared by the template editor and the Add App wizard)*, `src/Sandvisor.App/Views/TemplateSoftwareModalView.axaml`, `src/Sandvisor.Service/Orchestration/TemplateSoftwareJobCoordinator.cs`, `src/Sandvisor.Service/Orchestration/TemplateSoftwareDiskScanner.cs`, `src/Sandvisor.Service/Orchestration/TemplateSoftwareIconStore.cs`, `src/Sandvisor.GuestAgent/Services/GuestSoftwareManager.cs`, `scripts/sync_catalog_assets.py`, `.github/workflows/catalog-sync.yml` |
| Apps Launcher & Shortcuts | `src/Sandvisor.App/Views/AppsView.axaml`, `src/Sandvisor.App/ViewModels/AppsViewModel.cs`, `src/Sandvisor.App/ViewModels/AppsViewModel.Templates.cs`, `src/Sandvisor.App/ViewModels/AppsViewModel.ManualInstall.cs`, `src/Sandvisor.App/ViewModels/AppsViewModel.NewApps.cs`, `src/Sandvisor.App/ViewModels/SettingsViewModel.AppDefaults.cs`, `src/Sandvisor.Core/Models/AppDefaultSettings.cs`, `src/Sandvisor.Core/Software/SandboxAppIdentity.cs`, `src/Sandvisor.Core/Shell/AppShortcutManifestStore.cs`, `src/Sandvisor.Cli/Commands/AppCommand.cs` |
| Host Network Proxy | `src/Sandvisor.Core/Networking/HostProxyPolicy.cs`, `src/Sandvisor.Core/Networking/HostProxyLocalStore.cs`, `src/Sandvisor.Core/Networking/SandvisorHostWebProxy.cs` |
| CLI, Headless Exec/Copy & AI Agent Skills | `src/Sandvisor.Cli/Commands/`, `src/Sandvisor.Cli/Infrastructure/`, `src/Sandvisor.Service/Orchestration/SandboxExecCoordinator.cs`, `src/Sandvisor.Core/Skills/SkillCatalog.cs`, `src/Sandvisor.Core/Skills/EmbeddedSkills/sandvisor/`, `src/Sandvisor.App/Views/AgentSkillModalView.axaml`, `src/Sandvisor.App/ViewModels/SettingsViewModel.AgentSkills.cs` |
| Multi-Sandbox GUI & Guest UAC Automation | `src/Sandvisor.Core/Models/GuiProtocol.cs`, `src/Sandvisor.Cli/Commands/GuiCommand.cs`, `src/Sandvisor.Service/Orchestration/SandboxGuiCoordinator.cs`, `src/Sandvisor.GuestAgent/Gui/GuestGuiBroker.cs`, `src/Sandvisor.GuestAgent/Gui/GuestGuiHelperHost.cs`, `src/Sandvisor.GuestAgent/Gui/GuestGuiUiaEngine.cs`, `src/Sandvisor.GuestAgent/Gui/GuestGuiCaptureEngine.cs`, `src/Sandvisor.GuestAgent/Gui/GuestGuiInputEngine.cs`, `src/Sandvisor.GuestAgent/Gui/GuestGuiUacWorkerHost.cs` |
| Auto-Update & Release Distribution | `src/Sandvisor.Core/Models/UpdateModels.cs`, `src/Sandvisor.Core/Updates/UpdateCoordinator.cs`, `src/Sandvisor.Core/Updates/UpdateFeedClient.cs`, `src/Sandvisor.Service/Orchestration/UpdateStagingCoordinator.cs`, `src/Sandvisor.App/ViewModels/MainViewModel.Updates.cs`, `src/Sandvisor.App/ViewModels/UpdateModalViewModel.cs`, `src/Sandvisor.App/ViewModels/SettingsViewModel.Updates.cs`, `src/Sandvisor.Setup/Views/UpdateProgressWindow.axaml`, `.github/workflows/release.yml`, `.github/workflows/sync-release-notes.yml`, `scripts/Sync-ReleaseNotesManifest.ps1`, `.github/workflows/sync-r2-release.yml`, `.github/workflows/publish-winget.yml`, `.github/workflows/publish-microsoft-store.yml` *(feeds published on `gh-pages`: `updates/{stable,prerelease}.json`)* |
| Settings & Search Filter | `src/Sandvisor.App/Views/SettingsView.axaml`, `src/Sandvisor.App/ViewModels/SettingsViewModel.cs`, `src/Sandvisor.App/ViewModels/SettingsSearchFilter.cs` *(update whenever adding/removing Settings rows)* |
| Localization (4 Locales) | `src/Sandvisor.Core/Localization/Locales/`, `src/Sandvisor.App/Localization/AppLocales/`, `src/Sandvisor.Setup/Localization/Locales/`, `src/Sandvisor.Core/Localization/SandvisorLocalizer.cs`, `src/Sandvisor.Setup/Localization/SetupLoc.cs`, `src/Sandvisor.ShellExt/ShellExtLocalizer.cs`, `src/Sandvisor.ShellExt/Package/AppxManifest.xml` |
| Explorer Context Menu (Win11 Only) | `src/Sandvisor.ShellExt/`, `src/Sandvisor.Core/Shell/ModernContextMenuRegistrar.cs`, `src/Sandvisor.App/Services/ModernContextMenuService.cs`, `src/Sandvisor.ShellExt/Package/Register-SandvisorShellExt.ps1` |
| Packaging, CI & Docs | `scripts/Build-Installer.ps1`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `docs/architecture/README.md`, `docs/architecture/README.zh-CN.md`, `docs/feature-list.md`, `docs/feature-list.zh-CN.md`, `README.md`, `README.zh-CN.md`, `README.zh-TW.md`, `README.ja.md` |

### Test Suite Map (`tests/Sandvisor.Tests/Integration/`)

- **Non-privileged (`Category!=PrivilegedHyperV`, runs in CI)**: `ActivityPersistenceIntegrationTests`, `AppsLauncherIntegrationTests`, `AuthenticodeAndSignatureTrustIntegrationTests`, `AutoUpdateIntegrationTests`, `BehaviorTelemetryEndToEndTests`, `CliIntegrationTests`, `DetectionPipelineIntegrationTests`, `DetectionV4IntegrationTests`, `GuestAgentIntegrationTests`, `GuestOsRebootIntegrationTests`, `GuiAutomationIntegrationTests`, `HeadlessExecAndCopyIntegrationTests`, `HostProxyIntegrationTests`, `HostSecurityHardeningIntegrationTests`, `OsPrimitivesIntegrationTests`, `Plan9ProtocolIntegrationTests`, `RailHostAndDiagnosticsIntegrationTests`, `ServiceFileTransferAndGpuIntegrationTests`, `ServiceLifecycleAndStorageIntegrationTests`, `SetupAndCliSecurityIntegrationTests`, `ShellAndLocalizationIntegrationTests`, `StateMigrationAndOutdatedLifecycleIntegrationTests`, `TemplateDiskSoftwareIntegrationTests`, `TemplateProvisioningAndRemediationIntegrationTests`, `TemplateSoftwareStoreIntegrationTests`, `VhdxStorageIntegrationTests`, `VpnTunnelIntegrationTests`, `WarmStandbyPoolIntegrationTests`, `ZeroTrustAndApiHookIntegrationTests` *(requires native hook DLLs + test probes built via `.\src\Sandvisor.Hook\scripts\Build-Hook.ps1 -Configuration Release -BuildTests`)*, plus 9 Avalonia UI suites under `Integration/Ui/` (`AppsLauncherUiTests`, `ContextMenuUiTests`, `MainWindowAndShellUiTests`, `HomeAndLaunchUiTests`, `SandboxesAndNetworkUiTests`, `TemplatesAndSoftwareStoreUiTests`, `InspectorUiTests`, `OnboardingAndSetupUiTests`, `SettingsAndActivityUiTests`, tagged `Category=Ui`).
- **Privileged (`Category=PrivilegedHyperV`, requires Admin + Hyper-V/VMP)**: `PrivilegedVirtualizationIntegrationTests`, plus the offline VHDX compaction test in `VhdxStorageIntegrationTests`.

---

## 3. Build, Test & Packaging Commands

```powershell
# Build native C17 hook DLLs and native test probes (required once before running ZeroTrustAndApiHookIntegrationTests)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\src\Sandvisor.Hook\scripts\Build-Hook.ps1 -Configuration Release -BuildTests

# Build the native installer wrapper, LZMA2 packer, and test tools (required once before running SetupAndCliSecurityIntegrationTests)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\src\Sandvisor.Sfx\scripts\Build-Sfx.ps1 -Configuration Release -BuildTests

# Download the verified 7-Zip library (required once before the Release build, for the artifact export and its tests)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Get-SevenZip.ps1

# CI-equivalent Release build (0 warnings required)
dotnet build Sandvisor.slnx -c Release -p:TreatWarningsAsErrors=true

# Standard non-privileged regression & headless UI suite (matches ci-gate)
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --no-build --filter "Category!=PrivilegedHyperV"

# Targeted test filter
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "FullyQualifiedName~TestClassOrMethod"

# Privileged Hyper-V / HCS / HCN suite (elevated PowerShell only)
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "Category=PrivilegedHyperV"

# Capture real Sandvisor UI screenshots to gitignored artifacts/
$env:SANDVISOR_CAPTURE_SCREENSHOTS = "artifacts/ui-review/<branch>"
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "Category=Ui"
Remove-Item Env:SANDVISOR_CAPTURE_SCREENSHOTS

# Native AOT win-x64 publish check (run on each affected AOT project: Cli, GuestAgent, ShellExt, Setup, Service, or App)
dotnet publish src/Sandvisor.<Project>/Sandvisor.<Project>.csproj -c Release -r win-x64

# Unsigned local standalone installer -> artifacts/installer/Sandvisor-Setup-<ver>-win-x64.exe
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-Installer.ps1 -Version 1.0.0
```

---

## 4. Non-Negotiable Repository Rules

### Engineering & Architecture
- **Challenge flawed designs**: Do not implement requests mechanically if a design violates Windows, .NET, security, or desktop UX standards; call out the flaw and recommend the industry-standard alternative first.
- **Strict Native AOT**: Zero `IL2xxx`/`IL3xxx` warnings, `BuiltInComInteropSupport=false`, source-generated `JsonSerializerContext` (no reflection JSON), `[LibraryImport]` P/Invoke (no legacy `[DllImport]`), `[GeneratedComInterface]` (no `[ComImport]`), and compiled Avalonia bindings.
- **No speculative fallbacks or compatibility shims**: Never add speculative runtime fallbacks, deprecated wrappers, or permanent dual-path shims during internal refactoring. Refactor all internal callers and tests atomically in one pass and delete obsolete code immediately. Keep explicit fallback branches only for documented OS/hardware boundaries (e.g., software rendering without GPU-PV) or scoped one-time release migrations.
- **Fixed desktop boundaries**: Maintain the Windows 11 modern sparse-MSIX context menu exclusively (no classic registry menu) and keep `Sandvisor.App`'s thin zero-Avalonia Win32 tray daemon + on-demand `--ui` process split.

### Host Safety, Security & Upgrades
- **Host `ProgramData` & registry guardrail**: Never touch anything under `C:\ProgramData` outside `C:\ProgramData\Sandvisor` (production auto-update staging uses sibling `C:\ProgramData\SandvisorUpdates` strictly for verified installer staging). Automated tests must use isolated temp directories and never mutate host `C:\ProgramData` or host `HKLM` registry keys.
- **VHDX parent immutability**: Never unlock, mount read-write, resize, or compact a BaseImage or Template VHDX that has or may have child differencing disks.
- **Non-destructive released-user upgrades**: All persisted user state (`state.json`, SQLite telemetry DBs, GuestAgent hot-update, hibernated `.vmrs`, `Sandvisor.Setup` upgrades) must follow `.claude/skills/sandvisor-upgrade-lifecycle/SKILL.md`.
- **Unsigned local builds / CI-only signing**: Local builds and `scripts/Build-Installer.ps1` must never contain code-signing logic. Authenticode signing (`Certum SimplySign` + `jsign`) runs strictly in CI's protected `release-signing` environment across all Sandvisor-built and bundled unsigned PE payloads (`Sandvisor.App.exe`, `Sandvisor.Service.exe`, `sandvisor.exe`, `Sandvisor.ShellExt.dll`, `e_sqlite3.dll`, `7z.dll`, plus neutral-metadata signing for `Sandvisor.GuestAgent.exe`, `hev-socks5-tunnel.exe`, `Sandvisor.Hook.x64.dll`, and `Sandvisor.Hook.x86.dll` to satisfy Microsoft Store Policy 10.2.9), `Sandvisor.ShellExt.msix`, and the final installer while keeping third-party vendor signatures intact (`wintun.dll`, `winfsp-*.msi`). During Guest VM deployment, offline VHDX staging strips `Sandvisor.GuestAgent.exe` and `hev-socks5-tunnel.exe` in memory via `PeAuthenticodeStripper`, while online HvSocket deployment verifies host signatures first and strips `Sandvisor.GuestAgent.exe`, `hev-socks5-tunnel.exe`, `Sandvisor.Hook.x64.dll`, and `Sandvisor.Hook.x86.dll` in memory so zero certificate metadata enters the guest and zero unsigned temporary files touch host storage; for `Sandvisor.Hook.x64.dll` and `Sandvisor.Hook.x86.dll`, `PeAuthenticodeStripper.StripAndPatchExportNameToBytes` also patches `IMAGE_EXPORT_DIRECTORY.Name` in memory to each sandbox's randomized neutral DLL filename and recomputes the PE checksum before streaming into the guest's randomized staging directory, gated on `IsGuestAgentUpToDate`. Unsigned local `Sandvisor.Service` skips caller-signature enforcement while keeping identity, elevation, and ACL boundaries active.
- **GitHub Release titles & changelog format**: Release titles are strictly `v<version>` (e.g., `v1.5.0`, `v1.5.0-rc.1`; never `"Sandvisor vX.Y.Z"`). Release bodies follow `.claude/skills/sandvisor-upgrade-lifecycle/SKILL.md` (Section 7): keep the standard section layout (`### Added`, `### Changed`, `### Performance`, `### Fixed`, `### Security`, omitting empty sections, plus `**Full Changelog**`), write each item as a single concise user-facing sentence with no leading bold highlight/title or internal class/API narration, group closely related PRs cleanly, and end every item with its relevant PR reference(s) such as `(#55)` or `(#59, #61)`.

### UI Scope, Copy & Localization
- **Strict UI edit scope**: Only modify UI elements explicitly requested and directly coupled parts. Never make unsolicited visual or styling edits to untouched views or shared `src/Sandvisor.UI/Themes/` selectors; prefer view-scoped classes or targeted edits unless a global change was explicitly requested.
- **100% 4-locale parity**: Maintain exact key and format-placeholder parity across `en-US`, `zh-CN`, `zh-TW`, and `ja-JP` in Core, App, and Setup JSON catalogs (enforced by `ShellAndLocalizationIntegrationTests`).
- **Copy & docs discipline**: Use plain industry-standard user language with zero engineering jargon or invented terms (retain `衍生物` / `Artifacts`). Keep UI copy minimal (crisp Lucide outline icons + `InfoTip`/tooltips over explanatory banners). Keep `docs/` and all four `README*.md` files synchronized when user-facing capabilities change.

### Testing Discipline
- **Integration-first, anti-bloat**: Invest in real integration tests exercising OS, HCS/HCN, VHDX, Named Pipe, HvSocket, Job Object, and Avalonia headless UI boundaries. Reserve unit tests strictly for genuinely non-trivial pure logic.
- **Forbidden test patterns**: No tautological getter/DTO/mock-heavy tests, no contrived edge-case bloat, no duplicate validation across layers, and never assert brittle SHA/MD5 hashes of serialized JSON/XML. Clean up temporary resources deterministically in `IAsyncDisposable.DisposeAsync`.

### Git, Pre-PR Review & Visual Proof
- **Branch & PR hygiene**: Never push directly to protected `main`. Cut a dedicated branch/worktree from latest `origin/main`, fill out `.github/PULL_REQUEST_TEMPLATE.md` completely (including the required AI Assistance Declaration), and wait for `ci-gate`. Never commit personal machine paths, secrets, temporary PNGs, or local agent harness metadata.
- **Mandatory pre-PR independent review + critical triage**: After Release build and tests pass and before opening a PR, run an independent read-only review pass (two rounds for security-boundary, privilege, installer, CI/signing, or major architectural PRs). Report only concrete, verifiable defects backed by exact code evidence (zero findings is encouraged when code is sound). Independently verify every finding against source code and PR scope — fix only confirmed in-scope defects/regressions, reject false positives or out-of-scope suggestions, and summarize fixed vs. rejected findings.
- **Mandatory post-conflict audit (after syncing with `main`)**: Whenever syncing a branch with upstream `main` (merge or rebase) requires resolving conflicts because `main` has new updates, re-run the Release build and non-privileged test suite (for code changes) and run **1 independent read-only audit pass** before pushing or merging. The audit must specifically check two things: (1) **whether conflict resolution broke anything** (regressions, dropped or overwritten changes from either `main` or the PR branch, duplicated logic, or subtle semantic defects), and (2) **whether the branch diverted from the PR's original purpose or scope** (scope drift, unintended changes to newly merged `main` behavior, or distorted PR intent). Apply the same anti-FP and critical triage discipline to any findings.
- **Mandatory real-UI state screenshots (when UI changes)**: Render real Sandvisor Avalonia screenshots covering every affected state/flow (Light & Dark themes, relevant compact widths) to a gitignored folder (`artifacts/ui-review/<branch>/`), inspect every PNG visually, and present them with per-state captions at handoff.
