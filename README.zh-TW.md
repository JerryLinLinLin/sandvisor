<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

<h1>Sandvisor</h1>

<p>
  基於硬體虛擬化的 Windows 11 桌面沙盒，提供熱待命秒級啟動、無縫原生視窗與零注入核心行為監視。
</p>

<p>
  <a href="README.md">English</a> | <a href="README.zh-CN.md">简体中文</a> | <strong>繁體中文</strong>
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml"><img src="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><img src="https://img.shields.io/github/v/release/JerryLinLinLin/sandvisor?label=release&color=0066CC" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <img src="https://img.shields.io/badge/runtime-.NET%2010%20Native%20AOT-512BD4" alt="Runtime: .NET 10 Native AOT">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="#核心功能">核心功能</a> |
  <a href="#方案比較">方案比較</a> |
  <a href="#快速開始">快速開始</a> |
  <a href="#技術架構">技術架構</a> |
  <a href="#從原始碼建置">從原始碼建置</a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
  <img src="docs/images/hero-light.png" alt="Sandvisor 主介面：左側快速啟動拖曳投放區、底部熱待命狀態與執行中的隔離沙盒清單">
</picture>

</div>

## 核心功能

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor 快速啟動拖曳投放區與彩色隔離邊框原生視窗">
      </picture>
      <p><strong>即時硬體虛擬化沙盒</strong></p>
      <p>將任意執行檔、安裝程式、壓縮檔、文件或資料夾拖曳至投放區（或透過 Windows 11 檔案總管右鍵選單啟動），即可在獨立的 Hyper-V HCS 微型虛擬機中執行。熱待命機制於背景以 0% 處理器佔用維持暫停執行個體，達成 1 至 2 秒快速啟動。單一檔案透過 <code>HvSocket</code> 傳入各沙盒專屬的 <code>C:\SandvisorIncoming</code> 收件匣，客體應用程式與 UAC 權限提升對話方塊皆以帶彩色安全邊框的原生 RAIL 視窗呈現於桌面。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-process-tree-dark.png">
        <img src="docs/images/feature-process-tree-light.png" alt="Sandvisor 零注入核心處理程序樹">
      </picture>
      <p><strong>零注入核心處理程序樹</strong></p>
      <p>透過核心層 ETW 過濾（<code>EnableTraceEx2</code>）、作業物件與 64 位元 <code>ProcessStartKey</code> 完整追蹤處理程序階層，完全不向目標處理程序注入 DLL，避免 PID 重用造成的父子關聯錯亂。自動關聯跨處理程序遠端執行緒注入、父處理程序偽造、WMI、Windows 系統服務、工作排程與 Shell 或 MSIX 啟動，並顯示客體原生圖示與可摺疊子處理程序計數。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-graph-dark.png">
        <img src="docs/images/feature-behavior-graph-light.png" alt="Sandvisor 互動式行為圖譜畫布與側邊詳細資料抽屜">
      </picture>
      <p><strong>互動式行為圖譜與鑑識分析</strong></p>
      <p>在支援流暢縮放、平移與防重疊碰撞配置的圖譜畫布上，即時檢視處理程序、檔案、登錄檔常駐啟動項與經 DNS 解析的網路連線。每個沙盒各自寫入獨立的 SQLite WAL 遙測資料庫並具備可調容量配額，支援隨選擷取完整處理程序記憶體傾印（<code>MiniDumpWriteDump</code>），並透過唯讀循序掛載的離線 VHDX 差分掃描計算 SHA-256 雜湊值及一鍵匯出 ZIP 鑑識檔案。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-multi-filter-dark.png">
        <img src="docs/images/feature-multi-filter-light.png" alt="Sandvisor 行為檢查器多條件 AND/OR 欄位篩選">
      </picture>
      <p><strong>多條件欄位篩選</strong></p>
      <p>行為檢查器全部六個分頁皆支援點擊欄位標頭開啟單欄快速篩選，以及全域 <code>AND</code>/<code>OR</code> 多條件組合查詢對話方塊，搭配可移除的篩選標籤與常用預設。所有查詢經由編譯期白名單與完整參數化繫結直接交由 SQLite 執行，內建 <code>KB</code>、<code>MB</code>、<code>GB</code> 容量單位解析，面對數十萬筆遙測事件依然維持流暢分頁。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-isolation-dark.png">
        <img src="docs/images/feature-isolation-light.png" alt="Sandvisor GPU-PV 顯示卡加速與四級網路隔離設定">
      </picture>
      <p><strong>GPU-PV 顯示卡加速與四級網路隔離</strong></p>
      <p>支援顯示卡半虛擬化與 H.264 AVC 444 硬體編碼，在未啟用實體 GPU 分割時自動回退至 WARP 軟體轉譯。提供四種 HCN 結合四層核心 WFP 的網路隔離模式：完全斷網（無虛擬網卡）、僅公網安全（於 NAT 轉換前阻擋主機、私有區網與沙盒間橫向流量）、自訂 NAT（支援白名單與連接埠對應）及透明橋接。執行中的臨時或持久沙盒皆可即時調整邊框色彩、行為監視開關、相容 NAT 規則與經 MountMgr 註冊的 Plan 9 共用資料夾，並獨立設定剪貼簿與音訊原則。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor 多層 VHDX 軟體範本與快照管理">
      </picture>
      <p><strong>多層軟體範本與持久快照</strong></p>
      <p>僅需匯入一次官方 Windows 11 ISO 建立不可變的唯讀基礎母碟，即可透過寫入時複製差分磁碟堆疊多套唯讀軟體範本，只佔用增量磁碟空間。依任務需求選擇關閉後自動清除的臨時沙盒（由三訊號處理程序與視窗監測自動收尾），或可留存狀態、建立唯讀快照、快速還原、離線磁碟壓縮與 <code>.vmrs</code> 休眠恢復的持久工作區。</p>
    </td>
  </tr>
</table>

## 方案比較

| 比較項目 | Sandvisor | Windows Sandbox | Sandboxie-Plus | 傳統 Hyper-V / VMware 虛擬機 |
| :--- | :--- | :--- | :--- | :--- |
| 隔離邊界 | Hyper-V HCS 硬體虛擬機（獨立客體核心，主機零核心驅動） | Hyper-V HCS 硬體虛擬機（獨立客體核心） | 主機核心過濾驅動（`SbieDrv`），共用主機核心 | 完整硬體虛擬機（獨立客體作業系統與核心） |
| 啟動延遲 | 熱待命 1 至 2 秒啟動 | 每次冷開機約 5 至 15 秒 | 即時啟動（主機原生處理程序） | 冷開機約 15 至 45 秒 |
| 無縫原生視窗 | 支援（獨立 RAIL 處理程序經 `HvSocket` 投影、彩色邊框、UAC 對話方塊投影） | 不支援（巢狀整張桌面） | 支援（帶邊框的本機視窗） | 巢狀完整桌面 |
| 持久保存與快照 | 同時支援自動清除的臨時沙盒，以及具快照、離線壓縮與 `.vmrs` 休眠的持久沙盒 | 僅臨時模式（關閉即清除） | 支援臨時或持久沙盒（無磁碟級快照） | 支援持久保存與檢查點快照 |
| 內建核心行為監視 | 零注入核心 ETW、處理程序樹、行為圖譜、SQLite 多條件篩選、離線 VHDX 差分、記憶體傾印 | 無 | 驅動與 API 攔截資源監視 | 無（須於客體內另裝第三方工具） |
| GPU-PV 與網路隔離 | GPU-PV 加速 + 四級 HCN/WFP 隔離（完全斷網、僅公網、自訂 NAT、橋接） | vGPU + 僅網路開關（無區網隔離） | 直接使用主機 GPU + 依沙盒設定防火牆規則 | 需手動設定虛擬交換器與 NAT，Hyper-V GPU-PV 需手動指令碼設定 |
| 可重複使用的軟體範本 | 多層唯讀 VHDX 範本共用單一母碟，僅佔增量空間 | 無（每次啟動重跑 `.wsb` 指令碼） | 直接呼叫主機已裝軟體，無獨立系統範本 | 需手動維護連結複製或差分磁碟 |

## 系統需求

| 項目 | 需求規格 |
| :--- | :--- |
| 主機作業系統 | Windows 11 x64（22H2 或以上；Home、Pro、Enterprise 或 Education 皆適用），啟用 Virtual Machine Platform 或 Hyper-V（於 Windows 11 Home 主機上 `Sandvisor.Service` 會自動簽發本機 VMMS 憑證） |
| 處理器 | 支援硬體虛擬化（Intel VT-x 或 AMD-V）與第二層位址轉譯（SLAT）的 x64 處理器 |
| 記憶體 | 最低 8 GB（建議 16 GB 以上，以利熱待命與多沙盒同時執行） |
| 儲存空間 | 固態硬碟，至少預留 20 GB 可用空間供基礎母碟與增量差分磁碟使用 |
| 基礎母碟 ISO | 官方 Windows 11 Pro、Enterprise 或 Education x64 ISO，僅初次建置需要（Home 版客體映像檔不含 RAIL 所需的遠端桌面服務） |

## 快速開始

1. 前往 [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest) 下載 `Sandvisor-Setup-<version>-win-x64.exe` 與 `SHA256SUMS.txt`。
2. 執行獨立封裝的 Native AOT 安裝程式。主機不需預先安裝 .NET 執行階段；原地升級前會自動備份現有執行檔，完成後以標準使用者權限降權啟動桌面介面，確保檔案總管拖曳不受 UIPI 阻擋。
3. 依初次設定精靈完成三步驟：
   - 匯入一份官方 Windows 11 Pro、Enterprise 或 Education x64 ISO，Sandvisor 會自動完成無人值守部署並鎖定唯讀基礎母碟。
   - 等待左側導覽列底部的熱待命狀態顯示就緒（背景暫停運作，0% 處理器佔用）。
   - 將任意執行檔、安裝程式、壓縮檔、文件或資料夾拖曳進快速啟動投放區，或在檔案總管點擊右鍵即可於隔離環境執行。

## 技術架構

Sandvisor 全部七個模組皆採用 `.NET 10 Native AOT`（`C# 14`、`System.Text.Json` 原始碼產生與 `CsWin32` 原生繫結）編譯，主機端零自訂核心驅動程式。標準使用者權限的 `Avalonia 12` Fluent 桌面介面（`Sandvisor.App`）與命令列啟動器（`sandvisor-cli.exe`）透過經 SID 驗證的具名管線與 `LocalSystem` 背景服務（`Sandvisor.Service`）溝通，每個執行中的沙盒則於獨立的 `--rail-worker` 工作處理程序內呈現無縫視窗。

在每個 HCS 微型虛擬機內部，`Sandvisor.GuestAgent` 經由 VMBus 上的 `HvSocket`（`AF_HYPERV`）整合傳輸 RDP RAIL 畫面串流（`127.0.0.1:3389`）、控制指令、獨立收件匣檔案傳遞、經 MountMgr 註冊的 WinFsp Plan 9 共用磁碟區，以及核心層過濾後的 ETW 遙測批次。由於 `HvSocket` 不經過 TCP/IP 網路堆疊，即使在未配置虛擬網卡的完全斷網沙盒中，無縫視窗、檔案傳輸與核心行為監視仍可正常運作。

| 參考文件 | 涵蓋範圍 |
| :--- | :--- |
| [docs/architecture.md](docs/architecture.md) | 完整 v1.0 技術架構規格，涵蓋 HCS/HCN/WFP 隔離、VHDX 差分鏈、`HvSocket` 與 RAIL 顯示管線、核心 ETW 遙測及七大模組設計 |
| [docs/feature-list.md](docs/feature-list.md) | 完整 38 項 v1.0 產品功能清單與七個端對端使用情境 |
| [.claude/skills/sandvisor-upgrade-lifecycle/SKILL.md](.claude/skills/sandvisor-upgrade-lifecycle/SKILL.md) | 單一版本號來源、`state.json` 與 SQLite 非破壞性遷移、唯讀父碟保護及 `GuestAgent` 熱更新規範 |

## 從原始碼建置

前置需求：Windows 11 x64、.NET 10 SDK、PowerShell 7（`pwsh`），以及安裝「使用 C++ 的桌面開發」工作負載的 Visual Studio Build Tools（封裝 Native AOT 安裝程式時需使用原生連結器）。

```powershell
# 建置 Release 組態完整方案
dotnet build Sandvisor.slnx -c Release

# 執行非特權整合測試與 Avalonia 無頭介面迴歸測試
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "Category!=PrivilegedHyperV"

# 封裝獨立 Native AOT 安裝程式與 SHA256SUMS.txt
pwsh -File scripts/Build-Installer.ps1 -Version 1.0.0
```

封裝完成後，`Sandvisor-Setup-1.0.0-win-x64.exe` 與 `SHA256SUMS.txt` 會輸出於 `artifacts/installer/` 目錄。

## 參與貢獻與授權條款

歡迎依循 [行為準則](CODE_OF_CONDUCT.md) 回報問題或貢獻程式碼。提交 Pull Request 時必須填寫 [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md)，包含必填的 **AI Assistance Declaration（AI 輔助聲明）**，清楚註明所使用的 AI 代理工具與確切模型名稱。

Sandvisor 依據 [Apache License 2.0](LICENSE) 授權條款釋出。

<!-- 儲存庫公開後移除下方註解即可顯示 Star History：
## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
-->
