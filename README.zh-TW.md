[English](README.md) | [简体中文](README.zh-CN.md) | **繁體中文** | [日本語](README.ja.md)

<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

# Sandvisor

<p>
  硬體隔離的 Windows 11 桌面沙盒，數秒啟動，應用程式以原生視窗直接呈現於桌面，並內建即時行為監視。
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/JerryLinLinLin/sandvisor/ci.yml?label=CI" alt="CI"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><img src="https://img.shields.io/github/v/release/JerryLinLinLin/sandvisor?label=release&color=0066CC" alt="Latest Release"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/wiki#%E4%B8%AD%E6%96%87"><img src="https://img.shields.io/badge/user%20guide-wiki-6F42C1" alt="User Guide"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-github-zh-tw-light.svg"><img src="docs/images/download-github-zh-tw-dark.svg" height="48" alt="下載自 GitHub Releases"></picture></a>
  &nbsp;
  <a href="https://apps.microsoft.com/detail/xp8bgk9l2r99vn"><picture><source media="(prefers-color-scheme: dark)" srcset="https://get.microsoft.com/images/zh-tw%20light.svg"><img src="https://get.microsoft.com/images/zh-tw%20dark.svg" height="48" alt="從 Microsoft Store 下載"></picture></a>
  &nbsp;
  <a href="https://github.com/JerryLinLinLin/sandvisor/wiki/Getting-Started#install-sandvisor"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-winget-zh-tw-light.svg"><img src="docs/images/download-winget-zh-tw-dark.svg" height="48" alt="透過 WinGet（Windows 套件管理員）安裝"></picture></a>
</p>

</div>

## 核心功能

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-context-menu-dark.png">
        <img src="docs/images/feature-context-menu-light.png" alt="Windows 11 檔案總管多選右鍵 Sandvisor 選單、逐項啟動選項視窗與背景啟動進度通知">
      </picture>
      <p><strong>右鍵多選與多種執行方式</strong></p>
      <p>在 Windows 11 檔案總管中單選或多選檔案與資料夾，即可右鍵送入自動清除或保留資料的沙盒執行。在啟動選項裡可逐項選擇隔離複製，向沙盒傳入獨立副本，或透過唯讀共用直接共用選定的本機檔案與目錄。也可以對指定目錄開啟讀寫共用，或將檔案直接送入現有沙盒。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-native-windows-dark.png">
        <img src="docs/images/feature-native-windows-light.png" alt="沙盒應用程式以帶彩色隔離邊框的原生視窗直接執行於 Windows 11 主機桌面，與本機軟體並排共存">
      </picture>
      <p><strong>原生桌面視窗與應用程式多開</strong></p>
      <p>沙盒內的應用程式直接以原生視窗執行於主機桌面上，與本機軟體並排使用。在多個獨立沙盒中同時執行同一款軟體，即可實現應用程式多開與多帳號並行，資料互不干擾。AI Agent 可以在背景操作沙盒內的應用程式，你可以繼續正常工作。它不會占用你的鍵盤、滑鼠與目前的視窗，每一步操作你都能即時看到。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor 快速啟動主介面與執行核心驅動程式及隔離顯示卡加速的獨立 Windows 11 沙盒視窗">
      </picture>
      <p><strong>完整 Windows、硬體隔離與顯示卡加速</strong></p>
      <p>拖曳任意程式、安裝檔或資料夾，即可在硬體隔離的完整 Windows 11 系統中執行，同時支援 Windows 11 家用版電腦。支援使用者模式軟體與核心驅動程式測試而不影響本機；透過背景待命實現數秒啟動，並可依需求切換自動清除或保留資料，以及開啟隔離 GPU 硬體加速。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-monitor-dark.png">
        <img src="docs/images/feature-behavior-monitor-light.png" alt="Sandvisor 即時分析頁面：執行中沙盒的安全評分、行為畫像、評分曲線與 MITRE ATT&amp;CK 技術">
      </picture>
      <p><strong>即時威脅偵測與行為監視</strong></p>
      <p>即時追蹤不信任軟體在執行期間的操作。內建偵測規則將行為對應到 MITRE ATT&amp;CK，並持續給出安全評分與結論。每項偵測結果都可以在表格或關聯圖中查到相關的處理程序、檔案異動、登錄檔修改與網路連線。視需要開啟深度 API 追蹤後，還能檢視解密後的內容與記憶體中的程式。沙盒關閉後可閱讀分析報告、複查磁碟變更，並安全提取衍生物回本機。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-network-isolation-dark.png">
        <img src="docs/images/feature-network-isolation-light.png" alt="Sandvisor 單一沙盒五種網路隔離模式與連線本機 VPN 網路卡的 VPN 通道設定">
      </picture>
      <p><strong>彈性的網路、VPN 與資料隔離</strong></p>
      <p>為每個沙盒獨立設定斷網、僅外網、VPN 通道、區域網路橋接或自訂 NAT。支援指定本機 VPN 網路卡轉發全部流量，執行中即時切換，斷線自動封鎖；共用資料夾與臨時掛載支援執行中即時卸載，剪貼簿與監視原則皆依沙盒獨立生效。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor 可重複使用的軟體範本與快照管理">
      </picture>
      <p><strong>可自訂範本、內建軟體商店與應用程式啟動台</strong></p>
      <p>只需匯入一次 Windows 11 ISO，即可建立多個可重複使用的軟體範本，它們共用同一個基礎磁碟。內建軟體商店透過 WinGet 一鍵安裝與更新應用程式，商店裡沒有的軟體也可以在範本桌面中手動安裝。你可以從應用程式頁啟動這些應用程式，也可以使用帶有 Sandvisor 標誌的桌面與開始功能表捷徑。每次啟動可以選擇暫時或永久沙盒，並可隨時保存快照或休眠。</p>
    </td>
  </tr>
</table>

## 方案比較

### 原生視窗體驗，虛擬化隔離

| 功能特性 | Sandvisor | Windows Sandbox | Sandboxie-Plus | App Sandbox | 虛擬機（VMware / VirtualBox / Hyper&#8209;V） |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 應用程式以原生視窗顯示在本機桌面 | ✅ | ❌ | ✅ | ❌ | ⚠️[^vm-windows] |
| 硬體級隔離 | ✅ | ✅ | ❌ | ✅ | ✅ |
| 臨時沙盒數秒啟動 | ✅ | ✅ | ✅ | ⚠️[^app-start] | ⚠️[^vm-start] |
| 應用程式多開，每份使用獨立帳號 | ✅ | ❌[^wsb-one] | ✅ | ✅ | ✅ |
| 拖曳或右鍵即可開啟檔案 | ✅ | ⚠️[^wsb-open] | ✅ | ⚠️[^vm-open] | ⚠️[^vm-open] |
| 可選自動清除或保留資料 | ✅ | ⚠️[^wsb-keep] | ✅ | ⚠️[^vm-keep] | ⚠️[^vm-keep] |
| 支援 Windows 11 家用版 | ✅ | ❌ | ✅ | ✅ | ⚠️[^vm-home] |
| 完整 Windows 11，支援核心驅動程式 | ✅ | ⚠️[^wsb-system] | ❌ | ✅ | ✅ |
| 隔離的顯示卡加速，可選顯示卡 | ✅ | ⚠️[^wsb-gpu] | ⚠️[^sbie-gpu] | ✅ | ⚠️[^vm-gpu] |
| 軟體範本與內建軟體商店 | ✅ | ❌ | ⚠️[^sbie-template] | ⚠️[^vm-template] | ⚠️[^vm-template] |
| 快照與休眠 | ✅ | ❌ | ⚠️[^sbie-snapshot] | ⚠️[^app-start] | ✅ |
| 命令列與 AI Agent 操作 | ✅ | ⚠️[^wsb-cli] | ⚠️[^sbie-cli] | ✅ | ⚠️[^vm-cli] |
| 僅外網模式，保護本機區域網路 | ✅ | ❌ | ⚠️[^sbie-network] | ⚠️[^vm-network] | ⚠️[^vm-network] |
| 每個沙盒自選 VPN，中斷即斷網 | ✅ | ❌ | ⚠️[^sbie-network] | ⚠️[^vm-network] | ⚠️[^vm-network] |
| 行為監視與安全評分 | ✅ | ❌ | ⚠️[^sbie-monitor] | ❌ | ❌ |
| 免費開源，可商用 | ✅ | ⚠️[^wsb-free] | ⚠️[^sbie-free] | ✅ | ⚠️[^vm-free] |

### 檢查可疑檔案

| 功能特性 | Sandvisor | ANY.RUN（線上服務） | CAPE Sandbox（自建伺服器） |
| :--- | :---: | :---: | :---: |
| 無需付費版，檔案也不公開 | ✅ | ❌[^anyrun] | ✅ |
| 無需付費版，也能用 Windows 11 | ✅ | ❌[^anyrun] | ✅ |
| 執行時間不受限制 | ✅ | ❌[^anyrun] | ⚠️[^cape] |
| 無需架設伺服器 | ✅ | ✅ | ❌[^cape] |
| 即時威脅偵測與安全評分 | ✅ | ✅ | ⚠️[^cape] |
| 應用程式視窗直接顯示在本機桌面 | ✅ | ❌ | ❌ |
| 保留沙盒，下次繼續使用 | ✅ | ❌[^anyrun] | ❌[^cape] |
| 免費開源，可商用 | ✅ | ❌[^anyrun] | ✅ |

比較時間為 2026 年 12 月，依據各產品的官方文件。

## 系統需求

| 項目 | 需求規格 |
| :--- | :--- |
| 作業系統 | Windows 11 x64（組建 22000 或以上；家用版、專業版、企業版、教育版皆適用）。安裝後可在應用程式內一鍵啟用 Windows 虛擬機器平台，無需提前手動設定 |
| 處理器 | 支援硬體虛擬化（Intel VT-x 或 AMD-V）並已於 BIOS/UEFI 啟用的 64 位元處理器 |
| 記憶體 | 最低 8 GB（建議 16 GB 以上） |
| 儲存空間 | 固態硬碟，至少保留 20 GB 可用空間 |
| Windows 11 ISO | 微軟官方 Windows 11 多版本 x64 ISO（內含專業版、企業版或教育版），僅初次設定需要。即使目前電腦為 Windows 11 家用版，也請使用含專業版的官方多版本 ISO（家用版映像檔缺少桌面視窗串流所需元件） |

## 使用者指南

安裝步驟與各項功能的用法，請參閱使用者指南：[簡體中文](https://github.com/JerryLinLinLin/sandvisor/wiki#%E4%B8%AD%E6%96%87) | [English](https://github.com/JerryLinLinLin/sandvisor/wiki)。

## 命令列與 AI Agent Skills

`sandvisor` 是供指令碼與 AI Agent 使用的命令列工具，可以管理沙盒、快照、範本、基礎映像檔、網路與設定。它可以啟動範本中的應用程式（`app`），不開啟視窗直接執行命令（`exec`、`sandbox job`），並雙向複製檔案（`cp`）。它還可以操作沙盒內的應用程式視窗與 UAC 提示（`gui`、`gui uac`），讀取行為記錄，並匯出診斷資訊。所有命令都支援 `--json` 輸出與固定的結束代碼，需要系統管理員權限時會請求 UAC 授權。內建的 AI Agent 技能可以在 **設定 → 整合** 中一鍵安裝：

```powershell
# 檢視服務狀態與執行中的沙盒
sandvisor status --json

# 在自動清除的暫時沙盒中無介面直接執行命令（無需 GUI/RDP）
sandvisor exec --ephemeral --network air-gapped --json -- whoami /groups

# 於背景靜默啟動沙盒並自動化操作圖形介面應用程式（原生無縫視窗即時可見，不搶占本機焦點與滑鼠）
sandvisor sandbox start Dev-Box --background --json
sandvisor gui snapshot Dev-Box --annotate --screenshot .\ui.png --overwrite --json
sandvisor gui click Dev-Box --ref e12 --snapshot-id snap-1 --json

# 在僅外網隔離的暫時沙盒中執行檔案並啟用行為監視
sandvisor run --mode ephemeral --network internet-only --monitoring C:\Downloads\sample.exe

# 輸出內建 AI Agent 技能檔案，或安裝至 Claude Code / Antigravity / Gemini CLI / Codex / Copilot 等環境
sandvisor skill show
sandvisor skill install --detected
```

## 相關文件

- 系統架構規格：[簡體中文](docs/architecture/README.zh-CN.md) | [English](docs/architecture/README.md)，多章節工程架構文件，涵蓋虛擬化隔離、磁碟分層、視窗顯示、選用深度 API 追蹤、零信任鑑識與行為偵測。
- 完整功能清單：[簡體中文](docs/feature-list.zh-CN.md) | [English](docs/feature-list.md)，收錄所有產品功能與常見使用情境。
- 開發與建置指南：[簡體中文](DEVELOPMENT.zh-CN.md) | [English](DEVELOPMENT.md)，說明本機開發環境、從原始碼建置、執行測試、封裝安裝程式與新增介面語言。

## 參與貢獻

歡迎回報問題、提出功能建議、協助翻譯與提交 Pull Request。開始修改前請參閱 [貢獻指南](CONTRIBUTING.md) 與開發與建置指南（[簡體中文](DEVELOPMENT.zh-CN.md) | [English](DEVELOPMENT.md)）。

## 行為準則

參與本專案請遵循 [行為準則](CODE_OF_CONDUCT.md)。

## 安全性原則

如需私密回報安全性漏洞，請參閱 [安全性原則](SECURITY.md)。

## 第三方授權條款

本專案使用的第三方開放原始碼元件及其授權聲明詳列於 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)。

## 授權條款

Copyright © 2026 Hai Lin。Sandvisor 依據 [Apache License 2.0](LICENSE) 授權條款釋出。著作權與歸屬聲明請參閱 [NOTICE](NOTICE)。

## 貢獻者

<a href="https://github.com/JerryLinLinLin/sandvisor/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=JerryLinLinLin/sandvisor" alt="Sandvisor contributors">
</a>

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)

[^vm-windows]: VirtualBox 可將應用程式視窗顯示在本機桌面，但沒有彩色邊框。VMware 已在 17.6 版移除這項功能。
[^app-start]: [App Sandbox](https://github.com/jamesstringer90/appsandbox) 有快照，但沒有休眠，每次都要完整啟動 Windows 桌面。
[^vm-start]: 虛擬機需要完整啟動 Windows，除非還原先前儲存的狀態。
[^wsb-one]: Windows Sandbox 同一時間只能執行一個沙盒。
[^wsb-open]: 使用 Windows Sandbox 時，需要自行複製檔案並開啟，或事先寫好設定檔。
[^vm-open]: 使用 App Sandbox 與其他虛擬機時，需要自行複製檔案並開啟。
[^wsb-keep]: Windows Sandbox 關閉後，所有內容都會刪除，沒有保留資料的模式。
[^vm-keep]: App Sandbox 與其他虛擬機預設保留所有內容。若要回到乾淨狀態，需要自行設定快照或類似選項。
[^vm-home]: Hyper-V 需要 Windows 11 專業版或更高版本。VMware 與 VirtualBox 也能在家用版上執行。
[^wsb-system]: Windows Sandbox 不含 Microsoft Store 與 Windows 選用功能。關閉後，已安裝的驅動程式也會一併刪除。
[^wsb-gpu]: Windows Sandbox 的顯示卡加速只能開啟或關閉。
[^sbie-gpu]: Sandboxie-Plus 中的程式在本機 Windows 上執行，直接使用本機顯示卡，沒有隔離。
[^vm-gpu]: 虛擬機為應用程式提供虛擬顯示卡，它可以借用本機顯示卡處理 3D 畫面。若要讓應用程式直接使用本機顯示卡，需要手動設定，或者無法實現。
[^sbie-template]: Sandboxie-Plus 可以將沙盒還原到準備好的快照，但沒有軟體商店。
[^vm-template]: App Sandbox 的範本只包含 Windows。其他虛擬機需要自行在範本中安裝並更新應用程式。它們都沒有軟體商店。
[^sbie-snapshot]: Sandboxie-Plus 可以儲存沙盒中的檔案，但無法儲存執行中的程式。
[^wsb-cli]: Windows Sandbox 的命令列需要 Windows 11 24H2 或更高版本，而且無法傳回程式的輸出內容。
[^sbie-cli]: Sandboxie-Plus 的命令列用於啟動與停止程式，AI 連線功能用於排解問題。
[^vm-cli]: 每款虛擬機的命令各不相同。AI Agent 需要額外工具才能操作應用程式。
[^sbie-network]: Sandboxie-Plus 在本機現有網路上過濾連線。部分程式可以繞過繫結 VPN 網路卡的設定。
[^vm-network]: App Sandbox 與其他虛擬機的網路、VPN 與防火牆規則都需要自行設定。
[^sbie-monitor]: Sandboxie-Plus 的追蹤記錄會列出原始存取記錄，用於排解問題，沒有安全評分。
[^wsb-free]: Windows Sandbox 包含在 Windows 11 專業版及更高版本中，但不開源。
[^sbie-free]: Sandboxie-Plus 用於商業用途時，需要購買憑證。部分功能也需要憑證。
[^vm-free]: VirtualBox 免費開源。VMware 免費但不開源。Hyper-V 包含在 Windows 11 專業版中。
[^anyrun]: ANY.RUN 免費版的所有分析都會公開，不提供 Windows 11，每次最長執行 60 秒。商業用途需要付費版，付費版每次最長執行 11 或 20 分鐘。
[^cape]: CAPE 需要自行在 Linux 伺服器上架設。每次分析都從同一個快照開始，依設定的時間執行，結束後才顯示結果。
