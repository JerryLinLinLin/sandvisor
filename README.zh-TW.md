[English](README.md) | [简体中文](README.zh-CN.md) | **繁體中文**

<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

# Sandvisor

<p>
  輕量級的 Windows 11 硬體隔離桌面沙盒，數秒啟動、低資源佔用，應用程式以原生視窗直接呈現於桌面，並內建即時行為監視。
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/JerryLinLinLin/sandvisor/ci.yml?label=CI" alt="CI"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><img src="https://img.shields.io/github/v/release/JerryLinLinLin/sandvisor?label=release&color=0066CC" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="#核心功能">核心功能</a> |
  <a href="#方案比較">方案比較</a> |
  <a href="#快速開始">快速開始</a> |
  <a href="#相關文件">相關文件</a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
  <img src="docs/images/hero-light.png" alt="Sandvisor 主介面：支援拖曳檔案至沙盒執行，顯示背景待命狀態與執行中的隔離沙盒">
</picture>

</div>

## 核心功能

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor 拖曳快速啟動與帶彩色隔離邊框的原生桌面視窗">
      </picture>
      <p><strong>輕量低開銷，硬體隔離數秒啟動</strong></p>
      <p>將任意應用程式、安裝程式、壓縮檔、文件或資料夾拖曳進 Sandvisor（或透過檔案總管右鍵選單開啟），即可在獨立的 Windows 11 虛擬機器中執行，不需在本機安裝核心驅動程式。整體設計輕量精簡、支援閒置記憶體自動回收且背景幾乎不佔資源，數秒內即可就緒；沙盒內的軟體與 UAC 權限提示會以帶彩色邊框的原生視窗直接顯示在桌面上，關閉後自動清除所有變更。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-monitor-dark.png">
        <img src="docs/images/feature-behavior-monitor-light.png" alt="Sandvisor 即時行為監視介面：處理程序階層、活動表格與互動式關聯圖">
      </picture>
      <p><strong>即時行為監視與衍生物提取</strong></p>
      <p>即時追蹤不信任軟體在執行期間的各項操作。透過可篩選表格或互動式關聯圖檢視處理程序階層、檔案異動、登錄檔修改與網路連線；沙盒關閉後可複查磁碟變更，並將產生的衍生物安全提取回您的電腦。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-network-isolation-dark.png">
        <img src="docs/images/feature-network-isolation-light.png" alt="Sandvisor 單一沙盒網路隔離模式與即時設定面板">
      </picture>
      <p><strong>彈性的網路與資料隔離</strong></p>
      <p>可為每個沙盒分別選擇完全斷網、僅連外網（封鎖對本機與區域網路的存取）、自訂 NAT 規則或橋接模式。共用資料夾與剪貼簿原則皆可獨立控制，網路規則、視窗邊框色彩與行為監視開關均支援於執行中即時調整，無需重新啟動沙盒。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor 可重複使用的軟體範本與快照管理">
      </picture>
      <p><strong>輕量軟體範本與一鍵快照</strong></p>
      <p>只需匯入一次 Windows 11 ISO，即可共用同一份基礎磁碟建立輕量的軟體範本，只記錄增量變更而不重複佔用完整系統空間。臨時檢查可使用關閉即自動清除的一次性沙盒，長期作業則可建立持久沙盒，支援休眠與一鍵快照，隨時還原至先前狀態。</p>
    </td>
  </tr>
</table>

## 方案比較

| 功能特性 | Sandvisor | Windows Sandbox | Sandboxie-Plus | 傳統虛擬機（Hyper-V / VMware） |
| :--- | :---: | :---: | :---: | :---: |
| 硬體級隔離（無需本機核心驅動程式） | ✅ | ✅ | ❌ | ✅ |
| 輕量低開銷，數秒內啟動 | ✅ | ⚠️¹ | ✅ | ❌ |
| 原生視窗直接呈現於桌面 | ✅ | ❌ | ✅ | ⚠️² |
| 自動清除與支援快照的持久工作區 | ✅ | ❌ | ⚠️³ | ✅ |
| 內建行為監視與關聯圖 | ✅ | ❌ | ❌ | ❌ |
| 一鍵切換斷網 / 僅連外網 / 自訂網路 | ✅ | ⚠️⁴ | ⚠️⁵ | ✅ |
| 輕量可重複使用的軟體範本 | ✅ | ❌ | ❌ | ⚠️⁶ |

¹ Windows Sandbox 每次都必須重新啟動系統，通常需要 5 至 15 秒。<br>
² 傳統虛擬機預設在獨立桌面視窗中顯示，若要以個別應用程式視窗呈現，需額外安裝整合工具並手動設定。<br>
³ Sandboxie-Plus 支援自動清除與持久沙盒，但不提供磁碟快照與休眠功能。<br>
⁴ Windows Sandbox 僅提供網路開關，無法在連線至網際網路的同時隔離本機與區域網路。<br>
⁵ Sandboxie-Plus 透過本機網路上的個別沙盒防火牆規則過濾連線，未建立獨立的虛擬網路。<br>
⁶ 傳統虛擬機支援連結複製，但需要手動建立基礎映像檔並自行維護。

## 系統需求

| 項目 | 需求規格 |
| :--- | :--- |
| 作業系統 | Windows 11 x64（22H2 或以上；家用版、專業版、企業版、教育版皆適用），並啟用「虛擬機器平台」或 Hyper-V |
| 處理器 | 支援硬體虛擬化（Intel VT-x 或 AMD-V）並已於 BIOS/UEFI 啟用的 64 位元處理器 |
| 記憶體 | 最低 8 GB（建議 16 GB 以上） |
| 儲存空間 | 固態硬碟，至少保留 20 GB 可用空間 |
| Windows 11 ISO | 官方 Windows 11 專業版、企業版或教育版 x64 ISO，僅初次設定需要（家用版映像檔缺少桌面視窗串流所需元件） |

## 快速開始

1. 前往 [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest) 下載 `Sandvisor-Setup-<version>-win-x64.exe` 與 `SHA256SUMS.txt`，安裝前先核對 SHA-256 雜湊值。
2. 執行輕量獨立的安裝程式，無需預先安裝 .NET 執行階段或額外虛擬機管理工具。
3. 依照三步驟初次設定精靈完成準備：
   - 匯入一份官方 Windows 11 專業版、企業版或教育版 x64 ISO，建立共用的基礎系統映像檔。
   - 等待左下角狀態列的背景預熱顯示為就緒。
   - 將任意應用程式、安裝程式、壓縮檔、文件或資料夾拖曳進 Sandvisor，或在檔案總管按右鍵選擇於沙盒中執行。

## 相關文件

- 系統架構規格：[簡體中文](docs/architecture.zh-CN.md) | [English](docs/architecture.md)，說明系統設計、虛擬化隔離、磁碟分層、視窗顯示與行為監視架構。
- 完整功能清單：[簡體中文](docs/feature-list.zh-CN.md) | [English](docs/feature-list.md)，收錄所有產品功能與常見使用情境。
- 開發與建置指南：[簡體中文](DEVELOPMENT.zh-CN.md) | [English](DEVELOPMENT.md)，說明本機開發環境、從原始碼建置、執行測試、封裝安裝程式與新增介面語言。

## 參與貢獻

歡迎回報問題、提出功能建議與提交 Pull Request。開始修改前請先參閱開發與建置指南（[簡體中文](DEVELOPMENT.zh-CN.md) | [English](DEVELOPMENT.md)）；提交 Pull Request 時請完整填寫 [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md)，包含必填的 AI 工具與模型使用聲明。

## 行為準則

參與本專案請遵循 [行為準則](CODE_OF_CONDUCT.md)。

## 第三方開源授權

本專案使用的第三方開源元件及其授權聲明詳列於 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)。

## 授權條款

Sandvisor 依據 [Apache License 2.0](LICENSE) 授權條款釋出。著作權與歸屬聲明請參閱 [NOTICE](NOTICE)。

<!-- 儲存庫公開後移除下方註解即可顯示 Star History：
## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
-->
