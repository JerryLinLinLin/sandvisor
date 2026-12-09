[English](README.md) | [简体中文](README.zh-CN.md) | **繁體中文**

<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

# Sandvisor

<p>
  硬體隔離的 Windows 11 桌面沙盒，數秒啟動，應用程式以原生視窗直接呈現於桌面，並內建即時行為監視。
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
      <p><strong>完整的 Windows 環境與硬體級隔離</strong></p>
      <p>將任意應用程式、安裝程式、壓縮檔、文件或資料夾拖曳進 Sandvisor（或透過檔案總管右鍵選單開啟），即可在獨立的 Windows 11 硬體虛擬化環境中執行，無需在本機安裝任何驅動程式。每個沙盒都是完整的 Windows 系統，同時支援使用者模式應用程式與核心模式元件，可安全測試安裝程式、系統服務與核心驅動程式。沙盒數秒即可啟動且背景開銷低，軟體與 UAC 權限提示會以帶彩色邊框的原生視窗直接顯示在桌面上，關閉後自動清除所有變更。</p>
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
      <p><strong>彈性的網路、VPN 與資料隔離</strong></p>
      <p>可為每個沙盒分別選擇完全斷網、僅連外網（封鎖對本機與區域網路的存取）、自訂 NAT 規則或橋接模式。您也可以指定本機的 VPN 虛擬網路卡（如 WireGuard、Clash/Mihomo TUN、Tailscale、OpenVPN 或企業 VPN），讓沙盒的所有流量經由該 VPN 轉發，支援執行中即時連線、切換或中斷，並在 VPN 斷線時自動封鎖流量。共用資料夾、剪貼簿原則、視窗邊框色彩與行為監視皆可獨立控制，並於執行中即時調整，無需重新啟動沙盒。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor 可重複使用的軟體範本與快照管理">
      </picture>
      <p><strong>高度可自訂，支援快照與狀態保存</strong></p>
      <p>只需匯入一次 Windows 11 ISO，即可共用同一份基礎磁碟建立可重複使用的軟體範本，僅儲存增量變更。每個沙盒的網路、裝置、共用資料夾以及 CPU 與記憶體等運算配置皆可獨立自訂。臨時檢查可使用關閉即自動清除的一次性沙盒，長期作業則可建立持久沙盒，隨時保存快照與休眠狀態，一鍵還原或從上次中斷處繼續工作。</p>
    </td>
  </tr>
</table>

## 方案比較

| 功能特性 | Sandvisor | Windows Sandbox | Sandboxie-Plus | 傳統虛擬機（Hyper-V / VMware） |
| :--- | :---: | :---: | :---: | :---: |
| 硬體級隔離與安全性 | ✅ | ✅ | ❌ | ✅ |
| 完整 Windows 環境與核心驅動程式支援 | ✅ | ⚠️¹ | ❌ | ✅ |
| 數秒啟動 | ✅ | ⚠️² | ✅ | ❌ |
| 原生視窗直接呈現於桌面 | ✅ | ❌ | ✅ | ⚠️³ |
| 內建行為監視與關聯圖 | ✅ | ❌ | ❌ | ❌ |
| 斷網 / 僅連外網 / 自訂網路隔離 | ✅ | ⚠️⁴ | ⚠️⁵ | ✅ |
| 指定本機 VPN 網路卡轉發與斷線封鎖 | ✅ | ❌ | ⚠️⁶ | ❌ |
| 高度可自訂（範本、快照與狀態保存） | ✅ | ❌ | ⚠️⁷ | ⚠️⁸ |

¹ Windows Sandbox 使用精簡版系統映像檔且重新啟動即清除狀態，需要重新啟動才能生效的驅動程式或安裝程式無法完成。<br>
² Windows Sandbox 每次都必須重新啟動系統，通常需要 5 至 15 秒。<br>
³ 傳統虛擬機預設在獨立桌面視窗中顯示，若要以個別應用程式視窗呈現，需額外安裝整合工具並手動設定。<br>
⁴ Windows Sandbox 僅提供網路開關，無法在連線至網際網路的同時隔離本機與區域網路。<br>
⁵ Sandboxie-Plus 透過本機網路上的個別沙盒防火牆規則過濾連線，未建立獨立的虛擬網路。<br>
⁶ Sandboxie-Plus 僅在應用程式層將沙盒繫結至指定網路卡，繞過一般系統網路介面的程式仍可能逸出。<br>
⁷ Sandboxie-Plus 支援個別沙盒設定與持久沙盒，但不提供可重複使用的系統範本、磁碟快照與狀態保存。<br>
⁸ 傳統虛擬機支援快照、狀態保存與自訂硬體配置，但可重複使用的範本需要手動建立基礎映像檔並自行維護。

## 系統需求

| 項目 | 需求規格 |
| :--- | :--- |
| 作業系統 | Windows 11 x64（22H2 或以上；家用版、專業版、企業版、教育版皆適用），並啟用「虛擬機器平台」或 Hyper-V |
| 處理器 | 支援硬體虛擬化（Intel VT-x 或 AMD-V）並已於 BIOS/UEFI 啟用的 64 位元處理器 |
| 記憶體 | 最低 8 GB（建議 16 GB 以上） |
| 儲存空間 | 固態硬碟，至少保留 20 GB 可用空間 |
| Windows 11 ISO | 官方 Windows 11 專業版、企業版或教育版 x64 ISO，僅初次設定需要（家用版映像檔缺少桌面視窗串流所需元件） |

## 快速開始

1. 前往 [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest) 下載最新版安裝程式。
2. 執行安裝程式（`Sandvisor-Setup-<version>-win-x64.exe`）。
3. 依照內建的初次設定精靈匯入 Windows 11 ISO，即可開始使用沙盒。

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
