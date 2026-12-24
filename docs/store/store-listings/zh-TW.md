# Microsoft Store 商店文案（繁體中文 / zh-TW）

## 應用程式名稱
Sandvisor

## 簡短說明
硬體隔離的 Windows 11 桌面沙盒，數秒啟動，應用程式以原生視窗直接呈現於桌面，並內建即時行為監視與衍生物提取。

## 詳細說明
Sandvisor 讓你在硬體隔離的完整 Windows 11 沙盒中安全執行未知程式、安裝套件、指令碼與文件，保護日常系統與個人檔案不受影響。

透過 Windows 內建虛擬化與原生視窗融合技術，沙盒內的應用程式可直接以原生視窗呈現於主機桌面，支援跨多螢幕拖曳、高 DPI 清晰縮放與自訂彩色隔離邊框。Sandvisor 亦支援 Windows 11 家用版電腦，安裝後可在應用程式內一鍵引導啟用 Windows 虛擬機器平台。

核心功能：

- 右鍵多選與多種執行方式：在 Windows 11 檔案總管中單選或多選檔案與資料夾，右鍵一鍵送入沙盒執行，並可逐項指定隔離複製、唯讀共用或二次確認讀寫共用。
- 原生桌面視窗與應用程式多開：沙盒應用程式直接以原生視窗與本機軟體並排執行，可在多個獨立沙盒中實現同一軟體多開與多帳號並行且資料互不干擾；支援 Alt+Tab 切換、UAC 權限視窗以及彩色隔離邊框與頂部標示。
- 完整 Windows 隔離與顯示卡加速：支援使用者模式軟體與核心驅動程式測試而不影響本機，且不安裝任何第三方主機核心驅動程式；透過背景待命數秒啟動，並可選用隔離 GPU 硬體加速。
- 即時行為監視與衍生物提取：透過可篩選表格與互動式關聯圖即時追蹤處理程序階層、檔案異動、登錄檔修改與網路連線；關閉後可複查磁碟變更並安全提取衍生物回本機。
- 彈性的網路與 VPN 隔離：依沙盒獨立設定斷網、僅外網（封鎖本機與區域網路）、VPN 通道（透過本機 VPN 網路卡轉發並具斷線封鎖保護）、區域網路橋接或自訂 NAT。
- 可重複使用範本、軟體商店與快照休眠：匯入一次微軟官方 Windows 11 ISO 即可建立共用基礎磁碟的軟體範本，透過內建軟體商店以 WinGet 一鍵安裝與更新常用軟體，並隨時保存快照或休眠狀態。
- 命令列、無介面執行與 AI 介面自動化：內建 Native AOT 命令列工具（支援無介面執行、雙向檔案複製、多沙盒 GUI 與沙盒內 UAC 自動化及結構化 JSON 輸出），並可在設定中一鍵整合主流 AI 開發助手。
- 開放原始碼透明、零遙測：採用 Apache-2.0 授權開放原始碼，不收集任何使用資料、當機記錄或沙盒內容。

## 產品功能
- 採用 Windows 內建硬體虛擬化的強隔離桌面沙盒，完整支援 Windows 11 家用版與專業版
- 具彩色隔離邊框的原生桌面視窗，支援應用程式多開、多螢幕與高 DPI 清晰縮放
- Windows 11 檔案總管多選右鍵選單，支援逐項隔離複製或唯讀共用
- 支援自動清除暫時沙盒，以及具快照還原與休眠恢復的持久工作區
- 支援斷網、僅外網、VPN 通道斷線封鎖、區域網路橋接與自訂 NAT
- 內建即時行為監視與互動式關聯圖，支援關機磁碟複查與安全衍生物提取
- 可重複使用範本與內建軟體商店、背景數秒快速啟動及選用隔離 GPU 硬體加速
- 內建無介面執行與多沙盒 GUI 自動化 CLI、一鍵 AI 技能整合，Apache-2.0 開放原始碼、零遙測零資料收集

## 其他系統需求
- Windows 11 64 位元（x64，組建 22000 或以上；支援家用版、專業版、企業版、教育版）
- 支援並於 BIOS/UEFI 啟用硬體虛擬化（Intel VT-x 或 AMD-V）的 64 位元處理器
- 至少 8 GB 記憶體（建議 16 GB 以上）
- 固態硬碟，至少預留 20 GB 可用空間
- 首次初始化需準備微軟官方 Windows 11 多版本 x64 ISO（內含專業版、企業版或教育版）

## 關鍵字
- 沙盒
- 安全隔離
- 虛擬機器
- 行為監視
- sandbox
- Hyper-V
- 隱私保護

## 中繼資料與授權
- **開發者（Developed by）**：JerryLinLinLin
- **著作權與商標資訊**：Copyright © 2026 Hai Lin
- **適用授權條款**：Apache License, Version 2.0. Sandvisor is free and open-source software licensed under the Apache License 2.0. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0 or inside the Sandvisor repository LICENSE file.

## 相關連結
- **專案網站**：https://github.com/JerryLinLinLin/sandvisor
- **技術支援**：https://github.com/JerryLinLinLin/sandvisor/issues
- **隱私權政策**：https://github.com/JerryLinLinLin/sandvisor/blob/main/PRIVACY.md
