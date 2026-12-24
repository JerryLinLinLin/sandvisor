# Microsoft Store 商店文案（简体中文 / zh-CN）

## 应用名称
Sandvisor

## 简短说明
硬件隔离的 Windows 11 桌面沙盒，秒级启动，应用以原生窗口直接呈现在桌面，并内置实时行为监视与衍生物提取。

## 详细说明
Sandvisor 让你在硬件隔离的完整 Windows 11 沙盒中安全运行未知程序、安装包、脚本与文档，保护你的日常系统与个人文件不受影响。

基于 Windows 内置虚拟化与原生窗口融合技术，沙盒内的应用可直接以原生窗口呈现在主机桌面上，支持跨多显示器拖拽、高 DPI 清晰缩放与自定义彩色隔离边框。Sandvisor 同样支持 Windows 11 家庭版电脑，安装后可在应用内一键引导启用 Windows 虚拟机平台。

核心功能：

- 右键多选与多种运行方式：在 Windows 11 文件资源管理器中单选或多选文件与文件夹，右键一键送入沙盒运行，并支持按项选择隔离复制、只读共享或二次确认读写共享。
- 原生桌面窗口与应用多开：沙盒应用直接以原生窗口与本机软件并排运行，可在多个独立沙盒中实现同一软件多开与多账号并行且数据互不干扰；支持 Alt+Tab 切换、UAC 权限弹窗以及彩色隔离边框与顶部标识。
- 完整 Windows 隔离与显卡加速：支持用户态软件与内核驱动测试而不影响本机，不安装任何第三方系统内核驱动；借助后台待命实现数秒启动，并支持按需开启隔离 GPU 硬件加速。
- 实时行为监视与衍生物提取：通过可筛选表格与交互式关系图谱实时追踪进程层级、文件改动、注册表修改与网络连接；沙盒关闭后可复查磁盘变更并安全提取衍生物回本机。
- 灵活的网络与 VPN 隔离：为每个沙盒独立配置断网、仅外网（屏蔽本机与局域网）、VPN 隧道（经由本机 VPN 网卡转发并支持断线阻断）、局域网桥接或自定义 NAT。
- 可复用模板、软件商店与快照休眠：导入一次微软官方 Windows 11 ISO 即可构建共享基础盘的软件模板，在内置软件商店中通过 WinGet 一键安装与更新常用软件，并随时保存快照或休眠状态。
- 命令行、无头执行与 AI 界面自动化：内置 Native AOT 命令行工具（支持无头执行、双向文件复制、多沙盒 GUI 与 UAC 自动化及结构化 JSON 输出），并支持在设置中一键接入主流 AI 编程助手。
- 开源透明、零遥测：基于 Apache-2.0 协议完全开源，不收集任何使用数据、崩溃日志或沙盒内容。

## 产品功能
- 基于 Windows 内置硬件虚拟化的强隔离桌面沙盒，全面支持 Windows 11 家庭版与专业版
- 带彩色隔离边框的原生桌面窗口，支持应用多开、多显示器与高 DPI 清晰缩放
- Windows 11 文件资源管理器多选右键菜单，支持逐项隔离复制或只读共享
- 支持用完自动清理的临时沙盒，以及带快照回滚与休眠恢复的持久化工作区
- 支持断网、仅外网、本机 VPN 隧道断线阻断、局域网桥接与自定义 NAT 五种网络模式
- 内置实时行为监视与交互式关系图谱，支持关机磁盘核验与安全衍生物提取
- 可复用模板与内置软件商店、后台秒级快速启动及可选隔离 GPU 硬件加速
- 内置无头执行与多沙盒 GUI 自动化 CLI、一键 AI 技能集成，Apache-2.0 开源、零遥测零数据收集

## 其他系统要求
- Windows 11 64 位（x64，版本 22000 及以上；支持家庭版、专业版、企业版与教育版）
- 支持并在 BIOS/UEFI 中开启硬件虚拟化（Intel VT-x 或 AMD-V）的 64 位处理器
- 最低 8 GB 内存（推荐 16 GB 及以上）
- 固态硬盘，至少预留 20 GB 可用存储空间
- 首次初始化需准备一份微软官方 Windows 11 多版本 x64 ISO（内含专业版、企业版或教育版）

## 关键字
- 沙盒
- 安全隔离
- 虚拟机
- 行为监视
- sandbox
- Hyper-V
- 隐私安全

## 元数据与许可
- **开发者（Developed by）**：JerryLinLinLin
- **版权与商标信息**：Copyright © 2026 Hai Lin
- **适用许可条款**：Apache License, Version 2.0. Sandvisor is free and open-source software licensed under the Apache License 2.0. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0 or inside the Sandvisor repository LICENSE file.

## 相关链接
- **项目主页**：https://github.com/JerryLinLinLin/sandvisor
- **问题反馈**：https://github.com/JerryLinLinLin/sandvisor/issues
- **隐私政策**：https://github.com/JerryLinLinLin/sandvisor/blob/main/PRIVACY.md
