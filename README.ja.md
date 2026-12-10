[English](README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | **日本語**

<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

# Sandvisor

<p>
  数秒で起動し、アプリをネイティブウィンドウで実行して動作をリアルタイムに監視できる、ハードウェア隔離型 Windows 11 デスクトップサンドボックス。
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/JerryLinLinLin/sandvisor/ci.yml?label=CI" alt="CI"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><img src="https://img.shields.io/github/v/release/JerryLinLinLin/sandvisor?label=release&color=0066CC" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="#主な機能">主な機能</a> |
  <a href="#比較">比較</a> |
  <a href="#クイックスタート">クイックスタート</a> |
  <a href="#ドキュメント">ドキュメント</a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
  <img src="docs/images/hero-light.png" alt="Sandvisor のメイン画面：ドラッグ＆ドロップによるサンドボックス起動、待機状態、実行中の隔離サンドボックスを表示">
</picture>

</div>

## 主な機能

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="ドラッグ＆ドロップによるクイック起動とカラー隔離枠付きネイティブデスクトップウィンドウ">
      </picture>
      <p><strong>フル Windows OS とハードウェア隔離</strong></p>
      <p>アプリ、インストーラー、フォルダーをドロップするだけで、ハードウェア隔離された完全な Windows 11 環境で実行できます。お使いの PC を汚さずにユーザーモードアプリもカーネルモードドライバーも検証可能。数秒で起動してカラー枠付きのネイティブウィンドウとして表示され、終了時に自動消去されます。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-monitor-dark.png">
        <img src="docs/images/feature-behavior-monitor-light.png" alt="プロセスツリー、アクティビティ一覧、インタラクティブな関係図を表示するリアルタイム動作監視画面">
      </picture>
      <p><strong>リアルタイム動作監視とアーティファクト抽出</strong></p>
      <p>信頼できないソフトウェアの実行中の挙動をリアルタイムに追跡します。プロセス階層、ファイル変更、レジストリ操作、ネットワーク接続を検索可能な一覧やインタラクティブな関係図で確認可能。終了後にはディスク変更を精査し、生成されたアーティファクトだけを安全にローカル PC へ取り出せます。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-network-isolation-dark.png">
        <img src="docs/images/feature-network-isolation-light.png" alt="サンドボックスごとのネットワーク隔離モードとリアルタイム設定画面">
      </picture>
      <p><strong>柔軟なネットワーク・VPN・データ隔離</strong></p>
      <p>サンドボックスごとにオフライン、インターネットのみ、VPN トンネル、LAN ブリッジ、カスタム NAT を個別に選択できます。ローカル PC の任意の VPN アダプターへ全通信をルーティングし、実行中のリアルタイム切り替えや切断時の自動キルスイッチ遮断に対応。共有フォルダーやクリップボード、監視設定もサンドボックスごとに独立して隔離されます。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="再利用可能なソフトウェアテンプレートとスナップショット管理画面">
      </picture>
      <p><strong>柔軟なテンプレートとスナップショット管理</strong></p>
      <p>Windows 11 ISO を一度インポートするだけで、単一のベースディスクを共有する再利用可能なソフトウェアテンプレートを構築できます。ネットワーク、デバイス、共有フォルダー、CPU・メモリをサンドボックス単位で自由にカスタマイズし、いつでもスナップショットや休止状態を保存してロールバックや作業再開が可能です。</p>
    </td>
  </tr>
</table>

## 比較

| 機能 | Sandvisor | Windows Sandbox | Sandboxie-Plus | 従来の VM（Hyper-V / VMware） |
| :--- | :---: | :---: | :---: | :---: |
| ハードウェアレベルの隔離とセキュリティ | ✅ | ✅ | ❌ | ✅ |
| フル Windows OS とカーネルモードドライバー対応 | ✅ | ⚠️¹ | ❌ | ✅ |
| 数秒で起動 | ✅ | ⚠️² | ✅ | ❌ |
| デスクトップ上のネイティブウィンドウ表示 | ✅ | ❌ | ✅ | ⚠️³ |
| 動作監視とトレース関係図を標準搭載 | ✅ | ❌ | ❌ | ❌ |
| オフライン / インターネットのみ / カスタムネットワーク | ✅ | ⚠️⁴ | ⚠️⁵ | ✅ |
| ローカル PC の VPN アダプター経由通信とキルスイッチ | ✅ | ❌ | ⚠️⁶ | ❌ |
| カスタマイズ可能なテンプレート・スナップショット・状態保存 | ✅ | ❌ | ⚠️⁷ | ⚠️⁸ |

¹ Windows Sandbox は最小構成の Windows イメージを使用し、再起動時に状態を破棄するため、再起動を要するドライバーやインストーラーは完了できません。<br>
² Windows Sandbox は毎回新規起動するため、通常 5〜15 秒かかります。<br>
³ 従来の VM は既定で独立したデスクトップウィンドウで起動し、個別アプリウィンドウ表示には追加のゲストツールと手動設定が必要です。<br>
⁴ Windows Sandbox はネットワークのオン・オフのみ切り替え可能で、ローカル PC や LAN へのアクセスだけを選択的に遮断できません。<br>
⁵ Sandboxie-Plus はローカル PC の既存ネットワーク上でボックスごとのファイアウォール規則により通信を制御するため、独立した仮想ネットワークは提供しません。<br>
⁶ Sandboxie-Plus はアプリケーション層でボックスをネットワークアダプターにバインドするため、標準の Windows ネットワーク API を迂回するソフトウェアは制御対象外となる場合があります。<br>
⁷ Sandboxie-Plus はボックス単位の設定や永続ボックスに対応していますが、再利用可能な OS テンプレート、ディスクスナップショット、状態保存には対応していません。<br>
⁸ 従来の VM はスナップショット、状態保存、カスタムハードウェア構成に対応していますが、再利用可能なテンプレートには手動でのベースイメージ作成と継続的なメンテナンスが必要です。

## システム要件

| 項目 | 要件 |
| :--- | :--- |
| OS | Windows 11 x64（22H2 以降、Home / Pro / Enterprise / Education 対応）。「仮想マシン プラットフォーム」または Hyper-V が有効であること |
| プロセッサ | BIOS/UEFI でハードウェア仮想化（Intel VT-x または AMD-V）が有効な 64 ビット CPU |
| メモリ | 最小 8 GB RAM（16 GB 以上を推奨） |
| ストレージ | 20 GB 以上の空き容量がある SSD |
| Windows 11 ISO | 初回セットアップ用の公式 Windows 11 Pro / Enterprise / Education x64 ISO（Home の ISO にはデスクトップウィンドウのストリーミングに必要なコンポーネントが含まれていません） |

## クイックスタート

1. [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest) から最新のインストーラーをダウンロードします。
2. インストーラー（`Sandvisor-Setup-<version>-win-x64.exe`）を実行します。
3. 内蔵の初期設定ガイドに従って Windows 11 ISO をインポートすると、すぐにサンドボックスを利用できます。

## ドキュメント

- [アーキテクチャ仕様（英語）](docs/architecture.md)：システム設計、仮想化隔離、ストレージ階層化、画面ストリーミング、動作監視の内部構造。
- [機能一覧（英語）](docs/feature-list.md)：全機能カタログとエンドツーエンドの利用ワークフロー。
- [開発・ビルドガイド（英語）](DEVELOPMENT.md)：ローカル環境構築、ソースからのビルド、テスト実行、インストーラー作成、UI 言語の追加方法。

## コントリビューション

バグ報告、機能提案、プルリクエストを歓迎します。変更を加える前に [開発・ビルドガイド（英語）](DEVELOPMENT.md) をご一読ください。プルリクエストを作成する際は、使用した AI ツールおよびモデルの必須申告欄を含め、[.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) に沿ってご記入ください。

## 行動規範

本プロジェクトへの参加は [行動規範（Code of Conduct）](CODE_OF_CONDUCT.md) に準拠します。

## サードパーティライセンス

使用しているサードパーティ製オープンソースコンポーネントおよびライセンス表記は [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) に記載しています。

## ライセンス

Sandvisor は [Apache License 2.0](LICENSE) の下でライセンスされています。著作権および帰属表記の詳細は [NOTICE](NOTICE) をご覧ください。

<!-- リポジトリ公開後に以下のコメントを解除すると Star History が表示されます:
## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
-->
