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
  <a href="https://github.com/JerryLinLinLin/sandvisor/wiki"><img src="https://img.shields.io/badge/user%20guide-wiki-6F42C1" alt="User Guide"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-github-ja-light.svg"><img src="docs/images/download-github-ja-dark.svg" height="48" alt="GitHub Releases からダウンロード"></picture></a>
  &nbsp;
  <a href="https://apps.microsoft.com/detail/xp8bgk9l2r99vn"><picture><source media="(prefers-color-scheme: dark)" srcset="https://get.microsoft.com/images/ja%20light.svg"><img src="https://get.microsoft.com/images/ja%20dark.svg" height="48" alt="Microsoft Store からダウンロード"></picture></a>
  &nbsp;
  <a href="#インストール"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-winget-ja-light.svg"><img src="docs/images/download-winget-ja-dark.svg" height="48" alt="WinGet（Windows パッケージ管理）からインストール"></picture></a>
</p>

</div>

## 主な機能

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-context-menu-dark.png">
        <img src="docs/images/feature-context-menu-light.png" alt="Windows 11 エクスプローラーの複数選択 Sandvisor 右クリックメニュー、項目別の起動オプション画面、バックグラウンド起動の進捗通知">
      </picture>
      <p><strong>右クリック複数選択と選べる起動方式</strong></p>
      <p>Windows 11 エクスプローラーで単一または複数のファイルやフォルダーを右クリックし、自動消去またはデータ保持のサンドボックスで直接実行できます。起動オプションでは項目ごとに、独立した複製を渡す分離コピーや、選択したホストのファイルやフォルダーをそのまま共有する読み取り専用共有を選べます。指定フォルダーの読み書き共有や、既存のサンドボックスへの直接送信にも対応します。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-native-windows-dark.png">
        <img src="docs/images/feature-native-windows-light.png" alt="Windows 11 のホストデスクトップ上で通常アプリと並び、カラー隔離枠付きネイティブウィンドウとして動作するサンドボックスアプリ">
      </picture>
      <p><strong>ネイティブウィンドウとアプリの多重起動</strong></p>
      <p>サンドボックス内のアプリを、普段使うソフトと並べてホストデスクトップ上のネイティブウィンドウとして直接実行できます。複数の独立したサンドボックスで同じソフトを同時に起動でき、データを分離したまま多重起動や複数アカウントの並行利用が行えます。AI エージェントがサンドボックス内のアプリをバックグラウンドで操作している間も、作業を続けられます。キーボード、マウス、作業中のウィンドウは影響を受けません。操作の様子はリアルタイムで確認できます。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor クイック起動画面と、カーネルドライバーおよび隔離 GPU アクセラレーションを実行する Windows 11 サンドボックスウィンドウ">
      </picture>
      <p><strong>フル Windows OS・ハードウェア隔離・GPU アクセラレーション</strong></p>
      <p>アプリ、インストーラー、フォルダーをドロップするだけで、ハードウェア隔離された完全な Windows 11 環境で実行でき、Windows 11 Home 搭載 PC にも対応します。ホスト環境を変えずにユーザーモードアプリとカーネルモードドライバーの両方を検証できます。バックグラウンド待機により数秒で起動し、自動消去・永続モードやオプトインの隔離 GPU アクセラレーションを利用できます。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-monitor-dark.png">
        <img src="docs/images/feature-behavior-monitor-light.png" alt="実行中のサンドボックスの安全スコア、動作プロファイル、スコア推移、MITRE ATT&amp;CK 手法を表示する Sandvisor のリアルタイム分析画面">
      </picture>
      <p><strong>リアルタイム脅威検出と動作監視</strong></p>
      <p>信頼できないソフトウェアの実行中の挙動をリアルタイムに追跡します。内蔵の検出ルールが挙動を MITRE ATT&amp;CK に対応付け、安全スコアと判定を常に更新します。自分の AI モデルを接続しない限り、すべてオフラインで完結します。各検出結果に関係するプロセス、ファイル変更、レジストリ操作、ネットワーク接続は、一覧や関係図で調べられます。必要に応じて詳細 API トレースを有効にすると、復号後の内容やメモリ内のプログラムも確認できます。終了後は分析レポートを読み、ディスク変更を精査し、生成されたアーティファクトだけを安全にローカル PC へ取り出せます。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-network-isolation-dark.png">
        <img src="docs/images/feature-network-isolation-light.png" alt="ホストの VPN アダプターへ接続された VPN トンネルを含むサンドボックスごとの 5 つのネットワーク隔離モード">
      </picture>
      <p><strong>柔軟なネットワーク・VPN・データ隔離</strong></p>
      <p>サンドボックスごとにオフライン、インターネットのみ、VPN トンネル、LAN ブリッジ、カスタム NAT を個別に選択できます。ローカル PC の任意の VPN アダプターへ全通信をルーティングでき、実行中のリアルタイム切り替えや切断時の自動キルスイッチ遮断に対応します。共有フォルダーや一時マウントは実行中に即時解除でき、クリップボードと監視設定もサンドボックスごとに独立して機能します。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="再利用可能なソフトウェアテンプレートとスナップショット管理画面">
      </picture>
      <p><strong>柔軟なテンプレート、内蔵ソフトウェアストアとアプリランチャー</strong></p>
      <p>Windows 11 ISO を一度インポートするだけで、再利用できるソフトウェアテンプレートを複数作成できます。テンプレートは 1 つのベースディスクを共有します。内蔵ソフトウェアストアでは、WinGet 経由でアプリをワンクリックで導入・更新できます。アプリは、アプリ画面や Sandvisor のマークが付いたデスクトップ・スタートメニューのショートカットから起動できます。起動のたびに一時または永続サンドボックスを選べます。スナップショットの保存や休止もいつでも行えます。</p>
    </td>
  </tr>
</table>

## 比較

| 機能 | Sandvisor | Windows Sandbox | Sandboxie-Plus | 従来の VM（Hyper-V / VMware） |
| :--- | :---: | :---: | :---: | :---: |
| ハードウェアレベルの隔離とセキュリティ | ✅ | ✅ | ❌ | ✅ |
| フル Windows OS とカーネルモードドライバー対応 | ✅ | ⚠️¹ | ❌ | ✅ |
| Windows 11 Home に対応 | ✅ | ❌ | ✅ | ⚠️² |
| 数秒で起動 | ✅ | ⚠️³ | ✅ | ❌ |
| 自動消去の一時モードと永続ワークスペースの両立 | ✅ | ⚠️⁴ | ✅ | ⚠️⁵ |
| 右クリックメニューとドラッグ＆ドロップによるワンクリック起動 | ✅ | ❌ | ✅ | ❌ |
| 隔離枠付きのネイティブデスクトップウィンドウ | ✅ | ❌ | ✅ | ⚠️⁶ |
| 隔離された GPU アクセラレーションとマルチ GPU 選択 | ✅ | ⚠️⁷ | ❌ | ⚠️⁸ |
| リアルタイム動作監視、脅威検出、安全スコア | ✅ | ❌ | ❌ | ❌ |
| 終了後のディスク変更確認と安全なアーティファクト抽出 | ✅ | ❌ | ⚠️⁹ | ❌ |
| オフライン / インターネットのみ / ブリッジ / カスタムネットワーク | ✅ | ⚠️¹⁰ | ⚠️¹¹ | ✅ |
| ローカル PC の VPN アダプター経由通信と自動キルスイッチ | ✅ | ❌ | ⚠️¹² | ❌ |
| サンドボックス単位の共有フォルダー・クリップボード・実行中変更 | ✅ | ⚠️¹³ | ⚠️¹⁴ | ⚠️¹⁵ |
| 再利用可能なソフトウェアテンプレートと共有ベース OS | ✅ | ❌ | ❌ | ⚠️¹⁶ |
| テンプレート内蔵ソフトウェアストアとワンクリック更新 | ✅ | ❌ | ❌ | ❌ |
| ディスクスナップショットと休止状態の保存 | ✅ | ❌ | ❌ | ✅ |
| スクリプト対応 CLI・ヘッドレス実行・AI GUI 自動化 | ✅ | ❌ | ⚠️¹⁷ | ⚠️¹⁸ |

¹ Windows Sandbox は Microsoft Store や一部のシステム機能を省いた最小構成の Windows を実行し、終了時にインストール済みドライバーや OS 変更をすべて破棄します。<br>
² Hyper-V は Windows 11 Pro 以上が必要ですが、VMware などのサードパーティ製仮想マシンは Home でも動作します。<br>
³ Windows Sandbox は毎回新規起動するため、通常 5〜15 秒かかります。<br>
⁴ Windows Sandbox は使い捨て実行のみに対応しており、終了時にすべての変更が消去され、永続ワークスペースは保持できません。<br>
⁵ 従来の VM は既定で永続保存されるため、使い捨て運用には毎回手動でのスナップショット作成と復元が必要です。<br>
⁶ 従来の VM は既定で独立したデスクトップウィンドウで起動し、個別アプリウィンドウ表示には追加のゲストツールと手動設定が必要で、視認性の高い隔離枠も備えていません。<br>
⁷ Windows Sandbox は既定の仮想グラフィックスのオン・オフのみで、サンドボックス単位の切り替えやマルチ GPU 選択には対応していません。<br>
⁸ 従来の VM は既定で仮想 3D グラフィックスに依存することが多く、PC の専用 GPU を利用するには煩雑な手動設定が必要です。<br>
⁹ Sandboxie-Plus はサンドボックスフォルダーの閲覧や一部ユーザーファイルの取り出しに対応していますが、システム全体のディスク変更確認は備えていません。<br>
¹⁰ Windows Sandbox はネットワーク全体のオン・オフのみで、インターネット接続を維持しながらローカル PC や LAN を隔離できません。<br>
¹¹ Sandboxie-Plus はローカル PC の既存ネットワーク上でルールによる通信制御を行うため、独立した隔離ネットワークは提供しません。<br>
¹² Sandboxie-Plus はアプリ単位でアダプターを関連付けるため、通常の通信経路を迂回するソフトウェアを完全に防げず、システム全体の自動キルスイッチもありません。<br>
¹³ Windows Sandbox は単一の使い捨てセッションのみでクリップボードも単純なオン・オフのみ（片方向制限なし）。実行中の変更（Windows 11 24H2 以降のみ）も基本的な共有フォルダーや入出力に限られ、ネットワーク・VPN・監視のリアルタイム制御はありません。<br>
¹⁴ Sandboxie-Plus はローカル PC 上のファイルやアクセス規則で制御するため、独立した周辺機器や環境の完全な隔離は行いません。<br>
¹⁵ 従来の VM は共有フォルダーやクリップボードに対応していますが、ネットワーク隔離や VPN 経路、デバイス権限の切り替えには再設定や再起動を伴うことが一般的です。<br>
¹⁶ 従来の VM はテンプレート作成に対応していますが、ベース OS イメージの準備と継続的な保守を手動で行う必要があります。<br>
¹⁷ Sandboxie-Plus は基本的なコマンドライン起動オプションを備えていますが、ヘッドレス VM 実行、構造化 JSON 出力、内蔵 GUI 自動化には対応していません。<br>
¹⁸ 従来の VM にはライフサイクル管理コマンドがありますが、ヘッドレス実行、双方向ファイル転送、GUI や AI 自動化には外部ゲストツールと手動設定が必要です。

## システム要件

| 項目 | 要件 |
| :--- | :--- |
| OS | Windows 11 x64（ビルド 22000 以降、Home / Pro / Enterprise / Education 対応）。インストール後にアプリ内で Windows 仮想マシン プラットフォームを自動有効化できます |
| プロセッサ | BIOS/UEFI でハードウェア仮想化（Intel VT-x または AMD-V）が有効な 64 ビット CPU |
| メモリ | 最小 8 GB RAM（16 GB 以上を推奨） |
| ストレージ | 20 GB 以上の空き容量がある SSD |
| Windows 11 ISO | 初回セットアップ用の公式 Windows 11 マルチエディション x64 ISO（Pro / Enterprise / Education を含む）。現在の PC が Windows 11 Home の場合も公式マルチエディション ISO を使用してください（Home のみの ISO にはデスクトップウィンドウのストリーミングに必要なコンポーネントが含まれていません） |

## インストール

[WinGet](https://learn.microsoft.com/windows/package-manager/winget/) で Sandvisor をインストールするか、[GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest) または [Microsoft Store](https://apps.microsoft.com/detail/xp8bgk9l2r99vn) からスタンドアロンインストーラーをダウンロードしてください。

```powershell
winget install JerryLinLinLin.Sandvisor
```

更新はいつでも `winget upgrade JerryLinLinLin.Sandvisor` で実行でき、アプリ内蔵の自動アップデートにも対応しています。

## CLI と AI エージェントスキル

`sandvisor` は、スクリプトや AI エージェント向けのコマンドラインツールです。サンドボックス、スナップショット、テンプレート、ベースイメージ、ネットワーク、設定を管理できます。テンプレートアプリの起動（`app`）、ウィンドウを開かないコマンド実行（`exec`、`sandbox job`）、双方向のファイルコピー（`cp`）にも対応します。さらに、サンドボックス内のアプリ画面や UAC プロンプトの操作（`gui`、`gui uac`）、動作記録の取得、診断情報のエクスポートも行えます。すべてのコマンドが `--json` 出力と決まった終了コードに対応し、管理者権限が必要なときは UAC の承認を求めます。内蔵の AI エージェントスキルは、アプリの **設定 → 統合** からワンクリックで導入できます。

```powershell
# サービス状態と実行中サンドボックスを確認
sandvisor status --json

# 自動クリーンアップされる一時サンドボックス内でヘッドレスコマンドを実行（GUI/RDP 不要）
sandvisor exec --ephemeral --network air-gapped --json -- whoami /groups

# バックグラウンドでサンドボックスを起動し、ホストのフォーカスやカーソルを奪わずに GUI アプリを自動操作
sandvisor sandbox start Dev-Box --background --json
sandvisor gui snapshot Dev-Box --annotate --screenshot .\ui.png --overwrite --json
sandvisor gui click Dev-Box --ref e12 --snapshot-id snap-1 --json

# インターネット専用の一時サンドボックスで動作監視付き実行
sandvisor run --mode ephemeral --network internet-only --monitoring C:\Downloads\sample.exe

# 内蔵 AI エージェントスキルを表示、または Claude Code / Antigravity / Gemini CLI / Codex / Copilot 等へインストール
sandvisor skill show
sandvisor skill install --detected
```

## ドキュメント

- [アーキテクチャ仕様（英語）](docs/architecture/README.md)：仮想化隔離、ストレージ階層化、画面ストリーミング、オプトイン深層 API トレース、ゼロトラストフォレンジック、動作検出を網羅する章構成の設計資料。
- [機能一覧（英語）](docs/feature-list.md)：全機能カタログとエンドツーエンドの利用ワークフロー。
- [開発・ビルドガイド（英語）](DEVELOPMENT.md)：ローカル環境構築、ソースからのビルド、テスト実行、インストーラー作成、UI 言語の追加方法。

## コントリビューション

バグ報告、機能提案、翻訳、プルリクエストを歓迎します。変更を加える前に [コントリビューションガイド（英語）](CONTRIBUTING.md) と [開発・ビルドガイド（英語）](DEVELOPMENT.md) をご一読ください。

## 行動規範

本プロジェクトへの参加は [行動規範（Code of Conduct）](CODE_OF_CONDUCT.md) に準拠します。

## セキュリティ

セキュリティ脆弱性の非公開報告については、[セキュリティポリシー](SECURITY.md) をご覧ください。

## サードパーティライセンス

使用しているサードパーティ製オープンソースコンポーネントおよびライセンス表記は [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) に記載しています。

## ライセンス

Copyright © 2026 Hai Lin. Sandvisor は [Apache License 2.0](LICENSE) の下でライセンスされています。著作権および帰属表記の詳細は [NOTICE](NOTICE) をご覧ください。

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
