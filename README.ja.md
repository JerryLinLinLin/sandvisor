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
  <a href="https://github.com/JerryLinLinLin/sandvisor/wiki/Getting-Started#install-sandvisor"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-winget-ja-light.svg"><img src="docs/images/download-winget-ja-dark.svg" height="48" alt="WinGet（Windows パッケージ管理）からインストール"></picture></a>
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
      <p>信頼できないソフトウェアの実行中の挙動をリアルタイムに追跡します。内蔵の検出ルールが挙動を MITRE ATT&amp;CK に対応付け、安全スコアと判定を常に更新します。各検出結果に関係するプロセス、ファイル変更、レジストリ操作、ネットワーク接続は、一覧や関係図で調べられます。必要に応じて詳細 API トレースを有効にすると、復号後の内容やメモリ内のプログラムも確認できます。終了後は分析レポートを読み、ディスク変更を精査し、生成されたアーティファクトだけを安全にローカル PC へ取り出せます。</p>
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
      <p>Windows 11 ISO を一度インポートするだけで、再利用できるソフトウェアテンプレートを複数作成できます。テンプレートは 1 つのベースディスクを共有します。内蔵ソフトウェアストアでは、WinGet 経由でアプリをワンクリックで導入・更新できます。ストアにないソフトウェアは、テンプレートのデスクトップで手動インストールできます。アプリは、アプリ画面や Sandvisor のマークが付いたデスクトップ・スタートメニューのショートカットから起動できます。起動のたびに一時または永続サンドボックスを選べます。スナップショットの保存や休止もいつでも行えます。</p>
    </td>
  </tr>
</table>

## 比較

### ネイティブウィンドウの操作感と仮想マシンの隔離

| 機能 | Sandvisor | Windows Sandbox | Sandboxie-Plus | App Sandbox | 仮想マシン（VMware / VirtualBox / Hyper&#8209;V） |
| :--- | :---: | :---: | :---: | :---: | :---: |
| デスクトップに開くネイティブウィンドウ | ✅ | ❌ | ✅ | ❌ | ⚠️[^vm-windows] |
| ハードウェアレベルの隔離 | ✅ | ✅ | ❌ | ✅ | ✅ |
| 一時サンドボックスが数秒で起動 | ✅ | ✅ | ✅ | ⚠️[^app-start] | ⚠️[^vm-start] |
| 同じアプリを別々のアカウントで同時に実行 | ✅ | ❌[^wsb-one] | ✅ | ✅ | ✅ |
| ドロップか右クリックでファイルを開く | ✅ | ⚠️[^wsb-open] | ✅ | ⚠️[^vm-open] | ⚠️[^vm-open] |
| 一時サンドボックスと永続サンドボックス | ✅ | ⚠️[^wsb-keep] | ✅ | ⚠️[^vm-keep] | ⚠️[^vm-keep] |
| Windows 11 Home に対応 | ✅ | ❌ | ✅ | ✅ | ⚠️[^vm-home] |
| カーネルドライバー対応の完全な Windows 11 | ✅ | ⚠️[^wsb-system] | ❌ | ✅ | ✅ |
| 隔離された GPU アクセラレーションと GPU 選択 | ✅ | ⚠️[^wsb-gpu] | ⚠️[^sbie-gpu] | ✅ | ⚠️[^vm-gpu] |
| ソフトウェアテンプレートと内蔵ストア | ✅ | ❌ | ⚠️[^sbie-template] | ⚠️[^vm-template] | ⚠️[^vm-template] |
| スナップショットと休止状態 | ✅ | ❌ | ⚠️[^sbie-snapshot] | ⚠️[^app-start] | ✅ |
| コマンドラインと AI エージェントによる操作 | ✅ | ⚠️[^wsb-cli] | ⚠️[^sbie-cli] | ✅ | ⚠️[^vm-cli] |
| LAN を守るインターネットのみモード | ✅ | ❌ | ⚠️[^sbie-network] | ⚠️[^vm-network] | ⚠️[^vm-network] |
| サンドボックスごとの VPN 選択と自動遮断 | ✅ | ❌ | ⚠️[^sbie-network] | ⚠️[^vm-network] | ⚠️[^vm-network] |
| 動作監視と安全スコア | ✅ | ❌ | ⚠️[^sbie-monitor] | ❌ | ❌ |
| 無料のオープンソース、商用利用可 | ✅ | ⚠️[^wsb-free] | ⚠️[^sbie-free] | ✅ | ⚠️[^vm-free] |

### 不審なファイルを調べる

| 機能 | Sandvisor | ANY.RUN（オンラインサービス） | CAPE Sandbox（自前のサーバー） |
| :--- | :---: | :---: | :---: |
| 有料プランなしでファイルは非公開 | ✅ | ❌[^anyrun] | ✅ |
| 有料プランなしで Windows 11 を利用 | ✅ | ❌[^anyrun] | ✅ |
| 実行時間の制限なし | ✅ | ❌[^anyrun] | ⚠️[^cape] |
| サーバー構築が不要 | ✅ | ✅ | ❌[^cape] |
| リアルタイムの脅威検出と安全スコア | ✅ | ✅ | ⚠️[^cape] |
| アプリウィンドウをデスクトップに表示 | ✅ | ❌ | ❌ |
| サンドボックスを保存して後で再開 | ✅ | ❌[^anyrun] | ❌[^cape] |
| 無料のオープンソース、商用利用可 | ✅ | ❌[^anyrun] | ✅ |

2026 年 12 月時点の各製品の公式ドキュメントに基づく比較です。

## システム要件

| 項目 | 要件 |
| :--- | :--- |
| OS | Windows 11 x64（ビルド 22000 以降、Home / Pro / Enterprise / Education 対応）。インストール後にアプリ内で Windows 仮想マシン プラットフォームを自動有効化できます |
| プロセッサ | BIOS/UEFI でハードウェア仮想化（Intel VT-x または AMD-V）が有効な 64 ビット CPU |
| メモリ | 最小 8 GB RAM（16 GB 以上を推奨） |
| ストレージ | 20 GB 以上の空き容量がある SSD |
| Windows 11 ISO | 初回セットアップ用の公式 Windows 11 マルチエディション x64 ISO（Pro / Enterprise / Education を含む）。現在の PC が Windows 11 Home の場合も公式マルチエディション ISO を使用してください（Home のみの ISO にはデスクトップウィンドウのストリーミングに必要なコンポーネントが含まれていません） |

## ユーザーガイド

インストール手順と各機能の使い方は [ユーザーガイド（英語）](https://github.com/JerryLinLinLin/sandvisor/wiki) をご覧ください。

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

## コントリビューター

<a href="https://github.com/JerryLinLinLin/sandvisor/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=JerryLinLinLin/sandvisor" alt="Sandvisor contributors">
</a>

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)

[^vm-windows]: VirtualBox はアプリウィンドウをデスクトップに表示できますが、色付きの枠はありません。VMware はバージョン 17.6 でこの機能を廃止しました。
[^app-start]: [App Sandbox](https://github.com/jamesstringer90/appsandbox) にはスナップショットがありますが、休止状態はありません。毎回 Windows デスクトップ全体を起動します。
[^vm-start]: 仮想マシンは、保存した状態から再開する場合を除き、Windows 全体を起動します。
[^wsb-one]: Windows Sandbox で同時に実行できるサンドボックスは 1 つだけです。
[^wsb-open]: Windows Sandbox では、自分でファイルをコピーして開くか、事前に構成ファイルを書く必要があります。
[^vm-open]: App Sandbox などの仮想マシンでは、自分でファイルをコピーして開く必要があります。
[^wsb-keep]: Windows Sandbox を閉じると、すべての内容が削除されます。永続モードはありません。
[^vm-keep]: App Sandbox などの仮想マシンは既定ですべての内容を保持します。元の状態に戻すには、スナップショットなどを自分で設定します。
[^vm-home]: Hyper-V には Windows 11 Pro 以上が必要です。VMware と VirtualBox は Home でも動作します。
[^wsb-system]: Windows Sandbox には Microsoft Store と Windows のオプション機能がありません。インストールしたドライバーも終了時に消えます。
[^wsb-gpu]: Windows Sandbox のグラフィックスアクセラレーションはオンとオフの切り替えのみです。
[^sbie-gpu]: Sandboxie-Plus のプログラムはローカル PC の Windows 上で動作し、GPU を隔離なしで直接使います。
[^vm-gpu]: 仮想マシンはアプリに仮想グラフィックスカードを提供し、3D 描画にローカル PC の GPU を利用できます。アプリに GPU を直接使わせるには手動設定が必要か、対応していません。
[^sbie-template]: Sandboxie-Plus はサンドボックスを準備済みのスナップショットに戻せますが、ソフトウェアストアはありません。
[^vm-template]: App Sandbox のテンプレートに含まれるのは Windows だけです。ほかの仮想マシンでは、テンプレートのアプリを自分でインストールし、更新します。いずれにもソフトウェアストアはありません。
[^sbie-snapshot]: Sandboxie-Plus はサンドボックス内のファイルを保存できますが、実行中のプログラムは保存できません。
[^wsb-cli]: Windows Sandbox のコマンドラインには Windows 11 24H2 以降が必要です。プログラムの出力は取得できません。
[^sbie-cli]: Sandboxie-Plus のコマンドラインはプログラムの起動と停止に使います。AI 接続は問題調査用の機能です。
[^vm-cli]: 仮想マシンのコマンドは製品ごとに異なります。AI エージェントがアプリを操作するには追加のツールが必要です。
[^sbie-network]: Sandboxie-Plus はローカル PC のネットワーク上で通信を制限します。VPN アダプターへの関連付けは、一部のプログラムに回避されることがあります。
[^vm-network]: App Sandbox などの仮想マシンでは、ネットワーク、VPN、ファイアウォールの規則を自分で設定します。
[^sbie-monitor]: Sandboxie-Plus のトレースログは問題調査用の生のアクセス記録です。安全スコアはありません。
[^wsb-free]: Windows Sandbox は Windows 11 Pro 以上に含まれますが、オープンソースではありません。
[^sbie-free]: Sandboxie-Plus の商用利用には有料の証明書が必要です。一部の機能にも証明書が必要です。
[^vm-free]: VirtualBox は無料のオープンソースです。VMware は無料ですが、オープンソースではありません。Hyper-V は Windows 11 Pro に含まれます。
[^anyrun]: ANY.RUN の無料プランでは、すべての分析が公開され、Windows 11 は使えず、1 回の実行は最長 60 秒です。商用利用には有料プランが必要で、1 回の実行は最長 11 分または 20 分です。
[^cape]: CAPE は Linux サーバー上に自分で構築します。分析は毎回同じスナップショットから始まり、設定した時間だけ実行されます。結果は終了後に表示されます。
