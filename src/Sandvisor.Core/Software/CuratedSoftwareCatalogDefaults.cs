using Sandvisor.Core.Models;

namespace Sandvisor.Core.Software;

/// <summary>
/// Built-in offline fallback metadata for curated software store entries and starter combos.
/// Contains strictly text metadata and WinGet package IDs (zero proprietary third-party icon binaries).
/// Real 64x64 PNG icons and refreshed version numbers are fetched and SHA-256 verified from <c>gh-pages</c>.
/// </summary>
public static class CuratedSoftwareCatalogDefaults
{
    public static class CategoryIds
    {
        public const string All = "all";
        public const string Browser = "browser";
        public const string Office = "office";
        public const string Dev = "dev";
        public const string Security = "security";
        public const string Messaging = "messaging";
        public const string Util = "util";
    }

    public static SoftwareCatalogManifest CreateFallbackManifest()
    {
        return new SoftwareCatalogManifest(
            SchemaVersion: 1,
            UpdatedAtUtc: new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero),
            Entries: CreateFallbackEntries(),
            Combos: CreateFallbackCombos(),
            WinGetBootstrapAssets: null);
    }

    private static IReadOnlyList<SoftwareCatalogEntry> CreateFallbackEntries()
    {
        return
        [
            // Browsers
            Entry("Google.Chrome", "Google Chrome", CategoryIds.Browser, 112, false,
                "Fast mainstream web browser", "主流网页浏览器", "主流網頁瀏覽器", "主流の Web ブラウザ",
                ["chrome", "browser", "web", "google"]),
            Entry("Mozilla.Firefox", "Firefox", CategoryIds.Browser, 64, false,
                "Open-source privacy browser", "开源隐私浏览器", "開源隱私瀏覽器", "オープンソースのプライバシーブラウザ",
                ["firefox", "mozilla", "browser"]),
            Entry("Brave.Brave", "Brave", CategoryIds.Browser, 108, false,
                "Privacy browser with built-in blocker", "内置拦截隐私浏览器", "內建攔截隱私瀏覽器", "広告ブロック内蔵ブラウザ",
                ["brave", "browser", "privacy"]),
            Entry("TorProject.TorBrowser", "Tor Browser", CategoryIds.Browser, 98, false,
                "Anonymous onion-routed browser", "洋葱路由匿名浏览器", "洋蔥路由匿名瀏覽器", "匿名ルーティングブラウザ",
                ["tor", "onion", "anonymous"]),

            // Office & Reading
            Entry("SumatraPDF.SumatraPDF", "SumatraPDF", CategoryIds.Office, 15, false,
                "Ultra-fast lightweight PDF viewer", "极轻量 PDF 阅读器", "極輕量 PDF 閱讀器", "超軽量 PDF ビューア",
                ["pdf", "epub", "reader", "sumatra"]),
            Entry("TheDocumentFoundation.LibreOffice", "LibreOffice", CategoryIds.Office, 345, true,
                "Open-source Word, Excel & PPT suite", "开源办公文档套件", "開源辦公文件套件", "オープンソースオフィススイート",
                ["office", "word", "excel", "docx", "xlsx"]),
            Entry("Kingsoft.WPSOffice.CN", "WPS Office", CategoryIds.Office, 260, false,
                "Office suite for Chinese documents", "兼容中文排版办公套件", "相容中文排版辦公套件", "ドキュメント作成オフィスソフト",
                ["wps", "office", "kingsoft"]),
            Entry("Adobe.Acrobat.Reader.64-bit", "Acrobat Reader", CategoryIds.Office, 295, false,
                "Official Adobe PDF viewer", "Adobe 官方 PDF 阅读器", "Adobe 官方 PDF 閱讀器", "Adobe 公式 PDF ビューア",
                ["adobe", "pdf", "acrobat"]),
            Entry("Notepad++.Notepad++", "Notepad++", CategoryIds.Office, 5, false,
                "Fast code and plain-text editor", "轻快代码与文本查看器", "輕快程式碼與純文字編輯器", "軽量コード・テキストエディタ",
                ["notepad", "text", "editor"]),
            Entry("Obsidian.Obsidian", "Obsidian", CategoryIds.Office, 86, false,
                "Local-first Markdown knowledge base", "本地 Markdown 笔记软件", "本機 Markdown 筆記軟體", "ローカル Markdown ノート",
                ["markdown", "notes", "obsidian"]),

            // Developer & Runtimes
            Entry("Microsoft.VisualStudioCode", "VS Code", CategoryIds.Dev, 102, false,
                "Versatile code editor and debugger", "通用代码编辑器", "通用程式碼編輯器", "汎用コードエディタ",
                ["vscode", "code", "editor", "ide"]),
            Entry("Git.Git", "Git", CategoryIds.Dev, 66, false,
                "Version control and Git Bash", "分布式版本控制与 Bash", "分散式版本控制與 Bash", "バージョン管理と Git Bash",
                ["git", "scm", "bash"]),
            Entry("Python.Python.3.12", "Python 3.12", CategoryIds.Dev, 26, false,
                "Python runtime and pip toolchain", "Python 与 pip 环境", "Python 與 pip 環境", "Python ランタイムと pip",
                ["python", "pip", "script"]),
            Entry("OpenJS.NodeJS.LTS", "Node.js LTS", CategoryIds.Dev, 31, false,
                "Long-term support Node & npm runtime", "Node 与 npm 运行时", "Node 與 npm 執行環境", "Node.js と npm ランタイム",
                ["node", "nodejs", "npm", "javascript"]),
            Entry("Microsoft.WindowsTerminal", "Windows Terminal", CategoryIds.Dev, 38, true,
                "Modern tabbed command-line terminal", "现代多标签终端", "現代多分頁終端機", "モダンなタブ対応ターミナル",
                ["terminal", "wt", "shell", "powershell"]),
            Entry("Postman.Postman", "Postman", CategoryIds.Dev, 145, false,
                "API inspection and request client", "API 接口调试工具", "API 介面除錯工具", "API テスト・デバッグツール",
                ["api", "http", "rest", "postman"]),

            // Security & RE
            Entry("Microsoft.Sysinternals.Suite", "Sysinternals", CategoryIds.Security, 48, false,
                "ProcMon & Process Explorer toolkit", "微软系统诊断套件", "微軟系統診斷套件", "Microsoft 診断ツール群",
                ["sysinternals", "procmon", "procexp"]),
            Entry("x64dbg.x64dbg", "x64dbg", CategoryIds.Security, 34, true,
                "Open-source x64/x32 binary debugger", "开源二进制调试器", "開源二進位除錯器", "オープンソースバイナリデバッガ",
                ["debugger", "reverse", "x64dbg", "re"]),
            Entry("WiresharkFoundation.Wireshark", "Wireshark", CategoryIds.Security, 86, false,
                "Network packet capture analyzer", "网络协议抓包分析", "網路協定封包分析", "ネットワークパケット解析",
                ["pcap", "network", "packet", "wireshark"],
                noteTip: new SoftwareCatalogLocalizedText(
                    "Includes the Npcap driver; if silent setup prompts, finish installation in the editor desktop.",
                    "包含 Npcap 驱动，静默安装若遇弹窗可一键转编辑桌面确认。",
                    "包含 Npcap 驅動程式，靜默安裝若遇提示可一鍵轉編輯桌面確認。",
                    "Npcap ドライバを含みます。サイレント導入で応答が必要な場合は編集デスクトップで完了できます。")),
            Entry("horsicq.DIE-engine", "Detect It Easy", CategoryIds.Security, 42, false,
                "PE packer and compiler detector", "PE 查壳与静态识别", "PE 查殼與靜態識別", "PE パッカー・コンパイラ判定",
                ["die", "pe", "packer", "malware"]),
            Entry("MHNexus.HxD", "HxD", CategoryIds.Security, 4, false,
                "Fast hexadecimal binary editor", "高速十六进制编辑器", "高速十六進位編輯器", "高速バイナリエディタ",
                ["hex", "binary", "hxd"]),

            // Messaging
            Entry("Tencent.WeChat", "WeChat", CategoryIds.Messaging, 215, false,
                "Isolated messaging desktop client", "隔离运行微信客户端", "隔離執行微信用戶端", "デスクトップメッセージアプリ",
                ["wechat", "weixin", "微信", "im"],
                noteTip: new SoftwareCatalogLocalizedText(
                    "After silent install, open the editor desktop or sandbox to sign in via QR code.",
                    "静默安装完成后，可打开编辑桌面或在沙盒内扫码登录。",
                    "靜默安裝完成後，可開啟編輯桌面或在沙盒內掃碼登入。",
                    "インストール完了後、編集デスクトップまたはサンドボックス内で QR ログインしてください。")),
            Entry("Tencent.QQ", "QQ", CategoryIds.Messaging, 185, true,
                "Tencent instant messaging client", "腾讯即时通讯客户端", "騰訊即時通訊用戶端", "Tencent メッセンジャー",
                ["qq", "tencent", "im"]),
            Entry("Telegram.TelegramDesktop", "Telegram", CategoryIds.Messaging, 52, false,
                "Lightweight cross-platform messenger", "轻量跨平台即时通讯", "輕量跨平台即時通訊", "軽量メッセンジャー",
                ["telegram", "tg", "im"]),
            Entry("Discord.Discord", "Discord", CategoryIds.Messaging, 118, false,
                "Voice and community chat client", "社区语音与消息客户端", "社群語音與訊息用戶端", "音声・テキストチャット",
                ["discord", "chat", "voice"]),
            Entry("Alibaba.DingTalk.Mainland", "DingTalk", CategoryIds.Messaging, 240, false,
                "Enterprise collaboration client", "钉钉协同办公客户端", "釘釘協同辦公用戶端", "ビジネスチャットツール",
                ["dingtalk", "钉钉", "alibaba"]),

            // Utilities & Media
            Entry("7zip.7zip", "7-Zip", CategoryIds.Util, 2, true,
                "Essential 7z/RAR/ZIP archive tool", "压缩解压必备工具", "壓縮解壓必備工具", "定番圧縮・展開ツール",
                ["7z", "zip", "rar", "archive"]),
            Entry("VideoLAN.VLC", "VLC", CategoryIds.Util, 43, false,
                "All-format open-source media player", "全格式开源影音播放器", "全格式開源影音播放器", "多形式対応メディアプレイヤー",
                ["vlc", "video", "audio", "media"]),
            Entry("Daum.PotPlayer", "PotPlayer", CategoryIds.Util, 36, false,
                "High-performance local video player", "高性能本地影音播放器", "高效能本機影音播放器", "高性能ローカル動画プレイヤー",
                ["potplayer", "video", "media"]),
            Entry("voidtools.Everything", "Everything", CategoryIds.Util, 2, false,
                "Instant local NTFS file search", "瞬时本地文件搜索", "瞬時本機檔案搜尋", "高速ローカルファイル検索",
                ["search", "everything", "ntfs"]),
            Entry("Microsoft.PowerToys", "PowerToys", CategoryIds.Util, 280, false,
                "Windows power-user utilities", "微软系统增强工具集", "微軟系統增強工具集", "Windows 拡張ユーティリティ",
                ["powertoys", "utilities", "microsoft"]),
            Entry("Microsoft.VCRedist.2015+.x64", "VC++ Runtime", CategoryIds.Util, 24, false,
                "Visual C++ runtime for portable apps", "便携软件基础运行库", "可攜軟體基礎執行庫", "Visual C++ ランタイム",
                ["vcredist", "cpp", "runtime", "dll"]),
        ];
    }

    private static IReadOnlyList<SoftwareCatalogCombo> CreateFallbackCombos()
    {
        return
        [
            new SoftwareCatalogCombo(
                Id: "office",
                Name: new SoftwareCatalogLocalizedText("Office & Reading", "办公与阅读", "辦公與閱讀", "オフィス・閲覧"),
                WingetIds:
                [
                    "Google.Chrome",
                    "SumatraPDF.SumatraPDF",
                    "TheDocumentFoundation.LibreOffice",
                    "7zip.7zip",
                    "Microsoft.VCRedist.2015+.x64",
                ]),
            new SoftwareCatalogCombo(
                Id: "dev",
                Name: new SoftwareCatalogLocalizedText("Isolated Dev", "隔离开发", "隔離開發", "隔離開発"),
                WingetIds:
                [
                    "Microsoft.VisualStudioCode",
                    "Git.Git",
                    "Python.Python.3.12",
                    "OpenJS.NodeJS.LTS",
                    "7zip.7zip",
                ]),
            new SoftwareCatalogCombo(
                Id: "security",
                Name: new SoftwareCatalogLocalizedText("Security & RE", "安全分析", "安全分析", "セキュリティ解析"),
                WingetIds:
                [
                    "Microsoft.Sysinternals.Suite",
                    "x64dbg.x64dbg",
                    "horsicq.DIE-engine",
                    "MHNexus.HxD",
                    "Notepad++.Notepad++",
                    "7zip.7zip",
                ]),
            new SoftwareCatalogCombo(
                Id: "messaging",
                Name: new SoftwareCatalogLocalizedText("Messaging", "通讯隔离", "通訊隔離", "メッセージ隔離"),
                WingetIds:
                [
                    "Tencent.WeChat",
                    "Telegram.TelegramDesktop",
                    "Google.Chrome",
                    "7zip.7zip",
                ]),
        ];
    }

    private static SoftwareCatalogEntry Entry(
        string wingetId,
        string displayName,
        string category,
        int sizeMb,
        bool needsLightBackdrop,
        string enUs,
        string zhCn,
        string zhTw,
        string jaJp,
        IReadOnlyList<string> keywords,
        SoftwareCatalogLocalizedText? noteTip = null)
    {
        string iconKey = WingetIdValidator.SanitizeIconKey(wingetId);
        return new SoftwareCatalogEntry(
            WingetId: wingetId,
            DisplayName: displayName,
            Category: category,
            Summary: new SoftwareCatalogLocalizedText(enUs, zhCn, zhTw, jaJp),
            IconKey: iconKey,
            IconRelativePath: $"icons/{iconKey}.png",
            IconSha256: null,
            NeedsLightBackdrop: needsLightBackdrop,
            LatestVersion: null,
            EstimatedSizeMb: sizeMb,
            NoteTip: noteTip,
            SearchKeywords: keywords);
    }
}
