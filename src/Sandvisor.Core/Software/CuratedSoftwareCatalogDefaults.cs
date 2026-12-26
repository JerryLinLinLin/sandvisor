using Sandvisor.Core.Models;

namespace Sandvisor.Core.Software;

/// <summary>
/// Built-in offline fallback catalog containing 258 verified mainstream open-source and
/// proprietary Windows applications across 10 industry-standard categories.
/// Contains strictly canonical WinGet package IDs, names, publishers, and search keywords
/// (zero hand-written summaries and zero proprietary third-party icon binaries).
/// Official WinGet <c>ShortDescription</c> strings, latest versions, metadata, and SHA-256-verified
/// 64x64 PNG icons are automatically synced from Microsoft's WinGet CDN and published to
/// <c>gh-pages/catalog/v2/</c>.
/// </summary>
public static class CuratedSoftwareCatalogDefaults
{
    public const int CurrentSchemaVersion = 2;

    public static class CategoryIds
    {
        public const string All = "all";
        public const string Browser = "browser";
        public const string Dev = "dev";
        public const string Ai = "ai";
        public const string Office = "office";
        public const string Messaging = "messaging";
        public const string Security = "security";
        public const string Media = "media";
        public const string Creative = "creative";
        public const string Network = "network";
        public const string Util = "util";
    }

    public static SoftwareCatalogManifest CreateFallbackManifest()
    {
        return new SoftwareCatalogManifest(
            SchemaVersion: CurrentSchemaVersion,
            UpdatedAtUtc: new DateTimeOffset(2026, 12, 25, 0, 0, 0, TimeSpan.Zero),
            Entries: CreateFallbackEntries(),
            Combos: CreateFallbackCombos(),
            WinGetBootstrapAssets: null);
    }

    private static IReadOnlyList<SoftwareCatalogEntry> CreateFallbackEntries()
    {
        return
        [
            // =====================================================================
            // 1. Browsers (22)
            // =====================================================================
            Entry("Google.Chrome", "Google Chrome", "Google", CategoryIds.Browser, ["chrome", "browser", "web", "chromium"]),
            Entry("Mozilla.Firefox", "Firefox", "Mozilla", CategoryIds.Browser, ["firefox", "mozilla", "browser", "gecko"]),
            Entry("Brave.Brave", "Brave", "Brave Software", CategoryIds.Browser, ["brave", "browser", "privacy", "adblock"]),
            Entry("Zen-Team.Zen-Browser", "Zen Browser", "Zen Team", CategoryIds.Browser, ["zen", "browser", "firefox", "sidebar"]),
            Entry("Vivaldi.Vivaldi", "Vivaldi", "Vivaldi Technologies", CategoryIds.Browser, ["vivaldi", "browser", "tabs"]),
            Entry("TheBrowserCompany.Arc", "Arc", "The Browser Company", CategoryIds.Browser, ["arc", "browser", "spaces"]),
            Entry("Opera.Opera", "Opera", "Opera", CategoryIds.Browser, ["opera", "browser"]),
            Entry("Opera.OperaGX", "Opera GX", "Opera", CategoryIds.Browser, ["opera", "gx", "gaming", "browser"]),
            Entry("Ablaze.Floorp", "Floorp", "Ablaze", CategoryIds.Browser, ["floorp", "firefox", "browser"]),
            Entry("LibreWolf.LibreWolf", "LibreWolf", "LibreWolf", CategoryIds.Browser, ["librewolf", "privacy", "firefox", "browser"]),
            Entry("Waterfox.Waterfox", "Waterfox", "Waterfox", CategoryIds.Browser, ["waterfox", "firefox", "browser"]),
            Entry("TorProject.TorBrowser", "Tor Browser", "The Tor Project", CategoryIds.Browser, ["tor", "onion", "anonymous", "browser"]),
            Entry("MullvadVPN.MullvadBrowser", "Mullvad Browser", "Mullvad VPN", CategoryIds.Browser, ["mullvad", "privacy", "browser"]),
            Entry("eloston.ungoogled-chromium", "Ungoogled Chromium", "eloston", CategoryIds.Browser, ["chromium", "ungoogled", "privacy", "browser"]),
            Entry("Hibbiki.Chromium", "Chromium", "Hibbiki", CategoryIds.Browser, ["chromium", "browser", "open-source"]),
            Entry("DuckDuckGo.DesktopBrowser", "DuckDuckGo", "DuckDuckGo", CategoryIds.Browser, ["duckduckgo", "ddg", "privacy", "browser"]),
            Entry("Mozilla.Firefox.DeveloperEdition", "Firefox Developer Edition", "Mozilla", CategoryIds.Browser, ["firefox", "dev", "browser"]),
            Entry("Yandex.Browser", "Yandex Browser", "Yandex", CategoryIds.Browser, ["yandex", "browser"]),
            Entry("MoonchildProductions.PaleMoon", "Pale Moon", "Moonchild Productions", CategoryIds.Browser, ["palemoon", "browser"]),
            Entry("CentStudio.CentBrowser", "Cent Browser", "Cent Studio", CategoryIds.Browser, ["cent", "chromium", "browser"]),
            Entry("Alex313031.Thorium", "Thorium", "Alex313031", CategoryIds.Browser, ["thorium", "chromium", "browser"]),
            Entry("Perplexity.Comet", "Comet", "Perplexity", CategoryIds.Browser, ["comet", "perplexity", "ai", "browser"]),

            // =====================================================================
            // 2. Developer Tools (29)
            // =====================================================================
            Entry("Microsoft.VisualStudioCode", "Visual Studio Code", "Microsoft", CategoryIds.Dev, ["vscode", "code", "editor", "ide"]),
            Entry("VSCodium.VSCodium", "VSCodium", "VSCodium", CategoryIds.Dev, ["vscodium", "vscode", "open-source", "editor"]),
            Entry("Anysphere.Cursor", "Cursor", "Anysphere", CategoryIds.Dev, ["cursor", "ai", "code", "editor", "ide"]),
            Entry("Microsoft.VisualStudio.2022.Community", "Visual Studio 2022", "Microsoft", CategoryIds.Dev, ["visualstudio", "ide", "dotnet", "cpp"]),
            Entry("JetBrains.Toolbox", "JetBrains Toolbox", "JetBrains", CategoryIds.Dev, ["jetbrains", "intellij", "rider", "pycharm", "ide"]),
            Entry("ZedIndustries.Zed", "Zed", "Zed Industries", CategoryIds.Dev, ["zed", "editor", "rust", "ide"]),
            Entry("SublimeHQ.SublimeText.4", "Sublime Text 4", "Sublime HQ", CategoryIds.Dev, ["sublime", "text", "editor"]),
            Entry("Neovim.Neovim", "Neovim", "Neovim", CategoryIds.Dev, ["neovim", "nvim", "vim", "editor"]),
            Entry("Notepad++.Notepad++", "Notepad++", "Don Ho", CategoryIds.Dev, ["notepad", "notepad++", "text", "editor"]),
            Entry("Git.Git", "Git", "The Git Development Community", CategoryIds.Dev, ["git", "scm", "bash", "vcs"]),
            Entry("GitHub.GitHubDesktop", "GitHub Desktop", "GitHub", CategoryIds.Dev, ["github", "git", "gui"]),
            Entry("GitHub.cli", "GitHub CLI", "GitHub", CategoryIds.Dev, ["gh", "github", "cli"]),
            Entry("Microsoft.WindowsTerminal", "Windows Terminal", "Microsoft", CategoryIds.Dev, ["terminal", "wt", "shell", "powershell"], needsLightBackdrop: true),
            Entry("wez.wezterm", "WezTerm", "Wez Furlong", CategoryIds.Dev, ["wezterm", "terminal", "gpu"]),
            Entry("Microsoft.PowerShell", "PowerShell 7", "Microsoft", CategoryIds.Dev, ["pwsh", "powershell", "shell"]),
            Entry("Python.Python.3.12", "Python 3.12", "Python Software Foundation", CategoryIds.Dev, ["python", "python3", "pip", "script"]),
            Entry("Python.Python.3.13", "Python 3.13", "Python Software Foundation", CategoryIds.Dev, ["python", "python3", "pip", "script"]),
            Entry("OpenJS.NodeJS.LTS", "Node.js LTS", "OpenJS Foundation", CategoryIds.Dev, ["node", "nodejs", "npm", "javascript"]),
            Entry("GoLang.Go", "Go", "The Go Authors", CategoryIds.Dev, ["go", "golang", "compiler"]),
            Entry("Rustlang.Rustup", "Rustup", "The Rust Project Developers", CategoryIds.Dev, ["rust", "cargo", "rustup"]),
            Entry("Microsoft.DotNet.SDK.10", ".NET 10 SDK", "Microsoft", CategoryIds.Dev, ["dotnet", "csharp", "sdk"]),
            Entry("Docker.DockerDesktop", "Docker Desktop", "Docker", CategoryIds.Dev, ["docker", "container", "wsl"]),
            Entry("Postman.Postman", "Postman", "Postman", CategoryIds.Dev, ["api", "http", "rest", "postman"]),
            Entry("Bruno.Bruno", "Bruno", "UseBruno", CategoryIds.Dev, ["bruno", "api", "rest", "graphql"]),
            Entry("Insomnia.Insomnia", "Insomnia", "Kong", CategoryIds.Dev, ["insomnia", "api", "rest", "graphql"]),
            Entry("Yaak.app", "Yaak", "Gregory Schier", CategoryIds.Dev, ["yaak", "api", "rest", "grpc"]),
            Entry("DBeaver.DBeaver.Community", "DBeaver Community", "DBeaver Corp", CategoryIds.Dev, ["dbeaver", "sql", "database", "postgres"]),
            Entry("TablePlus.TablePlus", "TablePlus", "TablePlus", CategoryIds.Dev, ["tableplus", "sql", "database"]),
            Entry("Google.AndroidStudio", "Android Studio", "Google", CategoryIds.Dev, ["android", "studio", "kotlin", "ide"]),

            // =====================================================================
            // 3. AI & ML (24)
            // =====================================================================
            Entry("OpenAI.ChatGPT", "ChatGPT", "OpenAI", CategoryIds.Ai, ["chatgpt", "openai", "ai", "llm"]),
            Entry("Anthropic.Claude", "Claude", "Anthropic", CategoryIds.Ai, ["claude", "anthropic", "ai", "mcp"]),
            Entry("Anthropic.ClaudeCode", "Claude Code", "Anthropic", CategoryIds.Ai, ["claude", "code", "agent", "cli", "ai"]),
            Entry("Google.Antigravity", "Antigravity", "Google", CategoryIds.Ai, ["antigravity", "google", "agent", "ai", "ide"]),
            Entry("Ollama.Ollama", "Ollama", "Ollama", CategoryIds.Ai, ["ollama", "llm", "local", "ai"]),
            Entry("ElementLabs.LMStudio", "LM Studio", "Element Labs", CategoryIds.Ai, ["lmstudio", "gguf", "llm", "local", "ai"]),
            Entry("kangfenmao.CherryStudio", "Cherry Studio", "CherryHQ", CategoryIds.Ai, ["cherry", "studio", "ai", "chat", "mcp"]),
            Entry("ByteDance.Trae", "Trae", "ByteDance", CategoryIds.Ai, ["trae", "ai", "ide", "coding"]),
            Entry("Jan.Jan", "Jan", "Jan", CategoryIds.Ai, ["jan", "llm", "offline", "ai"]),
            Entry("Bin-Huang.Chatbox", "Chatbox", "Bin Huang", CategoryIds.Ai, ["chatbox", "ai", "chat", "llm"]),
            Entry("nomic.gpt4all", "GPT4All", "Nomic AI", CategoryIds.Ai, ["gpt4all", "nomic", "llm", "local"]),
            Entry("CloudStack.Msty", "Msty", "CloudStack", CategoryIds.Ai, ["msty", "llm", "rag", "ai"]),
            Entry("LobeHub.LobeHub", "LobeHub", "LobeHub", CategoryIds.Ai, ["lobehub", "lobechat", "ai", "chat"]),
            Entry("OpenWebUI.OpenWebUI", "Open WebUI", "Open WebUI", CategoryIds.Ai, ["openwebui", "ollama", "llm", "ai"]),
            Entry("Comfy.ComfyUI-Desktop", "ComfyUI", "Comfy Org", CategoryIds.Ai, ["comfyui", "diffusion", "image", "ai"]),
            Entry("Upscayl.Upscayl", "Upscayl", "Upscayl", CategoryIds.Ai, ["upscayl", "upscale", "image", "ai"]),
            Entry("Thewh1teagle.vibe", "Vibe", "thewh1teagle", CategoryIds.Ai, ["vibe", "whisper", "transcribe", "audio", "ai"]),
            Entry("ByteDance.Doubao", "Doubao", "ByteDance", CategoryIds.Ai, ["doubao", "豆包", "ai", "bytedance"]),
            Entry("Tencent.Yuanbao", "Yuanbao", "Tencent", CategoryIds.Ai, ["yuanbao", "元宝", "tencent", "ai"]),
            Entry("Quora.Poe", "Poe", "Quora", CategoryIds.Ai, ["poe", "quora", "ai", "chat"]),
            Entry("Anaconda.Miniconda3", "Miniconda", "Anaconda", CategoryIds.Ai, ["conda", "miniconda", "python", "ml"]),
            Entry("ProjectJupyter.JupyterLab", "JupyterLab Desktop", "Project Jupyter", CategoryIds.Ai, ["jupyter", "notebook", "data", "ml"]),
            Entry("pinokiocomputer.pinokio", "Pinokio", "Pinokio", CategoryIds.Ai, ["pinokio", "ai", "local"]),
            Entry("Anomaly.OpenCode", "OpenCode CLI", "Anomaly", CategoryIds.Ai, ["opencode", "agent", "coding", "ai"]),

            // =====================================================================
            // 4. Office & Notes (24)
            // =====================================================================
            Entry("TheDocumentFoundation.LibreOffice", "LibreOffice", "The Document Foundation", CategoryIds.Office, ["office", "word", "excel", "docx", "xlsx"], needsLightBackdrop: true),
            Entry("ONLYOFFICE.DesktopEditors", "ONLYOFFICE", "Ascensio System", CategoryIds.Office, ["onlyoffice", "office", "docx", "xlsx"]),
            Entry("Kingsoft.WPSOffice.CN", "WPS Office", "Kingsoft", CategoryIds.Office, ["wps", "office", "kingsoft", "金山"]),
            Entry("Adobe.Acrobat.Reader.64-bit", "Acrobat Reader", "Adobe", CategoryIds.Office, ["adobe", "pdf", "acrobat"]),
            Entry("SumatraPDF.SumatraPDF", "SumatraPDF", "Krzysztof Kowalczyk", CategoryIds.Office, ["pdf", "epub", "reader", "sumatra"]),
            Entry("PDFgear.PDFgear", "PDFgear", "PDFgear", CategoryIds.Office, ["pdfgear", "pdf", "editor"]),
            Entry("Foxit.FoxitReader", "Foxit PDF Reader", "Foxit Software", CategoryIds.Office, ["foxit", "pdf", "reader"]),
            Entry("geeksoftwareGmbH.PDF24Creator", "PDF24 Creator", "geek software", CategoryIds.Office, ["pdf24", "pdf", "merge", "convert"]),
            Entry("Obsidian.Obsidian", "Obsidian", "Obsidian", CategoryIds.Office, ["markdown", "notes", "obsidian", "pkm"]),
            Entry("Notion.Notion", "Notion", "Notion Labs", CategoryIds.Office, ["notion", "wiki", "notes", "workspace"]),
            Entry("Logseq.Logseq", "Logseq", "Logseq", CategoryIds.Office, ["logseq", "outliner", "markdown", "notes"]),
            Entry("Joplin.Joplin", "Joplin", "Laurent Cozic", CategoryIds.Office, ["joplin", "markdown", "notes"]),
            Entry("B3log.SiYuan", "SiYuan", "Yunnan Liandi", CategoryIds.Office, ["siyuan", "思源笔记", "notes", "markdown"]),
            Entry("appmakes.Typora", "Typora", "Typora", CategoryIds.Office, ["typora", "markdown", "editor"]),
            Entry("AnyAssociation.Anytype", "Anytype", "Any Association", CategoryIds.Office, ["anytype", "notes", "local-first"]),
            Entry("ToEverything.AFFiNE", "AFFiNE", "ToEverything", CategoryIds.Office, ["affine", "whiteboard", "docs", "notes"]),
            Entry("AppFlowy.AppFlowy", "AppFlowy", "AppFlowy", CategoryIds.Office, ["appflowy", "notion", "notes", "workspace"]),
            Entry("DigitalScholar.Zotero", "Zotero", "Digital Scholar", CategoryIds.Office, ["zotero", "research", "pdf", "citations"]),
            Entry("calibre.calibre", "Calibre", "Kovid Goyal", CategoryIds.Office, ["calibre", "ebook", "epub", "kindle"]),
            Entry("Anki.Anki", "Anki", "Ankitects", CategoryIds.Office, ["anki", "flashcards", "study"]),
            Entry("Xmind.Xmind", "Xmind", "Xmind", CategoryIds.Office, ["xmind", "mindmap", "思维导图"]),
            Entry("JGraph.Draw", "draw.io", "JGraph", CategoryIds.Office, ["drawio", "diagrams", "flowchart"]),
            Entry("Doist.Todoist", "Todoist", "Doist", CategoryIds.Office, ["todoist", "tasks", "todo"]),
            Entry("Appest.TickTick", "TickTick", "Appest", CategoryIds.Office, ["ticktick", "滴答清单", "tasks", "todo"]),

            // =====================================================================
            // 5. Communication & Social (24)
            // =====================================================================
            Entry("Tencent.WeChat", "WeChat", "Tencent", CategoryIds.Messaging, ["wechat", "weixin", "微信", "im"],
                noteTip: new SoftwareCatalogLocalizedText(
                    "After silent install, open the editor desktop or sandbox to sign in via QR code.",
                    "静默安装完成后，可打开编辑桌面或在沙盒内扫码登录。",
                    "靜默安裝完成後，可開啟編輯桌面或在沙盒內掃碼登入。",
                    "インストール完了後、編集デスクトップまたはサンドボックス内で QR ログインしてください。")),
            Entry("Tencent.QQ", "QQ", "Tencent", CategoryIds.Messaging, ["qq", "tencent", "im"], needsLightBackdrop: true),
            Entry("Telegram.TelegramDesktop", "Telegram", "Telegram FZ-LLC", CategoryIds.Messaging, ["telegram", "tg", "im"]),
            Entry("Discord.Discord", "Discord", "Discord", CategoryIds.Messaging, ["discord", "chat", "voice"]),
            Entry("SlackTechnologies.Slack", "Slack", "Slack Technologies", CategoryIds.Messaging, ["slack", "team", "chat"]),
            Entry("Zoom.Zoom", "Zoom", "Zoom Communications", CategoryIds.Messaging, ["zoom", "meeting", "video"]),
            Entry("OpenWhisperSystems.Signal", "Signal", "Signal Foundation", CategoryIds.Messaging, ["signal", "encrypted", "messenger"]),
            Entry("ByteDance.Feishu", "Feishu", "ByteDance", CategoryIds.Messaging, ["feishu", "飞书", "bytedance", "work"]),
            Entry("ByteDance.Lark", "Lark", "ByteDance", CategoryIds.Messaging, ["lark", "collaboration", "chat"]),
            Entry("Alibaba.DingTalk.Mainland", "DingTalk", "Alibaba", CategoryIds.Messaging, ["dingtalk", "钉钉", "alibaba"]),
            Entry("Tencent.WeCom", "WeCom", "Tencent", CategoryIds.Messaging, ["wecom", "企业微信", "tencent"]),
            Entry("Tencent.TencentMeeting", "Tencent Meeting", "Tencent", CategoryIds.Messaging, ["meeting", "腾讯会议", "voov"]),
            Entry("Mozilla.Thunderbird", "Thunderbird", "MZLA Technologies", CategoryIds.Messaging, ["thunderbird", "email", "mail"]),
            Entry("Betterbird.Betterbird", "Betterbird", "Betterbird", CategoryIds.Messaging, ["betterbird", "thunderbird", "email"]),
            Entry("Proton.ProtonMail", "Proton Mail", "Proton AG", CategoryIds.Messaging, ["proton", "mail", "encrypted", "email"]),
            Entry("Tencent.Foxmail", "Foxmail", "Tencent", CategoryIds.Messaging, ["foxmail", "email", "mail"]),
            Entry("eMClient.eMClient", "eM Client", "eM Client", CategoryIds.Messaging, ["emclient", "email", "calendar"]),
            Entry("Element.Element", "Element", "New Vector", CategoryIds.Messaging, ["element", "matrix", "chat"]),
            Entry("Mattermost.MattermostDesktop", "Mattermost", "Mattermost", CategoryIds.Messaging, ["mattermost", "team", "chat"]),
            Entry("Zulip.Zulip", "Zulip", "Kandra Labs", CategoryIds.Messaging, ["zulip", "team", "chat"]),
            Entry("RocketChat.RocketChat", "Rocket.Chat", "Rocket.Chat", CategoryIds.Messaging, ["rocketchat", "chat", "team"]),
            Entry("Rakuten.Viber", "Viber", "Rakuten", CategoryIds.Messaging, ["viber", "chat", "voice"]),
            Entry("Beeper.Beeper", "Beeper", "Automattic", CategoryIds.Messaging, ["beeper", "chat", "unified"]),
            Entry("Cisco.CiscoWebexMeetings", "Webex", "Cisco", CategoryIds.Messaging, ["webex", "cisco", "meeting"]),

            // =====================================================================
            // 6. Security & Analysis (28)
            // =====================================================================
            Entry("Microsoft.Sysinternals.Suite", "Sysinternals Suite", "Microsoft", CategoryIds.Security, ["sysinternals", "procmon", "procexp"]),
            Entry("WinsiderSS.SystemInformer", "System Informer", "Winsider Seminars & Solutions", CategoryIds.Security, ["systeminformer", "processhacker", "monitor"]),
            Entry("WiresharkFoundation.Wireshark", "Wireshark", "Wireshark Foundation", CategoryIds.Security, ["pcap", "network", "packet", "wireshark"],
                noteTip: new SoftwareCatalogLocalizedText(
                    "Includes the Npcap driver; if silent setup prompts, finish installation in the editor desktop.",
                    "包含 Npcap 驱动，静默安装若遇弹窗可一键转编辑桌面确认。",
                    "包含 Npcap 驅動程式，靜默安裝若遇提示可一鍵轉編輯桌面確認。",
                    "Npcap ドライバを含みます。サイレント導入で応答が必要な場合は編集デスクトップで完了できます。")),
            Entry("x64dbg.x64dbg", "x64dbg", "x64dbg", CategoryIds.Security, ["debugger", "reverse", "x64dbg", "re"], needsLightBackdrop: true),
            Entry("Rizin.Cutter", "Cutter", "Rizin", CategoryIds.Security, ["cutter", "rizin", "disassembler", "decompiler", "re"]),
            Entry("RadareOrg.Radare2", "radare2", "RadareOrg", CategoryIds.Security, ["radare2", "r2", "reverse", "re"]),
            Entry("horsicq.DIE-engine", "Detect It Easy", "horsicq", CategoryIds.Security, ["die", "pe", "packer", "malware"]),
            Entry("WerWolv.ImHex", "ImHex", "WerWolv", CategoryIds.Security, ["imhex", "hex", "binary", "re"]),
            Entry("MHNexus.HxD", "HxD", "Maël Hörz", CategoryIds.Security, ["hex", "binary", "hxd"]),
            Entry("dnSpyEx.dnSpy", "dnSpyEx", "dnSpyEx", CategoryIds.Security, ["dnspy", "dotnet", "decompiler", "debugger"]),
            Entry("icsharpcode.ILSpy", "ILSpy", "icsharpcode", CategoryIds.Security, ["ilspy", "dotnet", "decompiler"]),
            Entry("Skylot.jadx", "jadx", "Skylot", CategoryIds.Security, ["jadx", "dex", "apk", "android", "decompiler"]),
            Entry("hasherezade.PE-bear", "PE-bear", "hasherezade", CategoryIds.Security, ["pebear", "pe", "malware", "re"]),
            Entry("Insecure.Nmap", "Nmap", "Insecure.Com", CategoryIds.Security, ["nmap", "scanner", "network", "security"]),
            Entry("PortSwigger.BurpSuite.Community", "Burp Suite Community", "PortSwigger", CategoryIds.Security, ["burp", "proxy", "pentest", "security"]),
            Entry("ZAP.ZAP", "OWASP ZAP", "Checkmarx", CategoryIds.Security, ["zap", "owasp", "pentest", "proxy"]),
            Entry("Telerik.Fiddler.Classic", "Fiddler Classic", "Progress Telerik", CategoryIds.Security, ["fiddler", "http", "proxy", "debug"]),
            Entry("Telerik.Fiddler.Everywhere", "Fiddler Everywhere", "Progress Telerik", CategoryIds.Security, ["fiddler", "proxy", "http", "debug"]),
            Entry("XK72.Charles", "Charles Proxy", "XK72", CategoryIds.Security, ["charles", "proxy", "http", "debug"]),
            Entry("mitmproxy.mitmproxy", "mitmproxy", "mitmproxy", CategoryIds.Security, ["mitmproxy", "proxy", "tls", "http"]),
            Entry("Bitwarden.Bitwarden", "Bitwarden", "Bitwarden", CategoryIds.Security, ["bitwarden", "password", "vault", "passkey"]),
            Entry("KeePassXCTeam.KeePassXC", "KeePassXC", "KeePassXC Team", CategoryIds.Security, ["keepassxc", "keepass", "password", "offline"]),
            Entry("AgileBits.1Password", "1Password", "AgileBits", CategoryIds.Security, ["1password", "password", "vault"]),
            Entry("Proton.ProtonPass", "Proton Pass", "Proton AG", CategoryIds.Security, ["protonpass", "password", "vault"]),
            Entry("IDRIX.VeraCrypt", "VeraCrypt", "IDRIX", CategoryIds.Security, ["veracrypt", "encryption", "disk"]),
            Entry("Cryptomator.Cryptomator", "Cryptomator", "Skymatic", CategoryIds.Security, ["cryptomator", "encryption", "cloud"]),
            Entry("GnuPG.Gpg4win", "Gpg4win", "Gpg4win", CategoryIds.Security, ["gpg", "pgp", "encryption", "kleopatra"]),
            Entry("Safing.Portmaster", "Portmaster", "Safing", CategoryIds.Security, ["portmaster", "firewall", "privacy"]),

            // =====================================================================
            // 7. Media & Entertainment (25)
            // =====================================================================
            Entry("VideoLAN.VLC", "VLC Media Player", "VideoLAN", CategoryIds.Media, ["vlc", "video", "audio", "media"]),
            Entry("Daum.PotPlayer", "PotPlayer", "Kakao", CategoryIds.Media, ["potplayer", "video", "media"]),
            Entry("mpv.net", "mpv.net", "mpv.net", CategoryIds.Media, ["mpv", "video", "player"]),
            Entry("clsid2.mpc-hc", "MPC-HC", "clsid2", CategoryIds.Media, ["mpchc", "mpc", "video", "player"]),
            Entry("Spotify.Spotify", "Spotify", "Spotify AB", CategoryIds.Media, ["spotify", "music", "audio", "streaming"]),
            Entry("Apple.iTunes", "iTunes", "Apple", CategoryIds.Media, ["itunes", "apple", "music"]),
            Entry("TIDALMusicAS.TIDAL", "TIDAL", "TIDAL", CategoryIds.Media, ["tidal", "music", "hifi"]),
            Entry("Deezer.Deezer", "Deezer", "Deezer", CategoryIds.Media, ["deezer", "music", "streaming"]),
            Entry("NetEase.CloudMusic", "NetEase Cloud Music", "NetEase", CategoryIds.Media, ["netease", "网易云音乐", "music"]),
            Entry("Tencent.QQMusic", "QQ Music", "Tencent", CategoryIds.Media, ["qqmusic", "qq音乐", "music"]),
            Entry("PeterPawlowski.foobar2000", "foobar2000", "Peter Pawlowski", CategoryIds.Media, ["foobar2000", "audio", "flac", "music"]),
            Entry("AIMP.AIMP", "AIMP", "AIMP DevTeam", CategoryIds.Media, ["aimp", "audio", "music", "player"]),
            Entry("OBSProject.OBSStudio", "OBS Studio", "OBS Project", CategoryIds.Media, ["obs", "recording", "streaming", "video"]),
            Entry("HandBrake.HandBrake", "HandBrake", "HandBrake Team", CategoryIds.Media, ["handbrake", "transcode", "video", "encoder"]),
            Entry("Audacity.Audacity", "Audacity", "Audacity Team", CategoryIds.Media, ["audacity", "audio", "editor", "recorder"]),
            Entry("Gyan.FFmpeg", "FFmpeg", "Gyan", CategoryIds.Media, ["ffmpeg", "video", "audio", "cli"]),
            Entry("yt-dlp.yt-dlp", "yt-dlp", "yt-dlp", CategoryIds.Media, ["ytdlp", "youtube", "download", "video"]),
            Entry("Bilibili.Bilibili", "Bilibili", "Bilibili", CategoryIds.Media, ["bilibili", "哔哩哔哩", "b站", "video"]),
            Entry("ByteDance.Douyin", "Douyin", "ByteDance", CategoryIds.Media, ["douyin", "抖音", "video"]),
            Entry("iQIYI.iQIYI", "iQIYI", "iQIYI", CategoryIds.Media, ["iqiyi", "爱奇艺", "video"]),
            Entry("Jellyfin.JellyfinMediaPlayer", "Jellyfin Media Player", "Jellyfin", CategoryIds.Media, ["jellyfin", "media", "server", "player"]),
            Entry("Plex.Plex", "Plex", "Plex", CategoryIds.Media, ["plex", "media", "player"]),
            Entry("XBMCFoundation.Kodi", "Kodi", "XBMC Foundation", CategoryIds.Media, ["kodi", "media", "theater"]),
            Entry("Stremio.Stremio", "Stremio", "Smart Code", CategoryIds.Media, ["stremio", "video", "media"]),
            Entry("ch.LosslessCut", "LosslessCut", "Mikael Finstad", CategoryIds.Media, ["losslesscut", "video", "trim", "ffmpeg"]),

            // =====================================================================
            // 8. Design & Creative (26)
            // =====================================================================
            Entry("BlenderFoundation.Blender", "Blender", "Blender Foundation", CategoryIds.Creative, ["blender", "3d", "modeling", "render"]),
            Entry("Figma.Figma", "Figma", "Figma", CategoryIds.Creative, ["figma", "ui", "ux", "design"]),
            Entry("Canva.Affinity", "Affinity", "Canva", CategoryIds.Creative, ["affinity", "canva", "photo", "design"]),
            Entry("GIMP.GIMP.3", "GIMP 3", "The GIMP Team", CategoryIds.Creative, ["gimp", "image", "photo", "editor"]),
            Entry("KDE.Krita", "Krita", "KDE", CategoryIds.Creative, ["krita", "painting", "drawing", "art"]),
            Entry("Inkscape.Inkscape", "Inkscape", "Inkscape", CategoryIds.Creative, ["inkscape", "svg", "vector", "design"]),
            Entry("dotPDN.PaintDotNet", "paint.net", "dotPDN", CategoryIds.Creative, ["paintnet", "image", "photo", "editor"]),
            Entry("KDE.Kdenlive", "Kdenlive", "KDE", CategoryIds.Creative, ["kdenlive", "video", "editor", "nle"]),
            Entry("Meltytech.Shotcut", "Shotcut", "Meltytech", CategoryIds.Creative, ["shotcut", "video", "editor"]),
            Entry("OpenShot.OpenShot", "OpenShot", "OpenShot Studios", CategoryIds.Creative, ["openshot", "video", "editor"]),
            Entry("ByteDance.CapCut", "CapCut", "ByteDance", CategoryIds.Creative, ["capcut", "video", "editor"]),
            Entry("ByteDance.JianyingPro", "Jianying Pro", "ByteDance", CategoryIds.Creative, ["jianying", "剪映", "video", "editor"]),
            Entry("darktable.darktable", "darktable", "darktable", CategoryIds.Creative, ["darktable", "raw", "photo", "lightroom"]),
            Entry("RawTherapee.RawTherapee", "RawTherapee", "RawTherapee", CategoryIds.Creative, ["rawtherapee", "raw", "photo"]),
            Entry("DuongDieuPhap.ImageGlass", "ImageGlass", "Duong Dieu Phap", CategoryIds.Creative, ["imageglass", "image", "viewer"]),
            Entry("IrfanSkiljan.IrfanView", "IrfanView", "Irfan Skiljan", CategoryIds.Creative, ["irfanview", "image", "viewer"]),
            Entry("XnSoft.XnViewMP", "XnView MP", "XnSoft", CategoryIds.Creative, ["xnview", "image", "viewer", "organizer"]),
            Entry("FreeCAD.FreeCAD", "FreeCAD", "FreeCAD", CategoryIds.Creative, ["freecad", "cad", "3d", "engineering"]),
            Entry("KiCad.KiCad", "KiCad", "KiCad Developers Team", CategoryIds.Creative, ["kicad", "pcb", "eda", "electronics"]),
            Entry("Musescore.Musescore", "MuseScore", "MuseScore", CategoryIds.Creative, ["musescore", "music", "notation", "score"]),
            Entry("Cockos.REAPER", "REAPER", "Cockos", CategoryIds.Creative, ["reaper", "daw", "audio", "music"]),
            Entry("GodotEngine.GodotEngine", "Godot Engine", "Godot Engine", CategoryIds.Creative, ["godot", "gamedev", "engine", "3d"]),
            Entry("ShareX.ShareX", "ShareX", "ShareX Team", CategoryIds.Creative, ["sharex", "screenshot", "capture", "gif"]),
            Entry("liule.Snipaste", "Snipaste", "liule", CategoryIds.Creative, ["snipaste", "screenshot", "截图"]),
            Entry("PixPin.PixPin", "PixPin", "PixPin", CategoryIds.Creative, ["pixpin", "screenshot", "ocr", "截图"]),
            Entry("Flameshot.Flameshot", "Flameshot", "Flameshot", CategoryIds.Creative, ["flameshot", "screenshot", "annotate"]),

            // =====================================================================
            // 9. Network, Remote & Cloud (31)
            // =====================================================================
            Entry("PuTTY.PuTTY", "PuTTY", "Simon Tatham", CategoryIds.Network, ["putty", "ssh", "telnet", "serial"]),
            Entry("WinSCP.WinSCP", "WinSCP", "Martin Prikryl", CategoryIds.Network, ["winscp", "sftp", "ftp", "scp"]),
            Entry("Iterate.Cyberduck", "Cyberduck", "iterate GmbH", CategoryIds.Network, ["cyberduck", "s3", "sftp", "ftp", "cloud"]),
            Entry("Termius.Termius", "Termius", "Termius", CategoryIds.Network, ["termius", "ssh", "sftp", "terminal"]),
            Entry("Mobatek.MobaXterm", "MobaXterm", "Mobatek", CategoryIds.Network, ["mobaxterm", "ssh", "x11", "terminal"]),
            Entry("Eugeny.Tabby", "Tabby", "Eugene Pankov", CategoryIds.Network, ["tabby", "ssh", "terminal"]),
            Entry("electerm.electerm", "electerm", "ZHAO Xudong", CategoryIds.Network, ["electerm", "ssh", "sftp", "terminal"]),
            Entry("kingToolbox.WindTerm", "WindTerm", "KingToolbox", CategoryIds.Network, ["windterm", "ssh", "sftp", "terminal"]),
            Entry("mRemoteNG.mRemoteNG", "mRemoteNG", "mRemoteNG", CategoryIds.Network, ["mremoteng", "rdp", "vnc", "ssh"]),
            Entry("AnyDesk.AnyDesk", "AnyDesk", "AnyDesk Software", CategoryIds.Network, ["anydesk", "remote", "desktop"]),
            Entry("TeamViewer.TeamViewer", "TeamViewer", "TeamViewer", CategoryIds.Network, ["teamviewer", "remote", "desktop"]),
            Entry("Parsec.Parsec", "Parsec", "Parsec Cloud", CategoryIds.Network, ["parsec", "remote", "streaming"]),
            Entry("Tailscale.Tailscale", "Tailscale", "Tailscale", CategoryIds.Network, ["tailscale", "vpn", "wireguard", "mesh"]),
            Entry("WireGuard.WireGuard", "WireGuard", "WireGuard", CategoryIds.Network, ["wireguard", "vpn", "tunnel"]),
            Entry("ZeroTier.ZeroTierOne", "ZeroTier One", "ZeroTier", CategoryIds.Network, ["zerotier", "vpn", "mesh", "lan"]),
            Entry("Proton.ProtonVPN", "Proton VPN", "Proton AG", CategoryIds.Network, ["protonvpn", "vpn", "privacy"]),
            Entry("MullvadVPN.MullvadVPN", "Mullvad VPN", "Mullvad VPN", CategoryIds.Network, ["mullvad", "vpn", "privacy"]),
            Entry("Cloudflare.Warp", "Cloudflare WARP", "Cloudflare", CategoryIds.Network, ["warp", "cloudflare", "vpn", "dns"]),
            Entry("ClashVergeRev.ClashVergeRev", "Clash Verge Rev", "Clash Verge Rev", CategoryIds.Network, ["clash", "verge", "proxy"]),
            Entry("LocalSend.LocalSend", "LocalSend", "Tien Do Nam", CategoryIds.Network, ["localsend", "lan", "airdrop", "share"]),
            Entry("Syncthing.Syncthing", "Syncthing", "Syncthing", CategoryIds.Network, ["syncthing", "sync", "p2p"]),
            Entry("Nextcloud.NextcloudDesktop", "Nextcloud Desktop", "Nextcloud", CategoryIds.Network, ["nextcloud", "cloud", "sync"]),
            Entry("Dropbox.Dropbox", "Dropbox", "Dropbox", CategoryIds.Network, ["dropbox", "cloud", "storage"]),
            Entry("Google.GoogleDrive", "Google Drive", "Google", CategoryIds.Network, ["googledrive", "cloud", "storage"]),
            Entry("Baidu.BaiduNetdisk", "Baidu Netdisk", "Baidu", CategoryIds.Network, ["baidu", "百度网盘", "cloud", "storage"]),
            Entry("Alibaba.QuarkCloudDrive", "Quark Cloud Drive", "Alibaba", CategoryIds.Network, ["quark", "夸克网盘", "cloud", "storage"]),
            Entry("qBittorrent.qBittorrent", "qBittorrent", "qBittorrent", CategoryIds.Network, ["qbittorrent", "torrent", "download"]),
            Entry("SoftDeluxe.FreeDownloadManager", "Free Download Manager", "SoftDeluxe", CategoryIds.Network, ["fdm", "download", "manager"]),
            Entry("agalwood.Motrix", "Motrix", "agalwood", CategoryIds.Network, ["motrix", "aria2", "download"]),
            Entry("Tonec.InternetDownloadManager", "IDM", "Tonec", CategoryIds.Network, ["idm", "download", "manager"]),
            Entry("Rclone.Rclone", "rclone", "Nick Craig-Wood", CategoryIds.Network, ["rclone", "cloud", "sync", "s3"]),

            // =====================================================================
            // 10. System & Utilities (25)
            // =====================================================================
            Entry("7zip.7zip", "7-Zip", "Igor Pavlov", CategoryIds.Util, ["7z", "zip", "rar", "archive"], needsLightBackdrop: true),
            Entry("M2Team.NanaZip", "NanaZip", "M2-Team", CategoryIds.Util, ["nanazip", "7zip", "archive", "zip"]),
            Entry("Giorgiotani.Peazip", "PeaZip", "Giorgio Tani", CategoryIds.Util, ["peazip", "archive", "zip", "7z"]),
            Entry("RARLab.WinRAR", "WinRAR", "win.rar GmbH", CategoryIds.Util, ["winrar", "rar", "zip", "archive"]),
            Entry("voidtools.Everything", "Everything", "voidtools", CategoryIds.Util, ["search", "everything", "ntfs"]),
            Entry("Microsoft.PowerToys", "PowerToys", "Microsoft", CategoryIds.Util, ["powertoys", "utilities", "fancyzones", "ocr"]),
            Entry("AntibodySoftware.WizTree", "WizTree", "Antibody Software", CategoryIds.Util, ["wiztree", "disk", "storage", "space"]),
            Entry("JAMSoftware.TreeSize.Free", "TreeSize Free", "JAM Software", CategoryIds.Util, ["treesize", "disk", "storage"]),
            Entry("FilesCommunity.Files", "Files", "Files Community", CategoryIds.Util, ["files", "explorer", "filemanager"]),
            Entry("Ghisler.TotalCommander", "Total Commander", "Christian Ghisler", CategoryIds.Util, ["totalcommander", "filemanager", "dual-pane"]),
            Entry("MilosParipovic.OneCommander", "OneCommander", "Milos Paripovic", CategoryIds.Util, ["onecommander", "filemanager", "explorer"]),
            Entry("Ditto.Ditto", "Ditto", "Scott Brogden", CategoryIds.Util, ["ditto", "clipboard", "history"]),
            Entry("Flow-Launcher.Flow-Launcher", "Flow Launcher", "Flow Launcher", CategoryIds.Util, ["flow", "launcher", "spotlight", "search"]),
            Entry("QL-Win.QuickLook", "QuickLook", "QL-Win", CategoryIds.Util, ["quicklook", "preview", "spacebar"]),
            Entry("File-New-Project.EarTrumpet", "EarTrumpet", "File-New-Project", CategoryIds.Util, ["eartrumpet", "volume", "audio", "mixer"]),
            Entry("AutoHotkey.AutoHotkey", "AutoHotkey", "AutoHotkey Foundation", CategoryIds.Util, ["autohotkey", "ahk", "macro", "automation"]),
            Entry("CPUID.CPU-Z", "CPU-Z", "CPUID", CategoryIds.Util, ["cpuz", "hardware", "cpu", "diagnostics"]),
            Entry("REALiX.HWiNFO", "HWiNFO", "REALiX", CategoryIds.Util, ["hwinfo", "hardware", "sensors", "monitor"]),
            Entry("CrystalDewWorld.CrystalDiskInfo", "CrystalDiskInfo", "Crystal Dew World", CategoryIds.Util, ["crystaldiskinfo", "smart", "ssd", "disk"]),
            Entry("CrystalDewWorld.CrystalDiskMark", "CrystalDiskMark", "Crystal Dew World", CategoryIds.Util, ["crystaldiskmark", "benchmark", "ssd", "disk"]),
            Entry("Rufus.Rufus", "Rufus", "Pete Batard", CategoryIds.Util, ["rufus", "usb", "iso", "bootable"]),
            Entry("BleachBit.BleachBit", "BleachBit", "Andrew Ziem", CategoryIds.Util, ["bleachbit", "cleaner", "privacy", "disk"]),
            Entry("Klocman.BulkCrapUninstaller", "BCUninstaller", "Marcin Szeniak", CategoryIds.Util, ["bcu", "uninstaller", "cleanup"]),
            Entry("Devolutions.UniGetUI", "UniGetUI", "Devolutions", CategoryIds.Util, ["unigetui", "wingetui", "winget", "packages"]),
            Entry("Microsoft.VCRedist.2015+.x64", "Visual C++ Runtime", "Microsoft", CategoryIds.Util, ["vcredist", "cpp", "runtime", "dll"]),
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
                    "Python.Python.3.13",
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
        string publisher,
        string category,
        IReadOnlyList<string> keywords,
        bool needsLightBackdrop = false,
        SoftwareCatalogLocalizedText? noteTip = null)
    {
        string iconKey = WingetIdValidator.SanitizeIconKey(wingetId);
        return new SoftwareCatalogEntry(
            WingetId: wingetId,
            DisplayName: displayName,
            Category: category,
            Summary: null,
            IconKey: iconKey,
            IconRelativePath: $"icons/{iconKey}.png",
            IconSha256: null,
            NeedsLightBackdrop: needsLightBackdrop,
            LatestVersion: null,
            EstimatedSizeMb: 0,
            NoteTip: noteTip,
            SearchKeywords: keywords,
            Publisher: publisher);
    }
}
