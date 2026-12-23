using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Gui;

internal readonly record struct ParsedKeyCombo(
    IReadOnlyList<ushort> Modifiers,
    ushort PrimaryKey);

internal static class GuestGuiGeometry
{
    public const int MaxVirtualCoordinate = 65535;
    public const int DefaultMaxImageWidth = 1280;
    public const int MinImageWidth = 160;
    public const int MaxImageWidth = 7680;
    public const int MaxRawScreenshotBytes = 8 * 1024 * 1024;
    public const int MaxScreenshotDimension = 8192;

    private const ushort VkBack = 0x08;
    private const ushort VkTab = 0x09;
    private const ushort VkReturn = 0x0D;
    private const ushort VkShift = 0x10;
    private const ushort VkControl = 0x11;
    private const ushort VkMenu = 0x12;
    private const ushort VkPause = 0x13;
    private const ushort VkCapital = 0x14;
    private const ushort VkEscape = 0x1B;
    private const ushort VkSpace = 0x20;
    private const ushort VkPrior = 0x21;
    private const ushort VkNext = 0x22;
    private const ushort VkEnd = 0x23;
    private const ushort VkHome = 0x24;
    private const ushort VkLeft = 0x25;
    private const ushort VkUp = 0x26;
    private const ushort VkRight = 0x27;
    private const ushort VkDown = 0x28;
    private const ushort VkSnapshot = 0x2C;
    private const ushort VkInsert = 0x2D;
    private const ushort VkDelete = 0x2E;
    private const ushort VkLWin = 0x5B;
    private const ushort VkRWin = 0x5C;
    private const ushort VkApps = 0x5D;
    private const ushort VkF1 = 0x70;
    private const ushort VkNumLock = 0x90;
    private const ushort VkScroll = 0x91;
    private const ushort VkLShift = 0xA0;
    private const ushort VkLControl = 0xA2;
    private const ushort VkLMenu = 0xA4;
    private const ushort VkOem1 = 0xBA;
    private const ushort VkOemPlus = 0xBB;
    private const ushort VkOemComma = 0xBC;
    private const ushort VkOemMinus = 0xBD;
    private const ushort VkOemPeriod = 0xBE;
    private const ushort VkOem2 = 0xBF;
    private const ushort VkOem3 = 0xC0;
    private const ushort VkOem4 = 0xDB;
    private const ushort VkOem5 = 0xDC;
    private const ushort VkOem6 = 0xDD;
    private const ushort VkOem7 = 0xDE;

    private static readonly Dictionary<string, ushort> s_namedKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        ["enter"] = VkReturn,
        ["return"] = VkReturn,
        ["tab"] = VkTab,
        ["esc"] = VkEscape,
        ["escape"] = VkEscape,
        ["backspace"] = VkBack,
        ["back"] = VkBack,
        ["bs"] = VkBack,
        ["delete"] = VkDelete,
        ["del"] = VkDelete,
        ["insert"] = VkInsert,
        ["ins"] = VkInsert,
        ["space"] = VkSpace,
        ["spacebar"] = VkSpace,
        ["up"] = VkUp,
        ["down"] = VkDown,
        ["left"] = VkLeft,
        ["right"] = VkRight,
        ["home"] = VkHome,
        ["end"] = VkEnd,
        ["pageup"] = VkPrior,
        ["pgup"] = VkPrior,
        ["pagedown"] = VkNext,
        ["pgdn"] = VkNext,
        ["printscreen"] = VkSnapshot,
        ["prtsc"] = VkSnapshot,
        ["pause"] = VkPause,
        ["capslock"] = VkCapital,
        ["numlock"] = VkNumLock,
        ["scrolllock"] = VkScroll,
        ["apps"] = VkApps,
        ["menu"] = VkApps,
        ["win"] = VkLWin,
        ["lwin"] = VkLWin,
        ["rwin"] = VkRWin,
        ["meta"] = VkLWin,
        ["super"] = VkLWin,
        ["ctrl"] = VkLControl,
        ["control"] = VkLControl,
        ["lctrl"] = VkLControl,
        ["alt"] = VkLMenu,
        ["lalt"] = VkLMenu,
        ["shift"] = VkLShift,
        ["lshift"] = VkLShift,
        [";"] = VkOem1,
        ["semicolon"] = VkOem1,
        ["="] = VkOemPlus,
        ["equals"] = VkOemPlus,
        ["plus"] = VkOemPlus,
        [","] = VkOemComma,
        ["comma"] = VkOemComma,
        ["-"] = VkOemMinus,
        ["minus"] = VkOemMinus,
        ["."] = VkOemPeriod,
        ["period"] = VkOemPeriod,
        ["/"] = VkOem2,
        ["slash"] = VkOem2,
        ["`"] = VkOem3,
        ["grave"] = VkOem3,
        ["["] = VkOem4,
        ["lbracket"] = VkOem4,
        ["\\"] = VkOem5,
        ["backslash"] = VkOem5,
        ["]"] = VkOem6,
        ["rbracket"] = VkOem6,
        ["'"] = VkOem7,
        ["quote"] = VkOem7,
    };

    public static GuiPoint NormalizeVirtualDesktopCoordinate(
        int physicalX,
        int physicalY,
        GuiRect virtualScreen)
    {
        int width = Math.Max(1, virtualScreen.Width);
        int height = Math.Max(1, virtualScreen.Height);

        double normX = Math.Floor(((physicalX - virtualScreen.X) * 65536.0) / width) + 1.0;
        double normY = Math.Floor(((physicalY - virtualScreen.Y) * 65536.0) / height) + 1.0;

        int dx = (int)Math.Clamp(normX, 0.0, MaxVirtualCoordinate);
        int dy = (int)Math.Clamp(normY, 0.0, MaxVirtualCoordinate);
        return new GuiPoint(dx, dy);
    }

    public static GuiRect? ComputeWindowUnionRect(
        IReadOnlyList<GuiRect> rects,
        GuiRect virtualBounds)
    {
        ArgumentNullException.ThrowIfNull(rects);

        if (rects.Count == 0 || virtualBounds.Width <= 0 || virtualBounds.Height <= 0)
        {
            return null;
        }

        int vRight = virtualBounds.X + virtualBounds.Width;
        int vBottom = virtualBounds.Y + virtualBounds.Height;

        int minX = int.MaxValue;
        int minY = int.MaxValue;
        int maxX = int.MinValue;
        int maxY = int.MinValue;

        for (int i = 0; i < rects.Count; i++)
        {
            GuiRect r = rects[i];
            if (r.Width <= 0 || r.Height <= 0)
            {
                continue;
            }

            int left = Math.Clamp(r.X, virtualBounds.X, vRight);
            int top = Math.Clamp(r.Y, virtualBounds.Y, vBottom);
            int right = Math.Clamp(r.X + r.Width, virtualBounds.X, vRight);
            int bottom = Math.Clamp(r.Y + r.Height, virtualBounds.Y, vBottom);
            if (right <= left || bottom <= top)
            {
                continue;
            }

            if (left < minX)
            {
                minX = left;
            }

            if (top < minY)
            {
                minY = top;
            }

            if (right > maxX)
            {
                maxX = right;
            }

            if (bottom > maxY)
            {
                maxY = bottom;
            }
        }

        if (minX >= maxX || minY >= maxY)
        {
            return null;
        }

        return new GuiRect(minX, minY, maxX - minX, maxY - minY);
    }

    public static (int Width, int Height) ComputeScaledDimensions(
        int sourceWidth,
        int sourceHeight,
        int? maxWidth)
    {
        if (sourceWidth <= 0 || sourceHeight <= 0)
        {
            return (0, 0);
        }

        int effectiveMax = maxWidth is > 0
            ? Math.Clamp(maxWidth.Value, MinImageWidth, MaxImageWidth)
            : sourceWidth;

        if (sourceWidth <= effectiveMax)
        {
            return (sourceWidth, sourceHeight);
        }

        double ratio = (double)effectiveMax / sourceWidth;
        int targetHeight = Math.Max(1, (int)Math.Round(sourceHeight * ratio));
        return (effectiveMax, targetHeight);
    }

    public static bool TryParseKeyCombo(
        string? combo,
        out ParsedKeyCombo parsed,
        out string? errorMessage)
    {
        parsed = default;
        errorMessage = null;

        if (string.IsNullOrWhiteSpace(combo))
        {
            errorMessage = "Key combination cannot be empty.";
            return false;
        }

        string trimmed = combo.Trim();
        string[] rawParts = trimmed.Split('+', StringSplitOptions.TrimEntries);
        if (rawParts.Length == 0)
        {
            errorMessage = "Key combination cannot be empty.";
            return false;
        }

        // Allow literal "+" as the final key (e.g. "Ctrl++").
        var tokens = new List<string>(rawParts.Length);
        for (int i = 0; i < rawParts.Length; i++)
        {
            if (rawParts[i].Length == 0)
            {
                if (i == rawParts.Length - 1 && i > 0 && rawParts[i - 1].Length == 0)
                {
                    continue;
                }

                if (i == rawParts.Length - 1 || (i + 1 < rawParts.Length && rawParts[i + 1].Length == 0))
                {
                    tokens.Add("+");
                    continue;
                }

                errorMessage = $"Invalid empty key segment in '{combo}'.";
                return false;
            }

            tokens.Add(rawParts[i]);
        }

        if (tokens.Count == 0)
        {
            errorMessage = "Key combination cannot be empty.";
            return false;
        }

        var modifiers = new List<ushort>();
        var seenModifiers = new HashSet<ushort>();
        for (int i = 0; i < tokens.Count - 1; i++)
        {
            if (!TryParseModifier(tokens[i], out ushort modVk))
            {
                errorMessage = $"Unknown modifier '{tokens[i]}' in key combination '{combo}'. Supported modifiers: Ctrl, Alt, Shift, Win.";
                return false;
            }

            if (seenModifiers.Add(modVk))
            {
                modifiers.Add(modVk);
            }
        }

        string lastToken = tokens[^1];
        if (!TryParseSingleKey(lastToken, out ushort primaryVk))
        {
            errorMessage = $"Unknown key '{lastToken}' in key combination '{combo}'.";
            return false;
        }

        if (seenModifiers.Contains(primaryVk))
        {
            errorMessage = $"Key '{lastToken}' cannot be both a modifier and the primary key in '{combo}'.";
            return false;
        }

        parsed = new ParsedKeyCombo(modifiers, primaryVk);
        return true;
    }

    public static bool IsExtendedVirtualKey(ushort vk)
    {
        return vk is VkInsert or VkDelete or VkHome or VkEnd or VkPrior or VkNext
            or VkLeft or VkUp or VkRight or VkDown
            or VkLWin or VkRWin or VkApps or VkSnapshot or VkNumLock;
    }

    private static bool TryParseModifier(string token, out ushort vk)
    {
        if (token.Equals("ctrl", StringComparison.OrdinalIgnoreCase)
            || token.Equals("control", StringComparison.OrdinalIgnoreCase)
            || token.Equals("lctrl", StringComparison.OrdinalIgnoreCase))
        {
            vk = VkLControl;
            return true;
        }

        if (token.Equals("alt", StringComparison.OrdinalIgnoreCase)
            || token.Equals("lalt", StringComparison.OrdinalIgnoreCase))
        {
            vk = VkLMenu;
            return true;
        }

        if (token.Equals("shift", StringComparison.OrdinalIgnoreCase)
            || token.Equals("lshift", StringComparison.OrdinalIgnoreCase))
        {
            vk = VkLShift;
            return true;
        }

        if (token.Equals("win", StringComparison.OrdinalIgnoreCase)
            || token.Equals("lwin", StringComparison.OrdinalIgnoreCase)
            || token.Equals("meta", StringComparison.OrdinalIgnoreCase)
            || token.Equals("super", StringComparison.OrdinalIgnoreCase))
        {
            vk = VkLWin;
            return true;
        }

        if (token.Equals("rwin", StringComparison.OrdinalIgnoreCase))
        {
            vk = VkRWin;
            return true;
        }

        vk = 0;
        return false;
    }

    private static bool TryParseSingleKey(string token, out ushort vk)
    {
        if (token.Length == 1)
        {
            char c = token[0];
            if (c is >= 'a' and <= 'z')
            {
                vk = (ushort)char.ToUpperInvariant(c);
                return true;
            }

            if (c is >= 'A' and <= 'Z' or >= '0' and <= '9')
            {
                vk = c;
                return true;
            }

            if (c == '+')
            {
                vk = VkOemPlus;
                return true;
            }
        }

        if (token.Length is 2 or 3
            && (token[0] == 'F' || token[0] == 'f')
            && int.TryParse(token.AsSpan(1), out int fNum)
            && fNum is >= 1 and <= 24)
        {
            vk = (ushort)(VkF1 + (fNum - 1));
            return true;
        }

        if (s_namedKeys.TryGetValue(token, out vk))
        {
            return true;
        }

        // Accept generic modifier key names as primary key too.
        if (token.Equals("ctrl", StringComparison.OrdinalIgnoreCase))
        {
            vk = VkControl;
            return true;
        }

        if (token.Equals("shift", StringComparison.OrdinalIgnoreCase))
        {
            vk = VkShift;
            return true;
        }

        if (token.Equals("alt", StringComparison.OrdinalIgnoreCase))
        {
            vk = VkMenu;
            return true;
        }

        vk = 0;
        return false;
    }
}
