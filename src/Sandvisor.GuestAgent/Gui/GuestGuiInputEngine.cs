using System.ComponentModel;
using System.Runtime.InteropServices;
using Sandvisor.Core.Models;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.System.Memory;
using Windows.Win32.UI.Input.KeyboardAndMouse;

namespace Sandvisor.GuestAgent.Gui;

/// <summary>
/// Synthesizes DPI-aware virtual-desktop mouse, keyboard, Unicode text, and guarded
/// guest-local clipboard paste input inside the interactive guest session.
/// </summary>
internal static unsafe class GuestGuiInputEngine
{
    private const uint CfUnicodeText = 13u;
    private const int WheelDelta = 120;
    private const int UnicodeBatchSize = 32;
    private const ushort VkBack = 0x08;
    private const ushort VkTab = 0x09;
    private const ushort VkReturn = 0x0D;
    private const ushort VkLButton = 0x01;
    private const ushort VkRButton = 0x02;
    private const ushort VkMButton = 0x04;
    private const ushort VkLShift = 0xA0;
    private const ushort VkRShift = 0xA1;
    private const ushort VkLControl = 0xA2;
    private const ushort VkRControl = 0xA3;
    private const ushort VkLMenu = 0xA4;
    private const ushort VkRMenu = 0xA5;
    private const ushort VkLWin = 0x5B;
    private const ushort VkRWin = 0x5C;

    private static readonly ushort[] s_modifierVirtualKeys =
    [
        VkLControl, VkRControl,
        VkLShift, VkRShift,
        VkLMenu, VkRMenu,
        VkLWin, VkRWin,
    ];

    public static void Click(int x, int y, string button, bool doubleClick)
    {
        GuiRect virtualScreen = GuestGuiWindowManager.GetVirtualScreenRect();
        ValidatePointWithinVirtualScreen(x, y, virtualScreen);

        (MOUSE_EVENT_FLAGS downFlag, MOUSE_EVENT_FLAGS upFlag) = ResolveMouseButtonFlags(button);
        (int normX, int normY) = GuestGuiGeometry.NormalizeVirtualDesktopCoordinate(x, y, virtualScreen);

        try
        {
            SendMouseMove(normX, normY);
            Thread.Sleep(15);
            SendMouseButton(normX, normY, downFlag);
            Thread.Sleep(15);
            SendMouseButton(normX, normY, upFlag);

            if (doubleClick)
            {
                Thread.Sleep(45);
                SendMouseButton(normX, normY, downFlag);
                Thread.Sleep(15);
                SendMouseButton(normX, normY, upFlag);
            }
        }
        finally
        {
            ReleaseStuckModifiersAndButtons();
        }
    }

    public static void Drag(int fromX, int fromY, int toX, int toY, string button, int durationMs)
    {
        GuiRect virtualScreen = GuestGuiWindowManager.GetVirtualScreenRect();
        ValidatePointWithinVirtualScreen(fromX, fromY, virtualScreen);
        ValidatePointWithinVirtualScreen(toX, toY, virtualScreen);

        int clampedDuration = Math.Clamp(durationMs, 50, 5000);
        int steps = Math.Clamp(clampedDuration / 15, 6, 80);
        int stepDelay = Math.Max(5, clampedDuration / steps);

        (MOUSE_EVENT_FLAGS downFlag, MOUSE_EVENT_FLAGS upFlag) = ResolveMouseButtonFlags(button);
        (int startNormX, int startNormY) = GuestGuiGeometry.NormalizeVirtualDesktopCoordinate(fromX, fromY, virtualScreen);
        (int endNormX, int endNormY) = GuestGuiGeometry.NormalizeVirtualDesktopCoordinate(toX, toY, virtualScreen);

        try
        {
            SendMouseMove(startNormX, startNormY);
            Thread.Sleep(15);
            SendMouseButton(startNormX, startNormY, downFlag);
            Thread.Sleep(15);

            for (int step = 1; step <= steps; step++)
            {
                double t = (double)step / steps;
                int curX = (int)Math.Round(fromX + ((toX - fromX) * t));
                int curY = (int)Math.Round(fromY + ((toY - fromY) * t));
                (int normX, int normY) = GuestGuiGeometry.NormalizeVirtualDesktopCoordinate(curX, curY, virtualScreen);
                SendMouseMove(normX, normY);
                Thread.Sleep(stepDelay);
            }

            SendMouseButton(endNormX, endNormY, upFlag);
        }
        finally
        {
            ReleaseStuckModifiersAndButtons();
        }
    }

    public static void Scroll(int? x, int? y, int delta, bool horizontal)
    {
        if (delta == 0)
        {
            return;
        }

        GuiRect virtualScreen = GuestGuiWindowManager.GetVirtualScreenRect();
        try
        {
            if (x is int px && y is int py)
            {
                ValidatePointWithinVirtualScreen(px, py, virtualScreen);
                (int normX, int normY) = GuestGuiGeometry.NormalizeVirtualDesktopCoordinate(px, py, virtualScreen);
                SendMouseMove(normX, normY);
                Thread.Sleep(15);
            }

            int clampedDelta = Math.Clamp(delta, -50, 50);
            INPUT input = default;
            input.type = INPUT_TYPE.INPUT_MOUSE;
            input.Anonymous.mi.dwFlags = horizontal
                ? MOUSE_EVENT_FLAGS.MOUSEEVENTF_HWHEEL
                : MOUSE_EVENT_FLAGS.MOUSEEVENTF_WHEEL;
            input.Anonymous.mi.mouseData = unchecked((uint)(clampedDelta * WheelDelta));
            SendInputs(new ReadOnlySpan<INPUT>(ref input));
        }
        finally
        {
            ReleaseStuckModifiersAndButtons();
        }
    }

    public static void SendKeyCombo(string combo)
    {
        if (!GuestGuiGeometry.TryParseKeyCombo(combo, out ParsedKeyCombo parsed, out string? error))
        {
            throw new ArgumentException(error ?? $"Invalid key combination '{combo}'.", nameof(combo));
        }

        try
        {
            ReleaseStuckKeyboardModifiers();

            for (int i = 0; i < parsed.Modifiers.Count; i++)
            {
                SendVirtualKey(parsed.Modifiers[i], keyUp: false);
            }

            SendVirtualKey(parsed.PrimaryKey, keyUp: false);
            Thread.Sleep(15);
            SendVirtualKey(parsed.PrimaryKey, keyUp: true);

            for (int i = parsed.Modifiers.Count - 1; i >= 0; i--)
            {
                SendVirtualKey(parsed.Modifiers[i], keyUp: true);
            }
        }
        finally
        {
            ReleaseStuckKeyboardModifiers();
        }
    }

    public static void TypeUnicodeText(string text, bool clear, bool pressEnter)
    {
        try
        {
            ReleaseStuckKeyboardModifiers();

            if (clear)
            {
                ClearFocusedFieldViaInput();
            }

            if (!string.IsNullOrEmpty(text))
            {
                var batch = new List<INPUT>(UnicodeBatchSize * 2);
                int charsInBatch = 0;

                for (int i = 0; i < text.Length; i++)
                {
                    char c = text[i];
                    if (c == '\r')
                    {
                        FlushUnicodeBatch(batch, ref charsInBatch);
                        if (i + 1 < text.Length && text[i + 1] == '\n')
                        {
                            i++;
                        }

                        TapVirtualKey(VkReturn);
                        continue;
                    }

                    if (c == '\n')
                    {
                        FlushUnicodeBatch(batch, ref charsInBatch);
                        TapVirtualKey(VkReturn);
                        continue;
                    }

                    if (c == '\t')
                    {
                        FlushUnicodeBatch(batch, ref charsInBatch);
                        TapVirtualKey(VkTab);
                        continue;
                    }

                    if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                    {
                        // Flush before surrogate pair if batch is close to full so the pair stays atomic.
                        if (charsInBatch + 2 > UnicodeBatchSize)
                        {
                            FlushUnicodeBatch(batch, ref charsInBatch);
                        }

                        AppendUnicodeChar(batch, c);
                        AppendUnicodeChar(batch, text[++i]);
                        charsInBatch += 2;
                    }
                    else
                    {
                        AppendUnicodeChar(batch, c);
                        charsInBatch++;
                    }

                    if (charsInBatch >= UnicodeBatchSize)
                    {
                        FlushUnicodeBatch(batch, ref charsInBatch);
                    }
                }

                FlushUnicodeBatch(batch, ref charsInBatch);
            }

            if (pressEnter)
            {
                Thread.Sleep(15);
                TapVirtualKey(VkReturn);
            }
        }
        finally
        {
            ReleaseStuckKeyboardModifiers();
        }
    }

    public static void TypeViaClipboardPaste(
        string text,
        bool clear,
        bool pressEnter,
        ClipboardMode? effectiveClipboardMode,
        bool allowClipboardSync)
    {
        if (effectiveClipboardMode == ClipboardMode.Bidirectional && !allowClipboardSync)
        {
            throw new ClipboardPolicyConflictException(
                "Clipboard paste is blocked while bidirectional clipboard sync is enabled. "
                + "Use default Unicode typing or pass --allow-clipboard-sync to override.");
        }

        string? savedClipboardText = null;
        bool hadClipboardText = false;
        uint sequenceAfterWrite = 0;
        bool clipboardModified = false;

        try
        {
            ReleaseStuckKeyboardModifiers();

            if (!TryOpenClipboardWithRetry())
            {
                throw new InvalidOperationException("Unable to open guest clipboard for paste operation.");
            }

            try
            {
                savedClipboardText = ReadClipboardUnicodeText(out hadClipboardText);
                if (PInvoke.EmptyClipboard())
                {
                    clipboardModified = true;
                }

                if (!SetClipboardUnicodeText(text))
                {
                    throw new InvalidOperationException("Failed to populate guest clipboard with UTF-16 text.");
                }

                clipboardModified = true;
                SetClipboardPrivacyMarker("ExcludeClipboardContentFromMonitorProcessing", 0u);
                SetClipboardPrivacyMarker("CanIncludeInClipboardHistory", 0u);
                SetClipboardPrivacyMarker("CanUploadToCloudClipboard", 0u);
            }
            finally
            {
                _ = PInvoke.CloseClipboard();
                sequenceAfterWrite = PInvoke.GetClipboardSequenceNumber();
            }

            if (clear)
            {
                ClearFocusedFieldViaInput();
            }

            SendKeyCombo("ctrl+v");
            Thread.Sleep(120);

            if (pressEnter)
            {
                TapVirtualKey(VkReturn);
            }
        }
        finally
        {
            ReleaseStuckKeyboardModifiers();

            if (clipboardModified && PInvoke.GetClipboardSequenceNumber() == sequenceAfterWrite)
            {
                if (TryOpenClipboardWithRetry())
                {
                    try
                    {
                        _ = PInvoke.EmptyClipboard();
                        if (hadClipboardText && savedClipboardText is not null)
                        {
                            _ = SetClipboardUnicodeText(savedClipboardText);
                        }
                    }
                    finally
                    {
                        _ = PInvoke.CloseClipboard();
                    }
                }
            }
        }
    }

    public static void ReleaseStuckModifiersAndButtons()
    {
        ReleaseStuckKeyboardModifiers();
        ReleaseStuckMouseButtons();
    }

    private static void ReleaseStuckKeyboardModifiers()
    {
        var releases = new List<INPUT>(s_modifierVirtualKeys.Length);
        for (int i = 0; i < s_modifierVirtualKeys.Length; i++)
        {
            ushort vk = s_modifierVirtualKeys[i];
            if ((PInvoke.GetAsyncKeyState(vk) & 0x8000) != 0)
            {
                releases.Add(BuildVirtualKeyInput(vk, keyUp: true));
            }
        }

        if (releases.Count > 0)
        {
            SendInputsBestEffort(CollectionsMarshal.AsSpan(releases));
        }
    }

    private static void ReleaseStuckMouseButtons()
    {
        var releases = new List<INPUT>(3);
        if ((PInvoke.GetAsyncKeyState(VkLButton) & 0x8000) != 0)
        {
            releases.Add(BuildMouseFlagInput(MOUSE_EVENT_FLAGS.MOUSEEVENTF_LEFTUP));
        }

        if ((PInvoke.GetAsyncKeyState(VkRButton) & 0x8000) != 0)
        {
            releases.Add(BuildMouseFlagInput(MOUSE_EVENT_FLAGS.MOUSEEVENTF_RIGHTUP));
        }

        if ((PInvoke.GetAsyncKeyState(VkMButton) & 0x8000) != 0)
        {
            releases.Add(BuildMouseFlagInput(MOUSE_EVENT_FLAGS.MOUSEEVENTF_MIDDLEUP));
        }

        if (releases.Count > 0)
        {
            SendInputsBestEffort(CollectionsMarshal.AsSpan(releases));
        }
    }

    private static void ClearFocusedFieldViaInput()
    {
        SendKeyCombo("ctrl+a");
        Thread.Sleep(25);
        TapVirtualKey(VkBack);
        Thread.Sleep(20);
    }

    private static void ValidatePointWithinVirtualScreen(int x, int y, GuiRect virtualScreen)
    {
        if (x < virtualScreen.X
            || y < virtualScreen.Y
            || x >= virtualScreen.X + virtualScreen.Width
            || y >= virtualScreen.Y + virtualScreen.Height)
        {
            throw new ArgumentOutOfRangeException(
                nameof(x),
                $"Coordinate ({x}, {y}) is outside the virtual screen bounds ({virtualScreen.X}, {virtualScreen.Y}, {virtualScreen.Width}x{virtualScreen.Height}).");
        }
    }

    private static (MOUSE_EVENT_FLAGS Down, MOUSE_EVENT_FLAGS Up) ResolveMouseButtonFlags(string button)
    {
        if (string.IsNullOrWhiteSpace(button) || string.Equals(button, GuiMouseButtons.Left, StringComparison.OrdinalIgnoreCase))
        {
            return (MOUSE_EVENT_FLAGS.MOUSEEVENTF_LEFTDOWN, MOUSE_EVENT_FLAGS.MOUSEEVENTF_LEFTUP);
        }

        if (string.Equals(button, GuiMouseButtons.Right, StringComparison.OrdinalIgnoreCase))
        {
            return (MOUSE_EVENT_FLAGS.MOUSEEVENTF_RIGHTDOWN, MOUSE_EVENT_FLAGS.MOUSEEVENTF_RIGHTUP);
        }

        if (string.Equals(button, GuiMouseButtons.Middle, StringComparison.OrdinalIgnoreCase))
        {
            return (MOUSE_EVENT_FLAGS.MOUSEEVENTF_MIDDLEDOWN, MOUSE_EVENT_FLAGS.MOUSEEVENTF_MIDDLEUP);
        }

        throw new ArgumentException($"Unsupported mouse button '{button}'. Expected left, right, or middle.", nameof(button));
    }

    private static void SendMouseMove(int normX, int normY)
    {
        INPUT input = default;
        input.type = INPUT_TYPE.INPUT_MOUSE;
        input.Anonymous.mi.dx = normX;
        input.Anonymous.mi.dy = normY;
        input.Anonymous.mi.dwFlags = MOUSE_EVENT_FLAGS.MOUSEEVENTF_MOVE
            | MOUSE_EVENT_FLAGS.MOUSEEVENTF_ABSOLUTE
            | MOUSE_EVENT_FLAGS.MOUSEEVENTF_VIRTUALDESK;
        SendInputs(new ReadOnlySpan<INPUT>(ref input));
    }

    private static void SendMouseButton(int normX, int normY, MOUSE_EVENT_FLAGS flag)
    {
        INPUT input = default;
        input.type = INPUT_TYPE.INPUT_MOUSE;
        input.Anonymous.mi.dx = normX;
        input.Anonymous.mi.dy = normY;
        input.Anonymous.mi.dwFlags = flag
            | MOUSE_EVENT_FLAGS.MOUSEEVENTF_ABSOLUTE
            | MOUSE_EVENT_FLAGS.MOUSEEVENTF_VIRTUALDESK;
        SendInputs(new ReadOnlySpan<INPUT>(ref input));
    }

    private static INPUT BuildMouseFlagInput(MOUSE_EVENT_FLAGS flag)
    {
        INPUT input = default;
        input.type = INPUT_TYPE.INPUT_MOUSE;
        input.Anonymous.mi.dwFlags = flag;
        return input;
    }

    private static void TapVirtualKey(ushort vk)
    {
        SendVirtualKey(vk, keyUp: false);
        Thread.Sleep(10);
        SendVirtualKey(vk, keyUp: true);
    }

    private static void SendVirtualKey(ushort vk, bool keyUp)
    {
        INPUT input = BuildVirtualKeyInput(vk, keyUp);
        SendInputs(new ReadOnlySpan<INPUT>(ref input));
    }

    private static INPUT BuildVirtualKeyInput(ushort vk, bool keyUp)
    {
        // Keep wVk authoritative (do not set KEYEVENTF_SCANCODE, which causes Windows to
        // ignore wVk and breaks VK_PAUSE/VK_NUMLOCK/VK_SNAPSHOT and non-QWERTY layouts),
        // while still populating wScan for apps that inspect hardware scan codes.
        uint scanEx = PInvoke.MapVirtualKey(vk, MAP_VIRTUAL_KEY_TYPE.MAPVK_VK_TO_VSC_EX);
        bool hasE1Prefix = (scanEx & 0xFF00u) == 0xE100u;
        ushort scan = (hasE1Prefix || vk is 0x2C or 0x90) ? (ushort)0 : (ushort)(scanEx & 0xFFu);
        bool extended = GuestGuiGeometry.IsExtendedVirtualKey(vk)
            || ((scanEx & 0xFF00u) == 0xE000u);

        KEYBD_EVENT_FLAGS flags = keyUp ? KEYBD_EVENT_FLAGS.KEYEVENTF_KEYUP : default;
        if (extended)
        {
            flags |= KEYBD_EVENT_FLAGS.KEYEVENTF_EXTENDEDKEY;
        }

        INPUT input = default;
        input.type = INPUT_TYPE.INPUT_KEYBOARD;
        input.Anonymous.ki.wVk = (VIRTUAL_KEY)vk;
        input.Anonymous.ki.wScan = scan;
        input.Anonymous.ki.dwFlags = flags;
        return input;
    }

    private static void AppendUnicodeChar(List<INPUT> batch, char ch)
    {
        INPUT down = default;
        down.type = INPUT_TYPE.INPUT_KEYBOARD;
        down.Anonymous.ki.wVk = 0;
        down.Anonymous.ki.wScan = ch;
        down.Anonymous.ki.dwFlags = KEYBD_EVENT_FLAGS.KEYEVENTF_UNICODE;
        batch.Add(down);

        INPUT up = default;
        up.type = INPUT_TYPE.INPUT_KEYBOARD;
        up.Anonymous.ki.wVk = 0;
        up.Anonymous.ki.wScan = ch;
        up.Anonymous.ki.dwFlags = KEYBD_EVENT_FLAGS.KEYEVENTF_UNICODE | KEYBD_EVENT_FLAGS.KEYEVENTF_KEYUP;
        batch.Add(up);
    }

    private static void FlushUnicodeBatch(List<INPUT> batch, ref int charsInBatch)
    {
        if (batch.Count == 0)
        {
            charsInBatch = 0;
            return;
        }

        SendInputs(CollectionsMarshal.AsSpan(batch));
        batch.Clear();
        charsInBatch = 0;
        Thread.Sleep(10);
    }

    private static void SendInputs(ReadOnlySpan<INPUT> inputs)
    {
        if (inputs.IsEmpty)
        {
            return;
        }

        uint sent;
        fixed (INPUT* ptr = inputs)
        {
            sent = PInvoke.SendInput((uint)inputs.Length, ptr, sizeof(INPUT));
        }

        if (sent != (uint)inputs.Length)
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                err,
                $"SendInput injected only {sent} of {inputs.Length} event(s) (blocked by UIPI or desktop state; Win32 error {err}).");
        }
    }

    private static void SendInputsBestEffort(ReadOnlySpan<INPUT> inputs)
    {
        if (inputs.IsEmpty)
        {
            return;
        }

        fixed (INPUT* ptr = inputs)
        {
            _ = PInvoke.SendInput((uint)inputs.Length, ptr, sizeof(INPUT));
        }
    }

    private static bool TryOpenClipboardWithRetry()
    {
        for (int attempt = 0; attempt < 6; attempt++)
        {
            if (PInvoke.OpenClipboard(HWND.Null))
            {
                return true;
            }

            Thread.Sleep(20);
        }

        return false;
    }

    private static string? ReadClipboardUnicodeText(out bool hasText)
    {
        hasText = false;
        HANDLE hData = PInvoke.GetClipboardData(CfUnicodeText);
        if (hData.IsNull)
        {
            return null;
        }

        var hMem = new HGLOBAL(hData.Value);
        void* ptr = PInvoke.GlobalLock(hMem);
        if (ptr is null)
        {
            return null;
        }

        try
        {
            nuint byteSize = PInvoke.GlobalSize(hMem);
            if (byteSize < sizeof(char))
            {
                return string.Empty;
            }

            int maxChars = (int)Math.Min(byteSize / sizeof(char), 2 * 1024 * 1024);
            var span = new ReadOnlySpan<char>(ptr, maxChars);
            int nullIdx = span.IndexOf('\0');
            hasText = true;
            return nullIdx >= 0 ? new string(span[..nullIdx]) : new string(span);
        }
        finally
        {
            _ = PInvoke.GlobalUnlock(hMem);
        }
    }

    private static bool SetClipboardUnicodeText(string text)
    {
        nuint byteCount = (nuint)((text.Length + 1) * sizeof(char));
        HGLOBAL hMem = PInvoke.GlobalAlloc(GLOBAL_ALLOC_FLAGS.GMEM_MOVEABLE, byteCount);
        if (hMem.IsNull)
        {
            return false;
        }

        void* ptr = PInvoke.GlobalLock(hMem);
        if (ptr is null)
        {
            _ = PInvoke.GlobalFree(hMem);
            return false;
        }

        try
        {
            var dest = new Span<char>(ptr, text.Length + 1);
            text.AsSpan().CopyTo(dest);
            dest[text.Length] = '\0';
        }
        finally
        {
            _ = PInvoke.GlobalUnlock(hMem);
        }

        HANDLE result = PInvoke.SetClipboardData(CfUnicodeText, new HANDLE(hMem.Value));
        if (result.IsNull)
        {
            _ = PInvoke.GlobalFree(hMem);
            return false;
        }

        // Clipboard now owns hMem.
        return true;
    }

    private static void SetClipboardPrivacyMarker(string formatName, uint dwordValue)
    {
        uint formatId;
        fixed (char* namePtr = formatName)
        {
            formatId = PInvoke.RegisterClipboardFormat(namePtr);
        }

        if (formatId == 0)
        {
            return;
        }

        HGLOBAL hMem = PInvoke.GlobalAlloc(GLOBAL_ALLOC_FLAGS.GMEM_MOVEABLE, (nuint)sizeof(uint));
        if (hMem.IsNull)
        {
            return;
        }

        void* ptr = PInvoke.GlobalLock(hMem);
        if (ptr is null)
        {
            _ = PInvoke.GlobalFree(hMem);
            return;
        }

        try
        {
            *(uint*)ptr = dwordValue;
        }
        finally
        {
            _ = PInvoke.GlobalUnlock(hMem);
        }

        if (PInvoke.SetClipboardData(formatId, new HANDLE(hMem.Value)).IsNull)
        {
            _ = PInvoke.GlobalFree(hMem);
        }
    }
}

internal sealed class ClipboardPolicyConflictException(string message) : InvalidOperationException(message);
