using System.Globalization;
using System.Runtime.InteropServices;

namespace Sandvisor.App.Tray;

internal enum TrayVectorIcon
{
    AppWindow,
    Moon,
    Refresh,
    Stop,
    Power,
    Hourglass,
    Unplug,
    Globe,
    Ban,
    Shield,
    Network,
    ExternalLink,
    Plus,
    Box,
    CircleArrowUp,
    ChevronRight,
}

/// <summary>
/// Zero-Avalonia, Native AOT-safe GDI+ Flat C API vector renderer for the Win32 system tray flyout.
/// Renders the locked Sandvisor <c>BrandLogo</c> Split Cube, antialiased 1.65px Lucide outline icons
/// (sharing identical SVG path geometry with <c>Sandvisor.UI.Controls.SvgIcon</c>), crisp rounded rectangles,
/// status dots, and rotating Arc spinners with zero GPU memory or COM dependencies.
/// </summary>
internal static partial class Win32GdiPlusVectorRenderer
{
    private const int SmoothingModeAntiAlias = 4;
    private const int PixelOffsetModeHighQuality = 2;
    private const int UnitWorld = 0;
    private const int LineCapRound = 2;
    private const int LineJoinRound = 2;
    private const int FillModeAlternate = 0;
    private const int MatrixOrderPrepend = 0;

    private static readonly Lock s_initLock = new();
    private static bool s_initialized;
    private static nuint s_gdiPlusToken;

    private static readonly PointF[] s_brandTopFacet =
    [
        new(24f, 10f),
        new(36.5f, 17.2f),
        new(36.5f, 23f),
        new(24f, 30.2f),
        new(11.5f, 23f),
        new(11.5f, 17.2f),
    ];

    private static readonly PointF[] s_brandLeftFacet =
    [
        new(11.5f, 27.2f),
        new(22.2f, 33.4f),
        new(22.2f, 38.2f),
        new(11.5f, 32f),
    ];

    private static readonly PointF[] s_brandRightFacet =
    [
        new(36.5f, 27.2f),
        new(25.8f, 33.4f),
        new(25.8f, 38.2f),
        new(36.5f, 32f),
    ];

    public static uint MakeArgb(byte a, byte r, byte g, byte b) =>
        ((uint)a << 24) | ((uint)r << 16) | ((uint)g << 8) | b;

    public static uint MakeRgb(byte r, byte g, byte b) => MakeArgb(0xFF, r, g, b);

    public static bool EnsureInitialized()
    {
        if (Volatile.Read(ref s_initialized))
        {
            return true;
        }

        lock (s_initLock)
        {
            if (s_initialized)
            {
                return true;
            }

            var input = new GdiplusStartupInput
            {
                GdiplusVersion = 1,
                DebugEventCallback = nint.Zero,
                SuppressBackgroundThread = 0,
                SuppressExternalCodecs = 0,
            };

            if (GdiplusStartup(out nuint token, in input, nint.Zero) == 0)
            {
                s_gdiPlusToken = token;
                Volatile.Write(ref s_initialized, true);
                return true;
            }

            return false;
        }
    }

    public static nint CreateGraphicsFromHdc(nint hdc)
    {
        if (hdc == nint.Zero || !EnsureInitialized())
        {
            return nint.Zero;
        }

        if (GdipCreateFromHDC(hdc, out nint graphics) != 0 || graphics == nint.Zero)
        {
            return nint.Zero;
        }

        _ = GdipSetSmoothingMode(graphics, SmoothingModeAntiAlias);
        _ = GdipSetPixelOffsetMode(graphics, PixelOffsetModeHighQuality);
        return graphics;
    }

    public static void DeleteGraphics(nint graphics)
    {
        if (graphics != nint.Zero)
        {
            _ = GdipDeleteGraphics(graphics);
        }
    }

    public static void FillRoundedRect(
        nint graphics,
        float x,
        float y,
        float width,
        float height,
        float radius,
        uint fillArgb)
    {
        if (graphics == nint.Zero || width <= 0f || height <= 0f || (fillArgb >> 24) == 0)
        {
            return;
        }

        nint path = CreateRoundedRectPath(x, y, width, height, radius);
        if (path == nint.Zero)
        {
            return;
        }

        nint brush = nint.Zero;
        try
        {
            if (GdipCreateSolidFill(fillArgb, out brush) == 0 && brush != nint.Zero)
            {
                _ = GdipFillPath(graphics, brush, path);
            }
        }
        finally
        {
            if (brush != nint.Zero)
            {
                _ = GdipDeleteBrush(brush);
            }

            _ = GdipDeletePath(path);
        }
    }

    public static void DrawRoundedRect(
        nint graphics,
        float x,
        float y,
        float width,
        float height,
        float radius,
        uint strokeArgb,
        float strokeWidth)
    {
        if (graphics == nint.Zero || width <= 0f || height <= 0f || strokeWidth <= 0f || (strokeArgb >> 24) == 0)
        {
            return;
        }

        float inset = strokeWidth * 0.5f;
        nint path = CreateRoundedRectPath(
            x + inset,
            y + inset,
            Math.Max(0.5f, width - strokeWidth),
            Math.Max(0.5f, height - strokeWidth),
            Math.Max(0f, radius - inset));
        if (path == nint.Zero)
        {
            return;
        }

        nint pen = nint.Zero;
        try
        {
            if (GdipCreatePen1(strokeArgb, strokeWidth, UnitWorld, out pen) == 0 && pen != nint.Zero)
            {
                _ = GdipDrawPath(graphics, pen, path);
            }
        }
        finally
        {
            if (pen != nint.Zero)
            {
                _ = GdipDeletePen(pen);
            }

            _ = GdipDeletePath(path);
        }
    }

    public static void FillCircle(nint graphics, float centerX, float centerY, float diameter, uint fillArgb)
    {
        if (graphics == nint.Zero || diameter <= 0f || (fillArgb >> 24) == 0)
        {
            return;
        }

        nint brush = nint.Zero;
        try
        {
            if (GdipCreateSolidFill(fillArgb, out brush) == 0 && brush != nint.Zero)
            {
                float radius = diameter * 0.5f;
                _ = GdipFillEllipse(graphics, brush, centerX - radius, centerY - radius, diameter, diameter);
            }
        }
        finally
        {
            if (brush != nint.Zero)
            {
                _ = GdipDeleteBrush(brush);
            }
        }
    }

    public static void DrawSpinnerArc(
        nint graphics,
        float centerX,
        float centerY,
        float diameter,
        float strokeWidth,
        float startAngleDegrees,
        uint trackArgb,
        uint arcArgb)
    {
        if (graphics == nint.Zero || diameter <= 0f)
        {
            return;
        }

        float radius = (diameter - strokeWidth) * 0.5f;
        if (radius <= 0.5f)
        {
            return;
        }

        float x = centerX - radius;
        float y = centerY - radius;
        float box = radius * 2f;

        nint trackPen = nint.Zero;
        nint arcPen = nint.Zero;
        try
        {
            if (GdipCreatePen1(trackArgb, strokeWidth, UnitWorld, out trackPen) == 0 && trackPen != nint.Zero)
            {
                _ = GdipDrawEllipse(graphics, trackPen, x, y, box, box);
            }

            if (GdipCreatePen1(arcArgb, strokeWidth, UnitWorld, out arcPen) == 0 && arcPen != nint.Zero)
            {
                _ = GdipSetPenStartCap(arcPen, LineCapRound);
                _ = GdipSetPenEndCap(arcPen, LineCapRound);
                _ = GdipDrawArc(graphics, arcPen, x, y, box, box, startAngleDegrees, 105f);
            }
        }
        finally
        {
            if (arcPen != nint.Zero)
            {
                _ = GdipDeletePen(arcPen);
            }

            if (trackPen != nint.Zero)
            {
                _ = GdipDeletePen(trackPen);
            }
        }
    }

    public static void DrawBrandLogo(nint graphics, float x, float y, float size, uint accentArgb)
    {
        if (graphics == nint.Zero || size <= 0f)
        {
            return;
        }

        if (GdipSaveGraphics(graphics, out uint state) != 0)
        {
            return;
        }

        nint topBrush = nint.Zero;
        nint leftBrush = nint.Zero;
        nint rightBrush = nint.Zero;
        try
        {
            float scale = size / 48f;
            _ = GdipTranslateWorldTransform(graphics, x, y, MatrixOrderPrepend);
            _ = GdipScaleWorldTransform(graphics, scale, scale, MatrixOrderPrepend);

            FillRoundedRect(graphics, 0f, 0f, 48f, 48f, 12f, accentArgb);

            if (GdipCreateSolidFill(MakeArgb(255, 255, 255, 255), out topBrush) == 0 && topBrush != nint.Zero)
            {
                _ = GdipFillPolygon(graphics, topBrush, in s_brandTopFacet[0], s_brandTopFacet.Length, FillModeAlternate);
            }

            if (GdipCreateSolidFill(MakeArgb(184, 255, 255, 255), out leftBrush) == 0 && leftBrush != nint.Zero)
            {
                _ = GdipFillPolygon(graphics, leftBrush, in s_brandLeftFacet[0], s_brandLeftFacet.Length, FillModeAlternate);
            }

            if (GdipCreateSolidFill(MakeArgb(122, 255, 255, 255), out rightBrush) == 0 && rightBrush != nint.Zero)
            {
                _ = GdipFillPolygon(graphics, rightBrush, in s_brandRightFacet[0], s_brandRightFacet.Length, FillModeAlternate);
            }
        }
        finally
        {
            if (rightBrush != nint.Zero)
            {
                _ = GdipDeleteBrush(rightBrush);
            }

            if (leftBrush != nint.Zero)
            {
                _ = GdipDeleteBrush(leftBrush);
            }

            if (topBrush != nint.Zero)
            {
                _ = GdipDeleteBrush(topBrush);
            }

            _ = GdipRestoreGraphics(graphics, state);
        }
    }

    public static void DrawIcon(
        nint graphics,
        TrayVectorIcon icon,
        float x,
        float y,
        float size,
        uint strokeArgb,
        float strokeThickness = 1.65f)
    {
        if (graphics == nint.Zero || size <= 0f || (strokeArgb >> 24) == 0)
        {
            return;
        }

        if (GdipSaveGraphics(graphics, out uint state) != 0)
        {
            return;
        }

        nint pen = nint.Zero;
        try
        {
            float scale = size / 24f;
            _ = GdipTranslateWorldTransform(graphics, x, y, MatrixOrderPrepend);
            _ = GdipScaleWorldTransform(graphics, scale, scale, MatrixOrderPrepend);

            if (GdipCreatePen1(strokeArgb, strokeThickness, UnitWorld, out pen) != 0 || pen == nint.Zero)
            {
                return;
            }

            _ = GdipSetPenStartCap(pen, LineCapRound);
            _ = GdipSetPenEndCap(pen, LineCapRound);
            _ = GdipSetPenLineJoin(pen, LineJoinRound);

            IconSpec spec = GetIconSpec(icon);

            for (int i = 0; i < spec.Rects.Length; i++)
            {
                RoundedRectSpec r = spec.Rects[i];
                nint rectPath = CreateRoundedRectPath(r.X, r.Y, r.W, r.H, r.R);
                if (rectPath != nint.Zero)
                {
                    try
                    {
                        _ = GdipDrawPath(graphics, pen, rectPath);
                    }
                    finally
                    {
                        _ = GdipDeletePath(rectPath);
                    }
                }
            }

            for (int i = 0; i < spec.Circles.Length; i++)
            {
                CircleSpec c = spec.Circles[i];
                _ = GdipDrawEllipse(graphics, pen, c.Cx - c.R, c.Cy - c.R, c.R * 2f, c.R * 2f);
            }

            for (int i = 0; i < spec.Paths.Length; i++)
            {
                nint gpPath = ParseSvgPathToGdipPath(spec.Paths[i]);
                if (gpPath != nint.Zero)
                {
                    try
                    {
                        _ = GdipDrawPath(graphics, pen, gpPath);
                    }
                    finally
                    {
                        _ = GdipDeletePath(gpPath);
                    }
                }
            }
        }
        finally
        {
            if (pen != nint.Zero)
            {
                _ = GdipDeletePen(pen);
            }

            _ = GdipRestoreGraphics(graphics, state);
        }
    }

    internal static bool VerifyAllIconsCompile()
    {
        if (!EnsureInitialized())
        {
            return false;
        }

        TrayVectorIcon[] values = Enum.GetValues<TrayVectorIcon>();
        for (int i = 0; i < values.Length; i++)
        {
            IconSpec spec = GetIconSpec(values[i]);
            if (spec.Paths.Length == 0 && spec.Circles.Length == 0 && spec.Rects.Length == 0)
            {
                return false;
            }

            for (int j = 0; j < spec.Paths.Length; j++)
            {
                nint path = ParseSvgPathToGdipPath(spec.Paths[j]);
                if (path == nint.Zero)
                {
                    return false;
                }

                _ = GdipDeletePath(path);
            }
        }

        return true;
    }

    private static IconSpec GetIconSpec(TrayVectorIcon icon)
    {
        // Canonical Lucide 1.x outline paths matching SvgIcon.cs and docs/assets/icons/*.svg.
        return icon switch
        {
            TrayVectorIcon.AppWindow => new(
                ["M14 4V8", "M18 4V8", "M2 8H22"],
                [],
                [new(2f, 4f, 20f, 16f, 2f)]),

            TrayVectorIcon.Moon => new(
                ["M20.5 13A8.5 8.5 0 1 1 11 3.5A6.8 6.8 0 0 0 20.5 13Z"],
                [],
                []),

            TrayVectorIcon.Refresh => new(
                [
                    "M3 12A9 9 0 0 1 12 3A9.75 9.75 0 0 1 18.74 5.74L21 8",
                    "M21 3V8H16",
                    "M21 12A9 9 0 0 1 12 21A9.75 9.75 0 0 1 5.26 18.26L3 16",
                    "M8 16H3V21",
                ],
                [],
                []),

            TrayVectorIcon.Stop => new(
                [],
                [],
                [new(6f, 6f, 12f, 12f, 1.5f)]),

            TrayVectorIcon.Power => new(
                [
                    "M12 2V12",
                    "M18.4 6.6A9 9 0 1 1 5.63 6.64",
                ],
                [],
                []),

            TrayVectorIcon.Hourglass => new(
                [
                    "M5 22H19",
                    "M5 2H19",
                    "M17 22V17.828A2 2 0 0 0 16.414 16.414L12 12L7.586 16.414A2 2 0 0 0 7 17.828V22",
                    "M7 2V6.172A2 2 0 0 0 7.586 7.586L12 12L16.414 7.586A2 2 0 0 0 17 6.172V2",
                ],
                [],
                []),

            TrayVectorIcon.Unplug => new(
                [
                    "M19 5L22 2",
                    "M2 22L5 19",
                    "M6.3 20.3A2.4 2.4 0 0 0 9.7 20.3L12 18L6 12L3.7 14.3A2.4 2.4 0 0 0 3.7 17.7Z",
                    "M7.5 13.5L10 11",
                    "M10.5 16.5L13 14",
                    "M12 6L18 12L20.3 9.7A2.4 2.4 0 0 0 20.3 6.3L17.7 3.7A2.4 2.4 0 0 0 14.3 3.7Z",
                ],
                [],
                []),

            TrayVectorIcon.Globe => new(
                [
                    "M2 12H22",
                    "M12 2A15.3 15.3 0 0 1 16 12A15.3 15.3 0 0 1 12 22A15.3 15.3 0 0 1 8 12A15.3 15.3 0 0 1 12 2Z",
                ],
                [new(12f, 12f, 10f)],
                []),

            TrayVectorIcon.Ban => new(
                ["M4.9 4.9L19.1 19.1"],
                [new(12f, 12f, 10f)],
                []),

            TrayVectorIcon.Shield => new(
                ["M12 22C12 22 20 18 20 12V5L12 2L4 5V12C4 18 12 22 12 22Z"],
                [],
                []),

            TrayVectorIcon.Network => new(
                [
                    "M5 16V12A1 1 0 0 1 6 11H18A1 1 0 0 1 19 12V16",
                    "M12 8V11",
                ],
                [],
                [
                    new(9f, 2f, 6f, 6f, 1f),
                    new(2f, 16f, 6f, 6f, 1f),
                    new(16f, 16f, 6f, 6f, 1f),
                ]),

            TrayVectorIcon.ExternalLink => new(
                [
                    "M15 3H21V9",
                    "M10 14L21 3",
                    "M18 13V19A2 2 0 0 1 16 21H5A2 2 0 0 1 3 19V8A2 2 0 0 1 5 6H11",
                ],
                [],
                []),

            TrayVectorIcon.Plus => new(
                ["M12 5V19", "M5 12H19"],
                [],
                []),

            TrayVectorIcon.Box => new(
                [
                    "M21 8A2 2 0 0 0 20 6.27L13 2.27A2 2 0 0 0 11 2.27L4 6.27A2 2 0 0 0 3 8V16A2 2 0 0 0 4 17.73L11 21.73A2 2 0 0 0 13 21.73L20 17.73A2 2 0 0 0 21 16Z",
                    "M3.3 7L12 12L20.7 7",
                    "M12 22V12",
                ],
                [],
                []),

            TrayVectorIcon.CircleArrowUp => new(
                ["M16 12L12 8L8 12", "M12 16V8"],
                [new(12f, 12f, 10f)],
                []),

            TrayVectorIcon.ChevronRight => new(
                ["M9 18L15 12L9 6"],
                [],
                []),

            _ => new([], [], []),
        };
    }

    private static nint CreateRoundedRectPath(float x, float y, float width, float height, float radius)
    {
        if (GdipCreatePath(FillModeAlternate, out nint path) != 0 || path == nint.Zero)
        {
            return nint.Zero;
        }

        float clampedRadius = Math.Min(radius, Math.Min(width, height) * 0.5f);
        if (clampedRadius <= 0.1f)
        {
            _ = GdipAddPathLine(path, x, y, x + width, y);
            _ = GdipAddPathLine(path, x + width, y, x + width, y + height);
            _ = GdipAddPathLine(path, x + width, y + height, x, y + height);
            _ = GdipClosePathFigure(path);
            return path;
        }

        float diameter = clampedRadius * 2f;
        float right = x + width - diameter;
        float bottom = y + height - diameter;

        _ = GdipAddPathArc(path, x, y, diameter, diameter, 180f, 90f);
        _ = GdipAddPathArc(path, right, y, diameter, diameter, 270f, 90f);
        _ = GdipAddPathArc(path, right, bottom, diameter, diameter, 0f, 90f);
        _ = GdipAddPathArc(path, x, bottom, diameter, diameter, 90f, 90f);
        _ = GdipClosePathFigure(path);
        return path;
    }

    private static nint ParseSvgPathToGdipPath(string data)
    {
        if (GdipCreatePath(FillModeAlternate, out nint path) != 0 || path == nint.Zero)
        {
            return nint.Zero;
        }

        ReadOnlySpan<char> span = data.AsSpan();
        int index = 0;
        char command = '\0';
        double curX = 0.0;
        double curY = 0.0;
        double startX = 0.0;
        double startY = 0.0;

        while (index < span.Length)
        {
            SkipSeparators(span, ref index);
            if (index >= span.Length)
            {
                break;
            }

            char ch = span[index];
            if (char.IsAsciiLetter(ch))
            {
                command = ch;
                index++;
            }
            else if (command == '\0')
            {
                break;
            }

            switch (command)
            {
                case 'M':
                case 'm':
                {
                    if (!TryReadNumber(span, ref index, out double x)
                        || !TryReadNumber(span, ref index, out double y))
                    {
                        index = span.Length;
                        break;
                    }

                    if (command == 'm')
                    {
                        x += curX;
                        y += curY;
                    }

                    _ = GdipStartPathFigure(path);
                    curX = x;
                    curY = y;
                    startX = x;
                    startY = y;
                    command = command == 'M' ? 'L' : 'l';
                    break;
                }

                case 'L':
                case 'l':
                {
                    if (!TryReadNumber(span, ref index, out double x)
                        || !TryReadNumber(span, ref index, out double y))
                    {
                        index = span.Length;
                        break;
                    }

                    if (command == 'l')
                    {
                        x += curX;
                        y += curY;
                    }

                    _ = GdipAddPathLine(path, (float)curX, (float)curY, (float)x, (float)y);
                    curX = x;
                    curY = y;
                    break;
                }

                case 'H':
                case 'h':
                {
                    if (!TryReadNumber(span, ref index, out double x))
                    {
                        index = span.Length;
                        break;
                    }

                    if (command == 'h')
                    {
                        x += curX;
                    }

                    _ = GdipAddPathLine(path, (float)curX, (float)curY, (float)x, (float)curY);
                    curX = x;
                    break;
                }

                case 'V':
                case 'v':
                {
                    if (!TryReadNumber(span, ref index, out double y))
                    {
                        index = span.Length;
                        break;
                    }

                    if (command == 'v')
                    {
                        y += curY;
                    }

                    _ = GdipAddPathLine(path, (float)curX, (float)curY, (float)curX, (float)y);
                    curY = y;
                    break;
                }

                case 'C':
                case 'c':
                {
                    if (!TryReadNumber(span, ref index, out double x1)
                        || !TryReadNumber(span, ref index, out double y1)
                        || !TryReadNumber(span, ref index, out double x2)
                        || !TryReadNumber(span, ref index, out double y2)
                        || !TryReadNumber(span, ref index, out double x)
                        || !TryReadNumber(span, ref index, out double y))
                    {
                        index = span.Length;
                        break;
                    }

                    if (command == 'c')
                    {
                        x1 += curX;
                        y1 += curY;
                        x2 += curX;
                        y2 += curY;
                        x += curX;
                        y += curY;
                    }

                    _ = GdipAddPathBezier(
                        path,
                        (float)curX,
                        (float)curY,
                        (float)x1,
                        (float)y1,
                        (float)x2,
                        (float)y2,
                        (float)x,
                        (float)y);
                    curX = x;
                    curY = y;
                    break;
                }

                case 'A':
                case 'a':
                {
                    if (!TryReadNumber(span, ref index, out double rx)
                        || !TryReadNumber(span, ref index, out double ry)
                        || !TryReadNumber(span, ref index, out _)
                        || !TryReadArcFlag(span, ref index, out bool largeArc)
                        || !TryReadArcFlag(span, ref index, out bool sweep)
                        || !TryReadNumber(span, ref index, out double x)
                        || !TryReadNumber(span, ref index, out double y))
                    {
                        index = span.Length;
                        break;
                    }

                    if (command == 'a')
                    {
                        x += curX;
                        y += curY;
                    }

                    AddSvgArcToGdipPath(path, curX, curY, x, y, rx, ry, largeArc, sweep);
                    curX = x;
                    curY = y;
                    break;
                }

                case 'Z':
                case 'z':
                {
                    _ = GdipClosePathFigure(path);
                    curX = startX;
                    curY = startY;
                    command = '\0';
                    break;
                }

                default:
                    index = span.Length;
                    break;
            }
        }

        return path;
    }

    private static void AddSvgArcToGdipPath(
        nint path,
        double x1,
        double y1,
        double x2,
        double y2,
        double rx,
        double ry,
        bool largeArc,
        bool sweep)
    {
        if (Math.Abs(x1 - x2) < 1e-6 && Math.Abs(y1 - y2) < 1e-6)
        {
            return;
        }

        rx = Math.Abs(rx);
        ry = Math.Abs(ry);
        if (rx < 1e-6 || ry < 1e-6)
        {
            _ = GdipAddPathLine(path, (float)x1, (float)y1, (float)x2, (float)y2);
            return;
        }

        // W3C SVG 1.1 Appendix F.6.5 endpoint-to-center parameterization (zero rotation).
        double dx = (x1 - x2) * 0.5;
        double dy = (y1 - y2) * 0.5;
        double lambda = ((dx * dx) / (rx * rx)) + ((dy * dy) / (ry * ry));
        if (lambda > 1.0)
        {
            double root = Math.Sqrt(lambda);
            rx *= root;
            ry *= root;
        }

        double rx2 = rx * rx;
        double ry2 = ry * ry;
        double dx2 = dx * dx;
        double dy2 = dy * dy;
        double denom = (rx2 * dy2) + (ry2 * dx2);
        if (denom < 1e-12)
        {
            _ = GdipAddPathLine(path, (float)x1, (float)y1, (float)x2, (float)y2);
            return;
        }

        double num = Math.Max(0.0, (rx2 * ry2) - (rx2 * dy2) - (ry2 * dx2));
        double coef = Math.Sqrt(num / denom);
        if (largeArc == sweep)
        {
            coef = -coef;
        }

        double cxPrime = coef * ((rx * dy) / ry);
        double cyPrime = coef * -((ry * dx) / rx);
        double cx = cxPrime + ((x1 + x2) * 0.5);
        double cy = cyPrime + ((y1 + y2) * 0.5);

        double ux = (dx - cxPrime) / rx;
        double uy = (dy - cyPrime) / ry;
        double vx = (-dx - cxPrime) / rx;
        double vy = (-dy - cyPrime) / ry;

        double startAngle = ComputeVectorAngle(1.0, 0.0, ux, uy);
        double deltaAngle = ComputeVectorAngle(ux, uy, vx, vy);
        if (!sweep && deltaAngle > 0.0)
        {
            deltaAngle -= 2.0 * Math.PI;
        }
        else if (sweep && deltaAngle < 0.0)
        {
            deltaAngle += 2.0 * Math.PI;
        }

        float startDeg = (float)(startAngle * (180.0 / Math.PI));
        float sweepDeg = (float)(deltaAngle * (180.0 / Math.PI));
        _ = GdipAddPathArc(
            path,
            (float)(cx - rx),
            (float)(cy - ry),
            (float)(rx * 2.0),
            (float)(ry * 2.0),
            startDeg,
            sweepDeg);
    }

    private static double ComputeVectorAngle(double ux, double uy, double vx, double vy)
    {
        double dot = (ux * vx) + (uy * vy);
        double len = Math.Sqrt(((ux * ux) + (uy * uy)) * ((vx * vx) + (vy * vy)));
        double ratio = len > 1e-12 ? Math.Clamp(dot / len, -1.0, 1.0) : 1.0;
        double angle = Math.Acos(ratio);
        return ((ux * vy) - (uy * vx)) < 0.0 ? -angle : angle;
    }

    private static void SkipSeparators(ReadOnlySpan<char> span, ref int index)
    {
        while (index < span.Length && (char.IsWhiteSpace(span[index]) || span[index] == ','))
        {
            index++;
        }
    }

    private static bool TryReadArcFlag(ReadOnlySpan<char> span, ref int index, out bool flag)
    {
        SkipSeparators(span, ref index);
        if (index < span.Length && (span[index] == '0' || span[index] == '1'))
        {
            flag = span[index] == '1';
            index++;
            return true;
        }

        flag = false;
        return false;
    }

    private static bool TryReadNumber(ReadOnlySpan<char> span, ref int index, out double value)
    {
        SkipSeparators(span, ref index);
        int start = index;
        if (index < span.Length && (span[index] == '+' || span[index] == '-'))
        {
            index++;
        }

        bool hasDigits = false;
        while (index < span.Length && char.IsAsciiDigit(span[index]))
        {
            hasDigits = true;
            index++;
        }

        if (index < span.Length && span[index] == '.')
        {
            index++;
            while (index < span.Length && char.IsAsciiDigit(span[index]))
            {
                hasDigits = true;
                index++;
            }
        }

        if (hasDigits && index < span.Length && (span[index] == 'e' || span[index] == 'E'))
        {
            int expPos = index;
            index++;
            if (index < span.Length && (span[index] == '+' || span[index] == '-'))
            {
                index++;
            }

            int expDigitsStart = index;
            while (index < span.Length && char.IsAsciiDigit(span[index]))
            {
                index++;
            }

            if (index == expDigitsStart)
            {
                index = expPos;
            }
        }

        if (!hasDigits)
        {
            value = 0.0;
            return false;
        }

        return double.TryParse(
            span[start..index],
            NumberStyles.Float,
            CultureInfo.InvariantCulture,
            out value);
    }

    private readonly record struct CircleSpec(float Cx, float Cy, float R);

    private readonly record struct RoundedRectSpec(float X, float Y, float W, float H, float R);

    private readonly record struct IconSpec(string[] Paths, CircleSpec[] Circles, RoundedRectSpec[] Rects);

    [StructLayout(LayoutKind.Sequential)]
    private struct PointF
    {
        public float X;
        public float Y;

        public PointF(float x, float y)
        {
            X = x;
            Y = y;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct GdiplusStartupInput
    {
        public uint GdiplusVersion;
        public nint DebugEventCallback;
        public int SuppressBackgroundThread;
        public int SuppressExternalCodecs;
    }

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdiplusStartup(out nuint token, in GdiplusStartupInput input, nint output);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipCreateFromHDC(nint hdc, out nint graphics);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipDeleteGraphics(nint graphics);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipSetSmoothingMode(nint graphics, int smoothingMode);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipSetPixelOffsetMode(nint graphics, int pixelOffsetMode);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipSaveGraphics(nint graphics, out uint state);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipRestoreGraphics(nint graphics, uint state);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipTranslateWorldTransform(nint graphics, float dx, float dy, int order);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipScaleWorldTransform(nint graphics, float sx, float sy, int order);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipCreateSolidFill(uint color, out nint brush);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipDeleteBrush(nint brush);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipCreatePen1(uint color, float width, int unit, out nint pen);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipSetPenStartCap(nint pen, int startCap);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipSetPenEndCap(nint pen, int endCap);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipSetPenLineJoin(nint pen, int lineJoin);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipDeletePen(nint pen);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipCreatePath(int brushMode, out nint path);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipDeletePath(nint path);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipStartPathFigure(nint path);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipClosePathFigure(nint path);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipAddPathLine(nint path, float x1, float y1, float x2, float y2);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipAddPathArc(
        nint path,
        float x,
        float y,
        float width,
        float height,
        float startAngle,
        float sweepAngle);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipAddPathBezier(
        nint path,
        float x1,
        float y1,
        float x2,
        float y2,
        float x3,
        float y3,
        float x4,
        float y4);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipDrawPath(nint graphics, nint pen, nint path);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipFillPath(nint graphics, nint brush, nint path);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipFillEllipse(nint graphics, nint brush, float x, float y, float width, float height);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipDrawEllipse(nint graphics, nint pen, float x, float y, float width, float height);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipDrawArc(
        nint graphics,
        nint pen,
        float x,
        float y,
        float width,
        float height,
        float startAngle,
        float sweepAngle);

    [LibraryImport("gdiplus.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GdipFillPolygon(
        nint graphics,
        nint brush,
        in PointF points,
        int count,
        int fillMode);
}
