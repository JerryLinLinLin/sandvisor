using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;

namespace Sandvisor.UI.Controls;

public enum IconKind
{
    SidebarToggle,
    Home,
    Box,
    Layers,
    Settings,
    Moon,
    Sun,
    Minimize,
    Maximize,
    Close,
    Upload,
    File,
    Folder,
    Clipboard,
    FilePlus,
    Refresh,
    Plus,
    Play,
    Stop,
    Clock,
    Archive,
    Trash,
    Restore,
    Wrench,
    Lock,
    Info,
    Shield,
    Ban,
    Globe,
    ChevronDown,
    Disc,
    Activity,
    Copy,
    Check,
    Edit,
    Zap,
    Search,
    Download,
    ChevronLeft,
    ChevronRight,
    Hourglass,
    Filter,
    Network,
    ChevronsDownUp,
    ChevronsUpDown,
    Sliders,
    AlertTriangle,
    Unplug,
    CircleArrowUp,
    ExternalLink,
    FolderPen,
    Code,
    FileText,
    Image,
    MessageSquare,
    Package,
    Monitor,
    Sparkles,
    RotateCcw,
    Cable,
    Eye,
    EyeOff,
    LayoutGrid,
    Film,
    Palette,
    Cloud,
    ArrowUp,
    ChevronsLeft,
    ChevronsRight,
    History,
    Move,
    Scan,
    Cpu,
    HardDrive,
    ArrowUpDown,
    Power,
}

/// <summary>
/// Zero-dependency outline vector icon control rendering Lucide/Tabler 24x24 paths
/// at a uniform 1.65px stroke weight using inherited <see cref="TextElement.ForegroundProperty"/>.
/// </summary>
public sealed class SvgIcon : Control
{
    public static readonly StyledProperty<IconKind> KindProperty =
        AvaloniaProperty.Register<SvgIcon, IconKind>(nameof(Kind), IconKind.Info);

    public static readonly StyledProperty<double> IconSizeProperty =
        AvaloniaProperty.Register<SvgIcon, double>(nameof(IconSize), 16.0);

    public static readonly StyledProperty<double> StrokeThicknessProperty =
        AvaloniaProperty.Register<SvgIcon, double>(nameof(StrokeThickness), 1.65);

    public static readonly StyledProperty<IBrush?> ForegroundProperty =
        TextElement.ForegroundProperty.AddOwner<SvgIcon>();

    private static readonly ConcurrentDictionary<IconKind, CompiledIcon> s_cache = new();
    private static readonly ConditionalWeakTable<IBrush, CachedPenBucket> s_penCache = new();

    private sealed class CachedPenBucket
    {
        public double LastThickness;
        public Pen? LastPen;
        public Dictionary<double, Pen>? Extra;
    }

    static SvgIcon()
    {
        AffectsRender<SvgIcon>(KindProperty, StrokeThicknessProperty, ForegroundProperty);
        AffectsMeasure<SvgIcon>(IconSizeProperty);
    }

    public SvgIcon()
    {
        IsHitTestVisible = false;
    }

    public IconKind Kind
    {
        get => GetValue(KindProperty);
        set => SetValue(KindProperty, value);
    }

    public double IconSize
    {
        get => GetValue(IconSizeProperty);
        set => SetValue(IconSizeProperty, value);
    }

    public double StrokeThickness
    {
        get => GetValue(StrokeThicknessProperty);
        set => SetValue(StrokeThicknessProperty, value);
    }

    public IBrush? Foreground
    {
        get => GetValue(ForegroundProperty);
        set => SetValue(ForegroundProperty, value);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        double size = double.IsNaN(Width) ? IconSize : Width;
        double height = double.IsNaN(Height) ? IconSize : Height;
        return new Size(size, height);
    }

    public override void Render(DrawingContext context)
    {
        base.Render(context);
        RenderIcon(context, Kind, new Rect(Bounds.Size), Foreground ?? Brushes.Gray, StrokeThickness);
    }

    /// <summary>
    /// Renders a compiled Lucide/Tabler outline icon directly into a <see cref="DrawingContext"/>
    /// without instantiating an <see cref="SvgIcon"/> visual tree node.
    /// </summary>
    public static void RenderIcon(
        DrawingContext context,
        IconKind kind,
        Rect bounds,
        IBrush foreground,
        double strokeThickness = 1.65)
    {
        double size = Math.Min(bounds.Width, bounds.Height);
        if (size <= 0)
        {
            return;
        }

        Pen pen = GetOrCreatePen(foreground, strokeThickness);
        CompiledIcon icon = s_cache.GetOrAdd(kind, CompileIcon);

        double scale = size / 24.0;
        double offsetX = bounds.X + ((bounds.Width - size) / 2.0);
        double offsetY = bounds.Y + ((bounds.Height - size) / 2.0);

        Matrix transform = Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(offsetX, offsetY);
        using DrawingContext.PushedState state = context.PushTransform(transform);

        for (int i = 0; i < icon.Rects.Length; i++)
        {
            RoundedRectSpec r = icon.Rects[i];
            context.DrawRectangle(null, pen, new RoundedRect(new Rect(r.X, r.Y, r.W, r.H), r.R));
        }

        for (int i = 0; i < icon.Circles.Length; i++)
        {
            CircleSpec c = icon.Circles[i];
            context.DrawEllipse(null, pen, new Point(c.Cx, c.Cy), c.R, c.R);
        }

        for (int i = 0; i < icon.Paths.Length; i++)
        {
            context.DrawGeometry(null, pen, icon.Paths[i]);
        }
    }

    private static Pen GetOrCreatePen(IBrush foreground, double strokeThickness)
    {
        CachedPenBucket bucket = s_penCache.GetOrCreateValue(foreground);
        if (bucket.LastPen is not null && Math.Abs(bucket.LastThickness - strokeThickness) < 0.001)
        {
            return bucket.LastPen;
        }

        double rounded = Math.Round(strokeThickness, 3);
        if (bucket.Extra is not null && bucket.Extra.TryGetValue(rounded, out Pen? existing))
        {
            bucket.LastThickness = rounded;
            bucket.LastPen = existing;
            return existing;
        }

        var created = new Pen(foreground, rounded, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round);
        if (bucket.LastPen is not null)
        {
            bucket.Extra ??= new Dictionary<double, Pen>(4);
            bucket.Extra[bucket.LastThickness] = bucket.LastPen;
            bucket.Extra[rounded] = created;
        }

        bucket.LastThickness = rounded;
        bucket.LastPen = created;
        return created;
    }

    private static CompiledIcon CompileIcon(IconKind kind)
    {
        IconDefinition def = GetDefinition(kind);
        var geometries = new Geometry[def.Paths.Length];
        for (int i = 0; i < def.Paths.Length; i++)
        {
            geometries[i] = StreamGeometry.Parse(def.Paths[i]);
        }

        return new CompiledIcon(geometries, def.Circles, def.Rects);
    }

    private static IconDefinition GetDefinition(IconKind kind)
    {
        return kind switch
        {
            IconKind.SidebarToggle => new(
                ["M9 4V20"],
                [],
                [new(3, 4, 18, 16, 2)]),

            IconKind.Home => new(
                [
                    "M15 21V13A1 1 0 0 0 14 12H10A1 1 0 0 0 9 13V21",
                    "M3 10A2 2 0 0 1 3.709 8.472L10.709 2.473A2 2 0 0 1 13.291 2.473L20.291 8.472A2 2 0 0 1 21 10V19A2 2 0 0 1 19 21H5A2 2 0 0 1 3 19Z",
                ],
                [],
                []),

            IconKind.Box => new(
                [
                    "M21 8A2 2 0 0 0 20 6.27L13 2.27A2 2 0 0 0 11 2.27L4 6.27A2 2 0 0 0 3 8V16A2 2 0 0 0 4 17.73L11 21.73A2 2 0 0 0 13 21.73L20 17.73A2 2 0 0 0 21 16Z",
                    "M3.3 7L12 12L20.7 7",
                    "M12 22V12",
                ],
                [],
                []),

            IconKind.Layers => new(
                [
                    "M12.83 2.18A2 2 0 0 0 11.17 2.18L2.6 6.08A1 1 0 0 0 2.6 7.91L11.18 11.82A2 2 0 0 0 12.84 11.82L21.42 7.92A1 1 0 0 0 21.42 6.09Z",
                    "M22 17.65L12.83 21.81A2 2 0 0 1 11.17 21.81L2 17.65",
                    "M22 12.65L12.83 16.81A2 2 0 0 1 11.17 16.81L2 12.65",
                ],
                [],
                []),

            IconKind.Settings => new(
                [
                    "M12.22 2H11.78A2 2 0 0 0 9.78 4V4.18A2 2 0 0 1 8.78 5.91L8.35 6.16A2 2 0 0 1 6.35 6.16L6.2 6.08A2 2 0 0 0 3.47 6.81L3.25 7.19A2 2 0 0 0 3.98 9.92L4.13 10.02A2 2 0 0 1 5.13 11.74V12.25A2 2 0 0 1 4.13 13.99L3.98 14.08A2 2 0 0 0 3.25 16.81L3.47 17.19A2 2 0 0 0 6.2 17.92L6.35 17.84A2 2 0 0 1 8.35 17.84L8.78 18.09A2 2 0 0 1 9.78 19.82V20A2 2 0 0 0 11.78 22H12.22A2 2 0 0 0 14.22 20V19.82A2 2 0 0 1 15.22 18.09L15.65 17.84A2 2 0 0 1 17.65 17.84L17.8 17.92A2 2 0 0 0 20.53 17.19L20.75 16.8A2 2 0 0 0 20.02 14.07L19.87 13.99A2 2 0 0 1 18.87 12.25V11.75A2 2 0 0 1 19.87 10.01L20.02 9.92A2 2 0 0 0 20.75 7.19L20.53 6.81A2 2 0 0 0 17.8 6.08L17.65 6.16A2 2 0 0 1 15.65 6.16L15.22 5.91A2 2 0 0 1 14.22 4.18V4A2 2 0 0 0 12.22 2Z",
                ],
                [new(12, 12, 3)],
                []),

            IconKind.Moon => new(
                ["M20.5 13A8.5 8.5 0 1 1 11 3.5A6.8 6.8 0 0 0 20.5 13Z"],
                [],
                []),

            IconKind.Sun => new(
                [
                    "M12 2V4",
                    "M12 20V22",
                    "M4.93 4.93L6.34 6.34",
                    "M17.66 17.66L19.07 19.07",
                    "M2 12H4",
                    "M20 12H22",
                    "M6.34 17.66L4.93 19.07",
                    "M19.07 4.93L17.66 6.34",
                ],
                [new(12, 12, 4)],
                []),

            IconKind.Minimize => new(["M6 12H18"], [], []),

            IconKind.Maximize => new([], [], [new(5, 5, 14, 14, 1.5)]),

            IconKind.Close => new(["M18 6L6 18", "M6 6L18 18"], [], []),

            IconKind.Upload => new(
                [
                    "M21 15V19A2 2 0 0 1 19 21H5A2 2 0 0 1 3 19V15",
                    "M17 8L12 3L7 8",
                    "M12 3V15",
                ],
                [],
                []),

            IconKind.File => new(
                [
                    "M15 2H6A2 2 0 0 0 4 4V20A2 2 0 0 0 6 22H18A2 2 0 0 0 20 20V7Z",
                    "M14 2V6A2 2 0 0 0 16 8H20",
                ],
                [],
                []),

            IconKind.Folder => new(
                ["M20 20A2 2 0 0 0 22 18V8A2 2 0 0 0 20 6H12.1A2 2 0 0 1 10.41 5.1L9.6 3.9A2 2 0 0 0 7.93 3H4A2 2 0 0 0 2 5V18A2 2 0 0 0 4 20Z"],
                [],
                []),

            IconKind.Clipboard => new(
                ["M16 4H18A2 2 0 0 1 20 6V20A2 2 0 0 1 18 22H6A2 2 0 0 1 4 20V6A2 2 0 0 1 6 4H8"],
                [],
                [new(8, 2, 8, 4, 1)]),

            IconKind.FilePlus => new(
                [
                    "M15 2H6A2 2 0 0 0 4 4V20A2 2 0 0 0 6 22H18A2 2 0 0 0 20 20V7Z",
                    "M14 2V6A2 2 0 0 0 16 8H20",
                    "M9 15H15",
                    "M12 12V18",
                ],
                [],
                []),

            IconKind.Refresh => new(
                [
                    "M21 12A9 9 0 1 1 12 3C14.52 3 16.93 4 18.74 5.74L21 8",
                    "M21 3V8H16",
                ],
                [],
                []),

            IconKind.Plus => new(["M12 5V19", "M5 12H19"], [], []),

            IconKind.Play => new(["M6 4L20 12L6 20Z"], [], []),

            IconKind.Stop => new([], [], [new(6, 6, 12, 12, 1.5)]),

            IconKind.Clock => new(["M12 7V12L15 15"], [new(12, 12, 9)], []),

            IconKind.Archive => new(
                ["M21 8V21H3V8", "M1 3H23V8H1Z", "M10 12H14"],
                [],
                []),

            IconKind.Trash => new(
                [
                    "M3 6H21",
                    "M19 6V20C19 21 18 22 17 22H7C6 22 5 21 5 20V6",
                    "M8 6V4C8 3 9 2 10 2H14C15 2 16 3 16 4V6",
                ],
                [],
                []),

            IconKind.Restore => new(
                [
                    "M3 12A9 9 0 1 0 12 3A9.75 9.75 0 0 0 5.26 5.74L3 8",
                    "M3 3V8H8",
                ],
                [],
                []),

            IconKind.Wrench => new(
                ["M14.7 6.3A1 1 0 0 0 14.7 7.7L16.3 9.3A1 1 0 0 0 17.7 9.3L21.47 5.53A6 6 0 0 1 13.53 13.47L6.62 20.38A2.12 2.12 0 0 1 3.62 17.38L10.53 10.47A6 6 0 0 1 18.47 2.53L14.71 6.29Z"],
                [],
                []),

            IconKind.Lock => new(
                ["M7 11V7A5 5 0 0 1 17 7V11"],
                [],
                [new(3, 11, 18, 11, 2)]),

            IconKind.Info => new(
                ["M12 16V12", "M12 8H12.01"],
                [new(12, 12, 10)],
                []),

            IconKind.Shield => new(
                ["M12 22C12 22 20 18 20 12V5L12 2L4 5V12C4 18 12 22 12 22Z"],
                [],
                []),

            IconKind.Ban => new(
                ["M4.9 4.9L19.1 19.1"],
                [new(12, 12, 10)],
                []),

            IconKind.Globe => new(
                [
                    "M2 12H22",
                    "M12 2A15.3 15.3 0 0 1 16 12A15.3 15.3 0 0 1 12 22A15.3 15.3 0 0 1 8 12A15.3 15.3 0 0 1 12 2Z",
                ],
                [new(12, 12, 10)],
                []),

            IconKind.ChevronDown => new(["M6 9L12 15L18 9"], [], []),

            IconKind.Disc => new([], [new(12, 12, 10), new(12, 12, 3)], []),

            IconKind.Activity => new(["M22 12H18L15 21L9 3L6 12H2"], [], []),

            IconKind.Copy => new(
                ["M5 15H4A2 2 0 0 1 2 13V4A2 2 0 0 1 4 2H13A2 2 0 0 1 15 4V5"],
                [],
                [new(9, 9, 13, 13, 2)]),

            IconKind.Check => new(["M20 6L9 17L4 12"], [], []),

            IconKind.Edit => new(
                [
                    "M12 20h9",
                    "M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4Z",
                ],
                [],
                []),

            IconKind.Zap => new(["M13 2L3 14h9l-1 8 10-12h-9l1-8Z"], [], []),

            IconKind.Search => new(
                [
                    "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16z",
                    "M21 21l-4.35-4.35",
                ],
                [],
                []),

            IconKind.Download => new(
                [
                    "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4",
                    "M7 10l5 5 5-5",
                    "M12 15V3",
                ],
                [],
                []),

            IconKind.ChevronLeft => new(["M15 18L9 12L15 6"], [], []),

            IconKind.ChevronRight => new(["M9 18L15 12L9 6"], [], []),

            IconKind.Hourglass => new(
                [
                    "M5 22H19",
                    "M5 2H19",
                    "M17 22V17.828A2 2 0 0 0 16.414 16.414L12 12L7.586 16.414A2 2 0 0 0 7 17.828V22",
                    "M7 2V6.172A2 2 0 0 0 7.586 7.586L12 12L16.414 7.586A2 2 0 0 0 17 6.172V2",
                ],
                [],
                []),

            IconKind.Filter => new(["M22 3H2L10 12.46V19L14 21V12.46Z"], [], []),

            IconKind.Network => new(
                [
                    "M5 16V12A1 1 0 0 1 6 11H18A1 1 0 0 1 19 12V16",
                    "M12 8V11",
                ],
                [],
                [
                    new(9, 2, 6, 6, 1),
                    new(2, 16, 6, 6, 1),
                    new(16, 16, 6, 6, 1),
                ]),

            IconKind.ChevronsDownUp => new(
                [
                    "M7 20L12 15L17 20",
                    "M7 4L12 9L17 4",
                ],
                [],
                []),

            IconKind.ChevronsUpDown => new(
                [
                    "M7 15L12 20L17 15",
                    "M7 9L12 4L17 9",
                ],
                [],
                []),

            IconKind.Sliders => new(
                [
                    "M10 5H3",
                    "M12 19H3",
                    "M14 3v4",
                    "M16 17v4",
                    "M21 12h-9",
                    "M21 19h-5",
                    "M21 5h-7",
                    "M8 10v4",
                    "M8 12H3",
                ],
                [],
                []),

            IconKind.AlertTriangle => new(
                [
                    "M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0Z",
                    "M12 9v4",
                    "M12 17h.01",
                ],
                [],
                []),

            IconKind.Unplug => new(
                [
                    "M19 5l3-3",
                    "M2 22l3-3",
                    "M6.3 20.3a2.4 2.4 0 0 0 3.4 0L12 18l-6-6-2.3 2.3a2.4 2.4 0 0 0 0 3.4Z",
                    "M7.5 13.5L10 11",
                    "M10.5 16.5L13 14",
                    "M12 6l6 6 2.3-2.3a2.4 2.4 0 0 0 0-3.4l-2.6-2.6a2.4 2.4 0 0 0-3.4 0Z",
                ],
                [],
                []),

            IconKind.CircleArrowUp => new(
                [
                    "M16 12L12 8L8 12",
                    "M12 16V8",
                ],
                [new(12, 12, 10)],
                []),

            IconKind.ExternalLink => new(
                [
                    "M15 3H21V9",
                    "M10 14L21 3",
                    "M18 13V19A2 2 0 0 1 16 21H5A2 2 0 0 1 3 19V8A2 2 0 0 1 5 6H11",
                ],
                [],
                []),

            IconKind.FolderPen => new(
                [
                    "M11.378 13.626a1 1 0 10-3.004-3.004l-5.01 5.012a2 2 0 00-.506.854l-.837 2.87a.5.5 0 00.62.62l2.87-.837a2 2 0 00.854-.506z",
                    "M2 11.5V5a2 2 0 012-2h3.9c.7 0 1.3.3 1.7.9l.8 1.2c.4.6 1 .9 1.7.9H20a2 2 0 012 2v10a2 2 0 01-2 2h-9.5",
                ],
                [],
                []),

            IconKind.Code => new(
                [
                    "M16 18L22 12L16 6",
                    "M8 6L2 12L8 18",
                ],
                [],
                []),

            IconKind.FileText => new(
                [
                    "M15 2H6A2 2 0 0 0 4 4V20A2 2 0 0 0 6 22H18A2 2 0 0 0 20 20V7Z",
                    "M14 2V6A2 2 0 0 0 16 8H20",
                    "M10 9H8",
                    "M16 13H8",
                    "M16 17H8",
                ],
                [],
                []),

            IconKind.Image => new(
                [
                    "M21 15L17.914 11.914A2 2 0 0 0 15.086 11.914L6 21",
                ],
                [new(9, 9, 2)],
                [new(3, 3, 18, 18, 2)]),

            IconKind.MessageSquare => new(
                [
                    "M21 15A2 2 0 0 1 19 17H7L3 21V5A2 2 0 0 1 5 3H19A2 2 0 0 1 21 5Z",
                ],
                [],
                []),

            IconKind.Package => new(
                [
                    "M11 21.73A2 2 0 0 0 13 21.73L20 17.73A2 2 0 0 0 21 16V8A2 2 0 0 0 20 6.27L13 2.27A2 2 0 0 0 11 2.27L4 6.27A2 2 0 0 0 3 8V16A2 2 0 0 0 4 17.73Z",
                    "M12 22V12",
                    "M3.29 7L12 12L20.71 7",
                    "M7.5 4.27L16.5 9.42",
                ],
                [],
                []),

            IconKind.Monitor => new(
                [
                    "M12 17V21",
                    "M8 21H16",
                ],
                [],
                [new(2, 3, 20, 14, 2)]),

            IconKind.Sparkles => new(
                [
                    "M12 3L13.9 8.1L19 10L13.9 11.9L12 17L10.1 11.9L5 10L10.1 8.1Z",
                    "M19 3V7",
                    "M17 5H21",
                    "M5 17V21",
                    "M3 19H7",
                ],
                [],
                []),

            IconKind.RotateCcw => new(
                [
                    "M3 12A9 9 0 1 0 6.2 5.1L3 8",
                    "M3 3V8H8",
                ],
                [],
                []),

            IconKind.Cable => new(
                [
                    "M17 19a1 1 0 0 1-1-1v-2a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v2a1 1 0 0 1-1 1z",
                    "M17 21v-2",
                    "M19 14V6.5a1 1 0 0 0-7 0v11a1 1 0 0 1-7 0V10",
                    "M21 21v-2",
                    "M3 5V3",
                    "M4 10a2 2 0 0 1-2-2V6a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2a2 2 0 0 1-2 2z",
                    "M7 5V3",
                ],
                [],
                []),

            IconKind.Eye => new(
                [
                    "M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0",
                ],
                [new(12, 12, 3)],
                []),

            IconKind.EyeOff => new(
                [
                    "M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49",
                    "M14.084 14.158a3 3 0 0 1-4.242-4.242",
                    "M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143",
                    "M2 2L22 22",
                ],
                [],
                []),

            IconKind.LayoutGrid => new(
                [],
                [],
                [
                    new(3, 3, 7, 7, 1),
                    new(14, 3, 7, 7, 1),
                    new(14, 14, 7, 7, 1),
                    new(3, 14, 7, 7, 1),
                ]),

            IconKind.Film => new(
                [
                    "M7 2V22",
                    "M17 2V22",
                    "M2 12H22",
                    "M2 7H7",
                    "M2 17H7",
                    "M17 17H22",
                    "M17 7H22",
                ],
                [],
                [new(2, 2, 20, 20, 2.18)]),

            IconKind.Palette => new(
                [
                    "M12 2C6.5 2 2 6.5 2 12S6.5 22 12 22C12.926 22 13.648 21.254 13.648 20.312C13.648 19.875 13.468 19.477 13.211 19.187C12.921 18.898 12.773 18.535 12.773 18.062A1.64 1.64 0 0 1 14.441 16.394H16.437C19.488 16.394 21.992 13.891 21.992 10.84C21.965 6.012 17.461 2 12 2Z",
                ],
                [
                    new(13.5, 6.5, 0.75),
                    new(17.5, 10.5, 0.75),
                    new(8.5, 7.5, 0.75),
                    new(6.5, 12.5, 0.75),
                ],
                []),

            IconKind.Cloud => new(
                [
                    "M17.5 19H9A7 7 0 1 1 15.71 10H17.5A4.5 4.5 0 1 1 17.5 19Z",
                ],
                [],
                []),

            IconKind.ArrowUp => new(
                [
                    "M5 12L12 5L19 12",
                    "M12 19V5",
                ],
                [],
                []),

            IconKind.ChevronsLeft => new(
                [
                    "M11 17L6 12L11 7",
                    "M18 17L13 12L18 7",
                ],
                [],
                []),

            IconKind.ChevronsRight => new(
                [
                    "M6 17L11 12L6 7",
                    "M13 17L18 12L13 7",
                ],
                [],
                []),

            IconKind.History => new(
                [
                    "M3 12A9 9 0 1 0 12 3A9.75 9.75 0 0 0 5.26 5.74L3 8",
                    "M3 3V8H8",
                    "M12 7V12L16 14",
                ],
                [],
                []),

            IconKind.Move => new(
                [
                    "M12 2V22",
                    "M2 12H22",
                    "M9 5L12 2L15 5",
                    "M9 19L12 22L15 19",
                    "M5 9L2 12L5 15",
                    "M19 9L22 12L19 15",
                ],
                [],
                []),

            IconKind.Scan => new(
                [
                    "M3 7V5A2 2 0 0 1 5 3H7",
                    "M17 3H19A2 2 0 0 1 21 5V7",
                    "M21 17V19A2 2 0 0 1 19 21H17",
                    "M7 21H5A2 2 0 0 1 3 19V17",
                ],
                [],
                []),

            IconKind.Cpu => new(
                [
                    "M15 2V4",
                    "M15 20V22",
                    "M2 15H4",
                    "M2 9H4",
                    "M20 15H22",
                    "M20 9H22",
                    "M9 2V4",
                    "M9 20V22",
                ],
                [],
                [new(4, 4, 16, 16, 2), new(9, 9, 6, 6, 1)]),

            IconKind.HardDrive => new(
                [
                    "M22 12H2",
                    "M5.45 5.11L2 12V18A2 2 0 0 0 4 20H20A2 2 0 0 0 22 18V12L18.55 5.11A2 2 0 0 0 16.76 4H7.24A2 2 0 0 0 5.45 5.11Z",
                    "M6 16H6.01",
                    "M10 16H10.01",
                ],
                [],
                []),

            IconKind.ArrowUpDown => new(
                [
                    "M21 16L17 20L13 16",
                    "M17 20V4",
                    "M3 8L7 4L11 8",
                    "M7 4V20",
                ],
                [],
                []),

            IconKind.Power => new(
                [
                    "M12 2v10",
                    "M18.4 6.6a9 9 0 1 1 -12.77 0.04",
                ],
                [],
                []),

            _ => new(["M12 16V12", "M12 8H12.01"], [new(12, 12, 10)], []),
        };
    }

    private readonly record struct CircleSpec(double Cx, double Cy, double R);

    private readonly record struct RoundedRectSpec(double X, double Y, double W, double H, double R);

    private readonly record struct IconDefinition(string[] Paths, CircleSpec[] Circles, RoundedRectSpec[] Rects);

    private sealed class CompiledIcon(Geometry[] paths, CircleSpec[] circles, RoundedRectSpec[] rects)
    {
        public Geometry[] Paths { get; } = paths;
        public CircleSpec[] Circles { get; } = circles;
        public RoundedRectSpec[] Rects { get; } = rects;
    }
}
