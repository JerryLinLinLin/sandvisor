using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli.Commands;

internal static class GuiCommand
{
    private const int DefaultActionTimeoutSeconds = 45;
    private const int DefaultWaitTimeoutSeconds = 15;
    private const int MaxScreenshotRawBytes = 8 * 1024 * 1024;

    private static readonly CliOptionSpec[] s_statusOptions =
    [
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_windowsOptions =
    [
        new("all"),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_windowOpOptions =
    [
        new("hwnd", ExpectsValue: true),
        new("x", ExpectsValue: true),
        new("y", ExpectsValue: true),
        new("width", ExpectsValue: true),
        new("height", ExpectsValue: true),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_launchOptions =
    [
        new("exe", ExpectsValue: true),
        new("file", ExpectsValue: true),
        new("args", ExpectsValue: true),
        new("workdir", ShortName: "w", ExpectsValue: true),
        new("elevated"),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_snapshotOptions =
    [
        new("hwnd", ExpectsValue: true),
        new("max-depth", ExpectsValue: true),
        new("max-nodes", ExpectsValue: true),
        new("screenshot", ExpectsValue: true),
        new("overwrite"),
        new("annotate"),
        new("window-union"),
        new("rect", ExpectsValue: true),
        new("max-width", ExpectsValue: true),
        new("format", ExpectsValue: true),
        new("quality", ExpectsValue: true),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_screenshotOptions =
    [
        new("output", ShortName: "o", ExpectsValue: true),
        new("overwrite"),
        new("hwnd", ExpectsValue: true),
        new("window-union"),
        new("rect", ExpectsValue: true),
        new("max-width", ExpectsValue: true),
        new("format", ExpectsValue: true),
        new("quality", ExpectsValue: true),
        new("annotate"),
        new("max-depth", ExpectsValue: true),
        new("max-nodes", ExpectsValue: true),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_clickOptions =
    [
        new("ref", ExpectsValue: true),
        new("snapshot-id", ExpectsValue: true),
        new("hwnd", ExpectsValue: true),
        new("x", ExpectsValue: true),
        new("y", ExpectsValue: true),
        new("button", ExpectsValue: true),
        new("double"),
        new("method", ExpectsValue: true),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_dragOptions =
    [
        new("hwnd", ExpectsValue: true),
        new("from-x", ExpectsValue: true),
        new("from-y", ExpectsValue: true),
        new("to-x", ExpectsValue: true),
        new("to-y", ExpectsValue: true),
        new("button", ExpectsValue: true),
        new("duration-ms", ExpectsValue: true),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_scrollOptions =
    [
        new("ref", ExpectsValue: true),
        new("snapshot-id", ExpectsValue: true),
        new("hwnd", ExpectsValue: true),
        new("x", ExpectsValue: true),
        new("y", ExpectsValue: true),
        new("delta", ExpectsValue: true),
        new("horizontal"),
        new("method", ExpectsValue: true),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_typeOptions =
    [
        new("ref", ExpectsValue: true),
        new("snapshot-id", ExpectsValue: true),
        new("hwnd", ExpectsValue: true),
        new("text", ExpectsValue: true),
        new("clear"),
        new("enter"),
        new("method", ExpectsValue: true),
        new("allow-clipboard-sync"),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_keyOptions =
    [
        new("hwnd", ExpectsValue: true),
        new("key", ExpectsValue: true),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_waitOptions =
    [
        new("hwnd", ExpectsValue: true),
        new("window-title", ExpectsValue: true),
        new("name", ExpectsValue: true),
        new("automation-id", ExpectsValue: true),
        new("all"),
        new("lease-ttl", ExpectsValue: true),
    ];

    private static readonly CliOptionSpec[] s_uacOptions =
    [
        new("hwnd", ExpectsValue: true),
        new("lease-ttl", ExpectsValue: true),
    ];

    public static async Task<int> ExecuteAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken,
        string commandName = "gui")
    {
        if (args.Length == 0)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "gui");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];
        string fullCmd = $"{commandName} {sub}";

        return sub switch
        {
            "status" => await HandleStatusAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "windows" or "ls" => await HandleWindowsAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "window" => await HandleWindowAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "launch" => await HandleLaunchAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "snapshot" => await HandleSnapshotAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "screenshot" => await HandleScreenshotAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "click" => await HandleClickAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "drag" => await HandleDragAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "scroll" => await HandleScrollAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "type" => await HandleTypeAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "key" => await HandleKeyAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "wait" => await HandleWaitAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            "uac" => await HandleUacAsync(rest, ctx, fullCmd, cancellationToken).ConfigureAwait(false),
            _ => throw CliException.Usage(
                $"Unknown subcommand '{commandName} {args[0]}'.",
                hint: "Run 'sandvisor gui --help' to see available GUI automation subcommands.",
                command: commandName),
        };
    }

    private static async Task<int> HandleStatusAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_statusOptions, cmdName);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, cmdName, cancellationToken).ConfigureAwait(false);
        int? leaseTtl = parsed.GetInt("lease-ttl", 30, 3600, cmdName);

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(sandboxId, GuiActions.Status, LeaseTtlSeconds: leaseTtl),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        EmitResponse(ctx, cmdName, result, r =>
        {
            string uacSuffix = r.UacPromptActive == true ? ", uacPromptActive=true" : string.Empty;
            ctx.Output.Stdout.WriteLine(
                $"Sandbox: {CliTextFormatter.SanitizeDisplay(r.SandboxName)} ({CliTextFormatter.SanitizeDisplay(r.SandboxId)}) | Session: {CliTextFormatter.SanitizeDisplay(r.SessionState)} (id={r.SessionId?.ToString(CultureInfo.InvariantCulture) ?? "none"}, type={CliTextFormatter.SanitizeDisplay(r.SessionType)}, elevated={r.ElevatedHelper}, desktop={CliTextFormatter.SanitizeDisplay(r.DesktopName ?? "n/a")}, dpi={r.DpiScale:0.##}x{uacSuffix})");
            if (r.ForegroundWindow is not null)
            {
                ctx.Output.Stdout.WriteLine(
                    $"Foreground: 0x{r.ForegroundWindow.Hwnd:X} [{CliTextFormatter.SanitizeDisplay(r.ForegroundWindow.ProcessName)}] \"{CliTextFormatter.SanitizeDisplay(r.ForegroundWindow.Title)}\"");
            }
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleWindowsAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_windowsOptions, cmdName);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, cmdName, cancellationToken).ConfigureAwait(false);
        int? leaseTtl = parsed.GetInt("lease-ttl", 30, 3600, cmdName);

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Windows,
                IncludeAllWindows: parsed.HasFlag("all"),
                LeaseTtlSeconds: leaseTtl),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        EmitResponse(ctx, cmdName, result, r =>
        {
            IReadOnlyList<GuiWindowInfo> wins = r.Windows ?? [];
            if (wins.Count == 0)
            {
                ctx.Output.Stdout.WriteLine("No visible windows.");
                return;
            }

            for (int i = 0; i < wins.Count; i++)
            {
                GuiWindowInfo w = wins[i];
                string fgMark = w.Foreground ? "*" : " ";
                string minMark = w.Minimized ? " [minimized]" : string.Empty;
                ctx.Output.Stdout.WriteLine(
                    $"{fgMark} 0x{w.Hwnd:X8} pid={w.Pid,-6} [{CliTextFormatter.SanitizeDisplay(w.ProcessName)}] ({w.Rect.X},{w.Rect.Y} {w.Rect.Width}x{w.Rect.Height}){minMark} \"{CliTextFormatter.SanitizeDisplay(w.Title)}\"");
            }
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleWindowAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            throw CliException.Usage(
                "Usage: sandvisor gui window <focus|move|resize|minimize|maximize|restore|close> <sandbox> [--hwnd <id>] [--x N] [--y N] [--width N] [--height N]",
                command: cmdName);
        }

        string op = args[0].Trim().ToLowerInvariant();
        if (op is not (GuiWindowOperations.Focus or GuiWindowOperations.Move or GuiWindowOperations.Resize
            or GuiWindowOperations.Minimize or GuiWindowOperations.Maximize or GuiWindowOperations.Restore
            or GuiWindowOperations.Close))
        {
            throw CliException.Usage(
                $"Unknown window operation '{args[0]}'. Expected: focus, move, resize, minimize, maximize, restore, close.",
                command: cmdName);
        }

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args.AsSpan(1), s_windowOpOptions, $"{cmdName} {op}");
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, $"{cmdName} {op}", cancellationToken).ConfigureAwait(false);
        long? hwnd = ParseOptionalHwnd(parsed.GetValue("hwnd"), $"{cmdName} {op}");
        int? x = parsed.GetInt("x", -32768, 32768, $"{cmdName} {op}");
        int? y = parsed.GetInt("y", -32768, 32768, $"{cmdName} {op}");
        int? width = parsed.GetInt("width", 1, 16384, $"{cmdName} {op}");
        int? height = parsed.GetInt("height", 1, 16384, $"{cmdName} {op}");
        int? leaseTtl = parsed.GetInt("lease-ttl", 30, 3600, $"{cmdName} {op}");

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Window,
                WindowOperation: op,
                Hwnd: hwnd,
                X: x,
                Y: y,
                Width: width,
                Height: height,
                LeaseTtlSeconds: leaseTtl),
            $"{cmdName} {op}",
            cancellationToken).ConfigureAwait(false);

        EmitResponse(ctx, $"{cmdName} {op}", result, r =>
        {
            ctx.Output.Stdout.WriteLine($"Window operation '{op}' succeeded in sandbox '{r.SandboxName}'.");
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleLaunchAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_launchOptions, cmdName);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, cmdName, cancellationToken).ConfigureAwait(false);

        string? exe = parsed.GetValue("exe");
        string? file = parsed.GetValue("file");
        if (string.IsNullOrWhiteSpace(exe) == string.IsNullOrWhiteSpace(file))
        {
            throw CliException.Usage(
                "'gui launch' requires exactly one of --exe <guest-path> or --file <guest-path>.",
                command: cmdName);
        }

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Launch,
                ExecutablePath: exe,
                FilePath: file,
                Arguments: parsed.GetValue("args"),
                WorkingDirectory: parsed.GetValue("workdir"),
                Elevated: parsed.HasFlag("elevated"),
                LeaseTtlSeconds: parsed.GetInt("lease-ttl", 30, 3600, cmdName)),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        EmitResponse(ctx, cmdName, result, r =>
        {
            string pidStr = r.LaunchedPid.HasValue ? $" (pid={r.LaunchedPid.Value})" : string.Empty;
            ctx.Output.Stdout.WriteLine(
                $"Launched '{CliTextFormatter.SanitizeDisplay(r.ResolvedGuestPath ?? exe ?? file)}' in sandbox '{CliTextFormatter.SanitizeDisplay(r.SandboxName)}'{pidStr}.");
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleSnapshotAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_snapshotOptions, cmdName);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, cmdName, cancellationToken).ConfigureAwait(false);

        string? rawScreenshotPath = parsed.GetValue("screenshot");
        bool overwrite = parsed.HasFlag("overwrite");
        string? validatedScreenshotPath = null;
        if (!string.IsNullOrWhiteSpace(rawScreenshotPath))
        {
            validatedScreenshotPath = ValidateHostScreenshotOutputPath(
                rawScreenshotPath,
                overwrite,
                "--screenshot",
                ctx.Env,
                cmdName);
        }

        string? format = ParseImageFormat(parsed.GetValue("format"), validatedScreenshotPath, cmdName);
        GuiRect? rect = ParseOptionalRect(parsed.GetValue("rect"), cmdName);

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Snapshot,
                Hwnd: ParseOptionalHwnd(parsed.GetValue("hwnd"), cmdName),
                MaxDepth: parsed.GetInt("max-depth", 1, 16, cmdName),
                MaxNodes: parsed.GetInt("max-nodes", 1, 1000, cmdName),
                IncludeScreenshot: validatedScreenshotPath is not null,
                Annotate: parsed.HasFlag("annotate"),
                WindowUnion: parsed.HasFlag("window-union"),
                Rect: rect,
                MaxWidth: parsed.GetInt("max-width", 160, 7680, cmdName),
                ImageFormat: format,
                JpegQuality: parsed.GetInt("quality", 30, 100, cmdName),
                LeaseTtlSeconds: parsed.GetInt("lease-ttl", 30, 3600, cmdName)),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        if (validatedScreenshotPath is not null && result.Screenshot is not null)
        {
            string savedPath = SaveValidatedScreenshotAtomically(
                result.Screenshot,
                validatedScreenshotPath,
                overwrite,
                ctx.Env.UserProfileDirectory,
                cmdName);
            result = result with
            {
                Screenshot = result.Screenshot with
                {
                    DataBase64 = null,
                    SavedPath = savedPath,
                },
            };
        }

        EmitResponse(
            ctx,
            cmdName,
            result,
            renderHuman: r =>
            {
                string trunc = r.Truncated ? $" [truncated: {CliTextFormatter.SanitizeDisplay(r.TruncateReason)}]" : string.Empty;
                ctx.Output.Stdout.WriteLine($"Snapshot {CliTextFormatter.SanitizeDisplay(r.SnapshotId)}: {r.ElementCount} elements{trunc}");
                if (r.Screenshot?.SavedPath is not null)
                {
                    ctx.Output.Stdout.WriteLine(
                        $"Screenshot saved: {CliTextFormatter.SanitizeDisplay(r.Screenshot.SavedPath)} ({r.Screenshot.ImageWidth}x{r.Screenshot.ImageHeight} {CliTextFormatter.SanitizeDisplay(r.Screenshot.Format)})");
                }

                if (r.Elements is not null)
                {
                    PrintElementTree(ctx.Output.Stdout, r.Elements, indent: 0);
                }
            },
            renderQuiet: r =>
            {
                if (!string.IsNullOrWhiteSpace(r.SnapshotId))
                {
                    ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(r.SnapshotId));
                }
            });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleScreenshotAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_screenshotOptions, cmdName);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, cmdName, cancellationToken).ConfigureAwait(false);

        string? rawOutputPath = parsed.GetValue("output");
        bool overwrite = parsed.HasFlag("overwrite");
        string? validatedOutputPath = null;
        if (!string.IsNullOrWhiteSpace(rawOutputPath))
        {
            validatedOutputPath = ValidateHostScreenshotOutputPath(
                rawOutputPath,
                overwrite,
                "--output",
                ctx.Env,
                cmdName);
        }
        else if (!ctx.Output.IsJson)
        {
            throw CliException.Usage(
                "Specify '-o <host-path>' to save the screenshot to disk, or pass '--json' to receive base64 image data.",
                command: cmdName);
        }

        string? format = ParseImageFormat(parsed.GetValue("format"), validatedOutputPath, cmdName);
        GuiRect? rect = ParseOptionalRect(parsed.GetValue("rect"), cmdName);

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Screenshot,
                Hwnd: ParseOptionalHwnd(parsed.GetValue("hwnd"), cmdName),
                WindowUnion: parsed.HasFlag("window-union"),
                Rect: rect,
                MaxWidth: parsed.GetInt("max-width", 160, 7680, cmdName),
                ImageFormat: format,
                JpegQuality: parsed.GetInt("quality", 30, 100, cmdName),
                Annotate: parsed.HasFlag("annotate"),
                MaxDepth: parsed.GetInt("max-depth", 1, 16, cmdName),
                MaxNodes: parsed.GetInt("max-nodes", 1, 1000, cmdName),
                LeaseTtlSeconds: parsed.GetInt("lease-ttl", 30, 3600, cmdName)),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        if (validatedOutputPath is not null && result.Screenshot is not null)
        {
            string savedPath = SaveValidatedScreenshotAtomically(
                result.Screenshot,
                validatedOutputPath,
                overwrite,
                ctx.Env.UserProfileDirectory,
                cmdName);
            result = result with
            {
                Screenshot = result.Screenshot with
                {
                    DataBase64 = null,
                    SavedPath = savedPath,
                },
            };
        }

        EmitResponse(
            ctx,
            cmdName,
            result,
            renderHuman: r =>
            {
                if (r.Screenshot is not null)
                {
                    ctx.Output.Stdout.WriteLine(
                        $"Saved screenshot to {CliTextFormatter.SanitizeDisplay(r.Screenshot.SavedPath ?? "(inline)")} ({r.Screenshot.ImageWidth}x{r.Screenshot.ImageHeight} {CliTextFormatter.SanitizeDisplay(r.Screenshot.Format)}, source {r.Screenshot.SourceWidth}x{r.Screenshot.SourceHeight} @ {r.Screenshot.DpiScale:0.##}x, {r.Screenshot.ByteLength} bytes).");
                }
            },
            renderQuiet: r =>
            {
                if (r.Screenshot?.SavedPath is not null)
                {
                    ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(r.Screenshot.SavedPath));
                }
            });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleClickAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_clickOptions, cmdName);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, cmdName, cancellationToken).ConfigureAwait(false);

        string? elementRef = parsed.GetValue("ref");
        int? x = parsed.GetInt("x", -32768, 32768, cmdName);
        int? y = parsed.GetInt("y", -32768, 32768, cmdName);
        if (string.IsNullOrWhiteSpace(elementRef) && (x is null || y is null))
        {
            throw CliException.Usage(
                "'gui click' requires either --ref <element-ref> or both --x <int> and --y <int>.",
                command: cmdName);
        }

        string button = parsed.GetValue("button")?.Trim().ToLowerInvariant() ?? GuiMouseButtons.Left;
        if (button is not (GuiMouseButtons.Left or GuiMouseButtons.Right or GuiMouseButtons.Middle))
        {
            throw CliException.Usage($"Invalid button '{button}'. Expected: left, right, middle.", command: cmdName);
        }

        string method = parsed.GetValue("method")?.Trim().ToLowerInvariant() ?? GuiInputMethods.Auto;
        if (method is not (GuiInputMethods.Auto or GuiInputMethods.Uia or GuiInputMethods.Input))
        {
            throw CliException.Usage($"Invalid method '{method}'. Expected: auto, uia, input.", command: cmdName);
        }

        if (method == GuiInputMethods.Uia && string.IsNullOrWhiteSpace(elementRef))
        {
            throw CliException.Usage("'gui click --method uia' requires --ref <element-ref>.", command: cmdName);
        }

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Click,
                ElementRef: elementRef,
                SnapshotId: parsed.GetValue("snapshot-id"),
                Hwnd: ParseOptionalHwnd(parsed.GetValue("hwnd"), cmdName),
                X: x,
                Y: y,
                Button: button,
                DoubleClick: parsed.HasFlag("double"),
                Method: method,
                LeaseTtlSeconds: parsed.GetInt("lease-ttl", 30, 3600, cmdName)),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        EmitResponse(ctx, cmdName, result, r =>
        {
            string pt = r.ResolvedPoint is GuiPoint p ? $" at ({p.X},{p.Y})" : string.Empty;
            ctx.Output.Stdout.WriteLine($"Clicked via {CliTextFormatter.SanitizeDisplay(r.UsedMethod ?? "input")}{pt}.");
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleDragAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_dragOptions, cmdName);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, cmdName, cancellationToken).ConfigureAwait(false);

        int? fromX = parsed.GetInt("from-x", -32768, 32768, cmdName);
        int? fromY = parsed.GetInt("from-y", -32768, 32768, cmdName);
        int? toX = parsed.GetInt("to-x", -32768, 32768, cmdName);
        int? toY = parsed.GetInt("to-y", -32768, 32768, cmdName);
        if (fromX is null || fromY is null || toX is null || toY is null)
        {
            throw CliException.Usage(
                "'gui drag' requires --from-x, --from-y, --to-x, and --to-y.",
                command: cmdName);
        }

        string button = parsed.GetValue("button")?.Trim().ToLowerInvariant() ?? GuiMouseButtons.Left;
        if (button is not (GuiMouseButtons.Left or GuiMouseButtons.Right or GuiMouseButtons.Middle))
        {
            throw CliException.Usage($"Invalid button '{button}'. Expected: left, right, middle.", command: cmdName);
        }

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Drag,
                Hwnd: ParseOptionalHwnd(parsed.GetValue("hwnd"), cmdName),
                X: fromX,
                Y: fromY,
                ToX: toX,
                ToY: toY,
                Button: button,
                DurationMs: parsed.GetInt("duration-ms", 50, 5000, cmdName),
                LeaseTtlSeconds: parsed.GetInt("lease-ttl", 30, 3600, cmdName)),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        EmitResponse(ctx, cmdName, result, _ =>
        {
            ctx.Output.Stdout.WriteLine($"Dragged from ({fromX},{fromY}) to ({toX},{toY}).");
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleScrollAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_scrollOptions, cmdName);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, cmdName, cancellationToken).ConfigureAwait(false);

        int? delta = parsed.GetInt("delta", -50, 50, cmdName);
        if (delta is null || delta == 0)
        {
            throw CliException.Usage("'gui scroll' requires a non-zero --delta value (e.g. -3 or 3).", command: cmdName);
        }

        string method = parsed.GetValue("method")?.Trim().ToLowerInvariant() ?? GuiInputMethods.Auto;
        if (method is not (GuiInputMethods.Auto or GuiInputMethods.Uia or GuiInputMethods.Input))
        {
            throw CliException.Usage($"Invalid method '{method}'. Expected: auto, uia, input.", command: cmdName);
        }

        string? elementRef = parsed.GetValue("ref");
        if (method == GuiInputMethods.Uia && string.IsNullOrWhiteSpace(elementRef))
        {
            throw CliException.Usage("'gui scroll --method uia' requires --ref <element-ref>.", command: cmdName);
        }

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Scroll,
                ElementRef: elementRef,
                SnapshotId: parsed.GetValue("snapshot-id"),
                Hwnd: ParseOptionalHwnd(parsed.GetValue("hwnd"), cmdName),
                X: parsed.GetInt("x", -32768, 32768, cmdName),
                Y: parsed.GetInt("y", -32768, 32768, cmdName),
                Delta: delta,
                Horizontal: parsed.HasFlag("horizontal"),
                Method: method,
                LeaseTtlSeconds: parsed.GetInt("lease-ttl", 30, 3600, cmdName)),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        EmitResponse(ctx, cmdName, result, r =>
        {
            ctx.Output.Stdout.WriteLine($"Scrolled delta={delta} via {CliTextFormatter.SanitizeDisplay(r.UsedMethod ?? "input")}.");
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleTypeAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_typeOptions, cmdName);
        if (parsed.Positionals.Count is < 1 or > 2)
        {
            throw CliException.Usage(
                "Usage: sandvisor gui type <sandbox> (<text> | --text <text>) [--ref <eN>] [--clear] [--enter] [--method auto|uia|unicode|paste] [--allow-clipboard-sync]",
                command: cmdName);
        }

        string? text = parsed.GetValue("text");
        if (parsed.Positionals.Count == 2)
        {
            if (text is not null)
            {
                throw CliException.Usage("Provide text either positionally or with --text, not both.", command: cmdName);
            }

            text = parsed.Positionals[1];
        }

        if (text is null)
        {
            throw CliException.Usage("'gui type' requires text via --text <text> or a second positional argument.", command: cmdName);
        }

        string method = parsed.GetValue("method")?.Trim().ToLowerInvariant() ?? GuiInputMethods.Auto;
        if (method is not (GuiInputMethods.Auto or GuiInputMethods.Uia or GuiInputMethods.Unicode or GuiInputMethods.Paste))
        {
            throw CliException.Usage($"Invalid method '{method}'. Expected: auto, uia, unicode, paste.", command: cmdName);
        }

        string? elementRef = parsed.GetValue("ref");
        if (method == GuiInputMethods.Uia && string.IsNullOrWhiteSpace(elementRef))
        {
            throw CliException.Usage("'gui type --method uia' requires --ref <element-ref>.", command: cmdName);
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, cmdName, cancellationToken)
            .ConfigureAwait(false);

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Type,
                ElementRef: elementRef,
                SnapshotId: parsed.GetValue("snapshot-id"),
                Hwnd: ParseOptionalHwnd(parsed.GetValue("hwnd"), cmdName),
                Text: text,
                Clear: parsed.HasFlag("clear"),
                PressEnter: parsed.HasFlag("enter"),
                Method: method,
                AllowClipboardSync: parsed.HasFlag("allow-clipboard-sync"),
                LeaseTtlSeconds: parsed.GetInt("lease-ttl", 30, 3600, cmdName)),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        EmitResponse(ctx, cmdName, result, r =>
        {
            ctx.Output.Stdout.WriteLine($"Typed {text.Length} character(s) via {CliTextFormatter.SanitizeDisplay(r.UsedMethod ?? method)}.");
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleKeyAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_keyOptions, cmdName);
        if (parsed.Positionals.Count is < 1 or > 2)
        {
            throw CliException.Usage(
                "Usage: sandvisor gui key <sandbox> (<combo> | --key <combo>) [--hwnd <id>]",
                command: cmdName);
        }

        string? keyCombo = parsed.GetValue("key");
        if (parsed.Positionals.Count == 2)
        {
            if (keyCombo is not null)
            {
                throw CliException.Usage("Provide key combination either positionally or with --key, not both.", command: cmdName);
            }

            keyCombo = parsed.Positionals[1];
        }

        if (string.IsNullOrWhiteSpace(keyCombo))
        {
            throw CliException.Usage("'gui key' requires a key combination such as 'ctrl+s' or 'enter'.", command: cmdName);
        }

        string sandboxId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, cmdName, cancellationToken)
            .ConfigureAwait(false);

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Key,
                Hwnd: ParseOptionalHwnd(parsed.GetValue("hwnd"), cmdName),
                KeyCombo: keyCombo.Trim(),
                LeaseTtlSeconds: parsed.GetInt("lease-ttl", 30, 3600, cmdName)),
            cmdName,
            cancellationToken).ConfigureAwait(false);

        EmitResponse(ctx, cmdName, result, _ =>
        {
            ctx.Output.Stdout.WriteLine($"Sent key '{keyCombo.Trim()}'.");
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleWaitAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_waitOptions, cmdName);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, cmdName, cancellationToken).ConfigureAwait(false);

        string? windowTitle = parsed.GetValue("window-title");
        string? elementName = parsed.GetValue("name");
        string? automationId = parsed.GetValue("automation-id");
        if (string.IsNullOrWhiteSpace(windowTitle)
            && string.IsNullOrWhiteSpace(elementName)
            && string.IsNullOrWhiteSpace(automationId))
        {
            throw CliException.Usage(
                "'gui wait' requires at least one condition: --window-title, --name, or --automation-id.",
                command: cmdName);
        }

        int waitSeconds = ctx.Globals.TimeoutOverride is TimeSpan explicitTimeout
            ? Math.Clamp((int)Math.Ceiling(explicitTimeout.TotalSeconds), 1, 300)
            : DefaultWaitTimeoutSeconds;

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Wait,
                Hwnd: ParseOptionalHwnd(parsed.GetValue("hwnd"), cmdName),
                IncludeAllWindows: parsed.HasFlag("all"),
                WaitWindowTitle: windowTitle,
                WaitElementName: elementName,
                WaitAutomationId: automationId,
                TimeoutSeconds: waitSeconds,
                LeaseTtlSeconds: parsed.GetInt("lease-ttl", 30, 3600, cmdName)),
            cmdName,
            cancellationToken,
            pipeTimeout: TimeSpan.FromSeconds(waitSeconds + 10),
            ignoreGlobalTimeoutOverride: true).ConfigureAwait(false);

        EmitResponse(ctx, cmdName, result, r =>
        {
            if (r.MatchedWindow is not null)
            {
                ctx.Output.Stdout.WriteLine($"Matched window 0x{r.MatchedWindow.Hwnd:X} \"{CliTextFormatter.SanitizeDisplay(r.MatchedWindow.Title)}\" in {r.DurationMs} ms.");
            }
            else if (r.MatchedElement is not null)
            {
                ctx.Output.Stdout.WriteLine($"Matched element [{CliTextFormatter.SanitizeDisplay(r.MatchedElement.ControlType)}] \"{CliTextFormatter.SanitizeDisplay(r.MatchedElement.Name)}\" in {r.DurationMs} ms.");
            }
            else
            {
                ctx.Output.Stdout.WriteLine($"GUI wait condition matched in {r.DurationMs} ms.");
            }
        });
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleUacAsync(
        string[] args,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            throw CliException.Usage(
                "Usage: sandvisor gui uac <status|approve|deny> <sandbox-id-or-name> [--hwnd <hex-or-dec>] [--lease-ttl <30..3600>]",
                command: cmdName);
        }

        string op = args[0].Trim().ToLowerInvariant();
        if (op is not (GuiUacOperations.Status or GuiUacOperations.Approve or GuiUacOperations.Deny))
        {
            throw CliException.Usage(
                $"Unknown UAC operation '{args[0]}'. Expected: status, approve, or deny.",
                command: cmdName);
        }

        string fullCmd = $"{cmdName} {op}";
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args.AsSpan(1), s_uacOptions, fullCmd);
        string sandboxId = await ResolveSingleSandboxPositionalAsync(parsed, ctx, fullCmd, cancellationToken).ConfigureAwait(false);
        long? hwnd = ParseOptionalHwnd(parsed.GetValue("hwnd"), fullCmd);
        int? leaseTtl = parsed.GetInt("lease-ttl", 30, 3600, fullCmd);

        GuiCommandResponse result = await SendGuiCommandAsync(
            ctx,
            new GuiCommandRequest(
                sandboxId,
                GuiActions.Uac,
                Hwnd: hwnd,
                UacOperation: op,
                LeaseTtlSeconds: leaseTtl),
            fullCmd,
            cancellationToken).ConfigureAwait(false);

        EmitResponse(
            ctx,
            fullCmd,
            result,
            renderHuman: r =>
            {
                GuiUacPromptInfo? prompt = r.UacPrompt;
                if (prompt is null || !prompt.Active)
                {
                    ctx.Output.Stdout.WriteLine($"No active UAC prompt in sandbox '{CliTextFormatter.SanitizeDisplay(r.SandboxName)}'.");
                    return;
                }

                if (op == GuiUacOperations.Status)
                {
                    ctx.Output.Stdout.WriteLine(
                        $"Active UAC prompt in '{CliTextFormatter.SanitizeDisplay(r.SandboxName)}': hwnd=0x{prompt.Hwnd:X} pid={prompt.Pid} kind={CliTextFormatter.SanitizeDisplay(prompt.PromptKind ?? GuiUacPromptKinds.Unknown)} desktop={CliTextFormatter.SanitizeDisplay(prompt.DesktopName ?? "n/a")} canApprove={prompt.CanApprove} canDeny={prompt.CanDeny} requiresCredentials={prompt.RequiresCredentials}");
                    if (!string.IsNullOrWhiteSpace(prompt.Title))
                    {
                        ctx.Output.Stdout.WriteLine($"  Title: {CliTextFormatter.SanitizeDisplay(prompt.Title)}");
                    }

                    if (!string.IsNullOrWhiteSpace(prompt.ProgramName))
                    {
                        ctx.Output.Stdout.WriteLine($"  Program: {CliTextFormatter.SanitizeDisplay(prompt.ProgramName)}");
                    }

                    if (!string.IsNullOrWhiteSpace(prompt.Publisher))
                    {
                        ctx.Output.Stdout.WriteLine($"  Publisher: {CliTextFormatter.SanitizeDisplay(prompt.Publisher)}");
                    }

                    if (!string.IsNullOrWhiteSpace(prompt.Message))
                    {
                        ctx.Output.Stdout.WriteLine($"  Message: {CliTextFormatter.SanitizeDisplay(prompt.Message)}");
                    }
                }
                else
                {
                    string statusText = prompt.Dismissed == true ? "dismissed" : "still open";
                    ctx.Output.Stdout.WriteLine(
                        $"UAC '{op}' executed via {CliTextFormatter.SanitizeDisplay(r.UsedMethod ?? "uia")} on hwnd=0x{prompt.Hwnd:X} ({statusText}).");
                }
            },
            renderQuiet: r =>
            {
                if (r.UacPrompt is { Active: true } p)
                {
                    ctx.Output.Stdout.WriteLine($"0x{p.Hwnd:X}");
                }
            });
        return CliExitCodes.Success;
    }

    private static async Task<string> ResolveSingleSandboxPositionalAsync(
        ParsedCommandArgs parsed,
        CliContext ctx,
        string cmdName,
        CancellationToken cancellationToken)
    {
        if (parsed.Positionals.Count != 1 || string.IsNullOrWhiteSpace(parsed.Positionals[0]))
        {
            throw CliException.Usage($"Expected exactly one <sandbox-id-or-name> argument for '{cmdName}'.", command: cmdName);
        }

        return await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(parsed.Positionals[0], ctx.Ipc, cmdName, cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<GuiCommandResponse> SendGuiCommandAsync(
        CliContext ctx,
        GuiCommandRequest guiRequest,
        string cmdName,
        CancellationToken cancellationToken,
        TimeSpan? pipeTimeout = null,
        bool ignoreGlobalTimeoutOverride = false)
    {
        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: IpcCommandNames.GuiCommand,
                SandboxId: guiRequest.SandboxId,
                GuiCommand: guiRequest),
            cmdName,
            cancellationToken,
            defaultTimeout: pipeTimeout ?? TimeSpan.FromSeconds(DefaultActionTimeoutSeconds),
            ignoreGlobalTimeoutOverride: ignoreGlobalTimeoutOverride).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"GUI command '{cmdName}' failed.", cmdName);
        }

        return response.GuiResult ?? new GuiCommandResponse(
            SandboxId: guiRequest.SandboxId,
            SandboxName: guiRequest.SandboxId,
            Action: guiRequest.Action);
    }

    private static void EmitResponse(
        CliContext ctx,
        string cmdName,
        GuiCommandResponse result,
        Action<GuiCommandResponse> renderHuman,
        Action<GuiCommandResponse>? renderQuiet = null)
    {
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(cmdName, result, CliJsonContext.Default.GuiCommandResponse, result.Warnings);
            return;
        }

        ctx.Output.WriteWarnings(result.Warnings);
        if (ctx.Output.IsQuiet)
        {
            renderQuiet?.Invoke(result);
        }
        else
        {
            renderHuman(result);
        }
    }

    private static void PrintElementTree(TextWriter stdout, IReadOnlyList<GuiElementNode> nodes, int indent)
    {
        string prefix = new(' ', indent * 2);
        for (int i = 0; i < nodes.Count; i++)
        {
            GuiElementNode n = nodes[i];
            string label = !string.IsNullOrEmpty(n.Name) ? $" \"{CliTextFormatter.SanitizeDisplay(n.Name)}\"" : string.Empty;
            string autoId = !string.IsNullOrEmpty(n.AutomationId) ? $" id={CliTextFormatter.SanitizeDisplay(n.AutomationId)}" : string.Empty;
            stdout.WriteLine($"{prefix}[{CliTextFormatter.SanitizeDisplay(n.Ref)}] {CliTextFormatter.SanitizeDisplay(n.ControlType)}{label}{autoId} ({n.Rect.X},{n.Rect.Y} {n.Rect.Width}x{n.Rect.Height})");
            if (n.Children is { Count: > 0 })
            {
                PrintElementTree(stdout, n.Children, indent + 1);
            }
        }
    }

    private static long? ParseOptionalHwnd(string? raw, string cmdName)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        bool parsed;
        long value;
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            parsed = long.TryParse(trimmed.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value);
        }
        else
        {
            parsed = long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out value);
        }

        if (!parsed || value <= 0)
        {
            throw CliException.Usage(
                $"Invalid window handle '{raw}' for '--hwnd'. Provide a positive decimal or 0x-prefixed hex handle.",
                command: cmdName);
        }

        return value;
    }

    private static GuiRect? ParseOptionalRect(string? raw, string cmdName)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string[] parts = raw.Split(',', StringSplitOptions.TrimEntries);
        if (parts.Length != 4
            || !int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out int x)
            || !int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int y)
            || !int.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out int w)
            || !int.TryParse(parts[3], NumberStyles.Integer, CultureInfo.InvariantCulture, out int h)
            || w <= 0
            || h <= 0)
        {
            throw CliException.Usage(
                $"Invalid '--rect' value '{raw}'. Expected 'x,y,width,height' with positive width and height.",
                command: cmdName);
        }

        return new GuiRect(x, y, w, h);
    }

    private static string? ParseImageFormat(string? explicitFormat, string? outputPath, string cmdName)
    {
        if (!string.IsNullOrWhiteSpace(explicitFormat))
        {
            string norm = explicitFormat.Trim().ToLowerInvariant();
            if (norm is "jpg" or GuiImageFormats.Jpeg)
            {
                return GuiImageFormats.Jpeg;
            }

            if (norm == GuiImageFormats.Png)
            {
                return GuiImageFormats.Png;
            }

            throw CliException.Usage($"Invalid image format '{explicitFormat}'. Expected: png or jpeg.", command: cmdName);
        }

        if (!string.IsNullOrWhiteSpace(outputPath))
        {
            string ext = Path.GetExtension(outputPath);
            if (ext.Equals(".jpg", StringComparison.OrdinalIgnoreCase) || ext.Equals(".jpeg", StringComparison.OrdinalIgnoreCase))
            {
                return GuiImageFormats.Jpeg;
            }
        }

        return GuiImageFormats.Png;
    }

    internal static string ValidateHostScreenshotOutputPath(
        string rawPath,
        bool overwrite,
        string optionContext,
        CliRuntimeEnvironment env,
        string cmdName)
    {
        string fullPath = CliPathHelper.NormalizeLocalHostPath(rawPath, env.CurrentDirectory, optionContext, cmdName);

        if (HostPathMappingPolicy.IsDriveRoot(fullPath))
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.SensitivePathBlocked,
                $"Refusing screenshot output path '{fullPath}' at a drive root.",
                command: cmdName);
        }

        HostPathPolicyEvaluation policy = HostPathMappingPolicy.EvaluateHostWriteDestination(
            fullPath,
            SandvisorConstants.DefaultDataRoot,
            callerUserProfilePath: env.UserProfileDirectory);
        if (policy.IsBlocked)
        {
            throw CliException.PreconditionFailed(
                policy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked,
                policy.Message ?? $"Output path '{fullPath}' is blocked by host path policy.",
                hint: "Choose a non-system local directory such as your workspace, Desktop, or Temp folder.",
                command: cmdName);
        }

        CliPathHelper.EnsureNoReparsePointInPathChain(fullPath, cmdName);

        if (!PipeSecurityHelper.TryInspectLocalPathNoReparse(
            fullPath,
            out bool exists,
            out bool isDirectory,
            out bool isReparsePoint,
            out _,
            out int win32Err))
        {
            throw CliException.AccessDenied(
                IpcErrorCodes.AccessDenied,
                $"Unable to inspect output path '{fullPath}' safely (Win32 error {win32Err}).",
                command: cmdName);
        }

        if (isReparsePoint)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.SensitivePathBlocked,
                $"Refusing to write screenshot through reparse point '{fullPath}'.",
                command: cmdName);
        }

        if (exists && isDirectory)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.Conflict,
                $"Output path '{fullPath}' is an existing directory; specify a file path instead.",
                command: cmdName);
        }

        if (exists && !overwrite)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.Conflict,
                $"Output file '{fullPath}' already exists. Pass --overwrite to replace it.",
                command: cmdName);
        }

        return fullPath;
    }

    internal static string SaveValidatedScreenshotAtomically(
        GuiScreenshotInfo screenshot,
        string fullPath,
        bool overwrite,
        string? callerUserProfileDirectory,
        string cmdName)
    {
        if (string.IsNullOrWhiteSpace(screenshot.DataBase64))
        {
            throw CliException.General(
                "InvalidScreenshotPayload",
                "Screenshot response did not contain image bytes.",
                command: cmdName);
        }

        byte[] imageBytes;
        try
        {
            imageBytes = Convert.FromBase64String(screenshot.DataBase64);
        }
        catch (FormatException ex)
        {
            throw CliException.General(
                "InvalidScreenshotPayload",
                $"Screenshot payload is not valid Base64: {ex.Message}",
                command: cmdName);
        }

        if (imageBytes.Length == 0 || imageBytes.Length > MaxScreenshotRawBytes)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.PayloadTooLarge,
                $"Screenshot payload size ({imageBytes.Length} bytes) exceeds the {MaxScreenshotRawBytes} byte safety limit.",
                command: cmdName);
        }

        bool validImage = string.Equals(screenshot.Format, GuiImageFormats.Jpeg, StringComparison.OrdinalIgnoreCase)
            ? PngHeaderValidator.TryReadValidatedJpegDimensions(
                imageBytes,
                out _,
                out _,
                maxBytes: MaxScreenshotRawBytes,
                maxDimension: 8192)
            : PngHeaderValidator.TryReadValidatedDimensions(
                imageBytes,
                out _,
                out _,
                maxBytes: MaxScreenshotRawBytes,
                maxDimension: 8192);

        if (!validImage)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.InvalidArgument,
                $"Refusing to write screenshot to '{fullPath}': image header or dimensions failed validation.",
                command: cmdName);
        }

        try
        {
            return PipeSecurityHelper.WriteLocalFileAtomicallyNoReparse(
                fullPath,
                imageBytes,
                overwrite,
                canonicalDestination =>
                {
                    HostPathPolicyEvaluation canonicalPolicy = HostPathMappingPolicy.EvaluateHostWriteDestination(
                        canonicalDestination,
                        SandvisorConstants.DefaultDataRoot,
                        callerUserProfilePath: callerUserProfileDirectory);
                    if (canonicalPolicy.IsBlocked)
                    {
                        throw CliException.PreconditionFailed(
                            canonicalPolicy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked,
                            canonicalPolicy.Message ?? $"Output path '{canonicalDestination}' is blocked by host path policy.",
                            hint: "Choose a non-system local directory such as your workspace, Desktop, or Temp folder.",
                            command: cmdName);
                    }
                });
        }
        catch (HostWriteDestinationExistsException)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.Conflict,
                $"Output file '{fullPath}' already exists. Pass --overwrite to replace it.",
                command: cmdName);
        }
        catch (HostWriteDestinationIsDirectoryException)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.Conflict,
                $"Output path '{fullPath}' is an existing directory; specify a file path instead.",
                command: cmdName);
        }
        catch (UnauthorizedAccessException ex)
        {
            bool isReparseOrEscape = ex.Message.Contains("symbolic link", StringComparison.OrdinalIgnoreCase)
                || ex.Message.Contains("reparse", StringComparison.OrdinalIgnoreCase)
                || ex.Message.Contains("resolved outside", StringComparison.OrdinalIgnoreCase)
                || ex.Message.Contains("UNC network", StringComparison.OrdinalIgnoreCase);

            throw isReparseOrEscape
                ? CliException.PreconditionFailed(IpcErrorCodes.SensitivePathBlocked, ex.Message, command: cmdName)
                : CliException.AccessDenied(IpcErrorCodes.AccessDenied, ex.Message, command: cmdName);
        }
        catch (IOException ex) when (ex.Message.Contains("already exists as a file", StringComparison.OrdinalIgnoreCase))
        {
            throw CliException.PreconditionFailed(IpcErrorCodes.Conflict, ex.Message, command: cmdName);
        }
    }
}
