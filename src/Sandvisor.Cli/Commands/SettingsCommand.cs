using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Cli.Commands;

internal static class SettingsCommand
{
    private static readonly string[] s_subcommands = ["get", "set"];

    private static readonly string[] s_allKeys =
    [
        "data-root",
        "warm-standby",
        "log-level",
        "behavior-monitoring",
        "api-hooking",
        "max-telemetry-mb",
        "max-ephemeral-history",
        "max-activity-mb",
        "template-cpu",
        "template-memory-mb",
        "template-network",
        "template-vpn-adapter",
        "template-bridge-adapter",
        "template-clipboard",
        "template-trim-background-services",
        "template-disable-smart-app-control",
        "template-username",
        "default-template",
        "default-lifecycle",
        "default-network",
        "default-vpn-adapter",
        "default-bridge-adapter",
        "default-border-color",
        "process-exit-grace-seconds",
        "ui-language",
        "ui-theme",
        "default-cpu",
        "default-memory-mb",
        "default-gpu",
        "default-clipboard",
        "default-drop-location",
        "default-disable-windows-security",
        "toast-position",
        "animations",
        "sidebar-mica",
        "keep-windows-in-background",
        "home-file-delivery",
        "host-proxy-mode",
        "host-custom-proxy-url",
        "app-launch-mode",
        "app-reclick",
        "app-behavior-monitoring",
        "app-desktop-shortcut",
        "app-start-menu-shortcut",
        "app-isolation",
        "app-network",
        "app-vpn-adapter",
        "app-bridge-adapter",
        "app-clipboard",
        "app-gpu",
        "app-border-color",
        "context-menu-installed",
    ];

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "settings");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "get" => await HandleGetAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "set" => await HandleSetAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static async Task<int> HandleGetAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "settings get");
        if (parsed.Positionals.Count > 1)
        {
            throw CliException.Usage("Usage: sandvisor settings get [key]", command: "settings get");
        }

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "settings get", cancellationToken)
            .ConfigureAwait(false);
        SandvisorGlobalSettings settings = status.State?.Settings ?? new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot);
        ctx.Env.WriteHostProxySettings(new HostProxySettingsSnapshot(settings.HostProxyMode, settings.HostCustomProxyUrl));

        List<CliSettingEntryDto> allEntries = BuildEntries(settings);
        List<CliSettingEntryDto> selected;

        if (parsed.Positionals.Count == 1)
        {
            string requestedKey = parsed.Positionals[0].Trim().ToLowerInvariant();
            CliSettingEntryDto? match = allEntries.Find(e => string.Equals(e.Key, requestedKey, StringComparison.OrdinalIgnoreCase));
            if (match is null)
            {
                throw UnknownSettingKey(requestedKey, "settings get");
            }

            selected = [match];
        }
        else
        {
            selected = allEntries;
        }

        var dto = new CliSettingsListDto(selected, selected.Count);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("settings get", dto, CliJsonContext.Default.CliSettingsListDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < selected.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(selected.Count == 1 ? selected[i].Value : $"{selected[i].Key}={selected[i].Value}");
            }

            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(selected.Count);
        for (int i = 0; i < selected.Count; i++)
        {
            CliSettingEntryDto e = selected[i];
            rows.Add([e.Key, e.Value, e.Scope]);
        }

        CliTextFormatter.WriteTable(ctx.Output.Stdout, ["KEY", "VALUE", "SCOPE"], rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleSetAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs = [new("yes", ShortName: "y")];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "settings set");
        if (parsed.Positionals.Count != 2)
        {
            throw CliException.Usage("Usage: sandvisor settings set <key> <value> [--yes]", command: "settings set");
        }

        string key = parsed.Positionals[0].Trim().ToLowerInvariant();
        string rawValue = parsed.Positionals[1];

        if (string.Equals(key, "context-menu-installed", StringComparison.Ordinal))
        {
            throw CliException.Usage(
                "Setting 'context-menu-installed' is read-only.",
                hint: "Use 'sandvisor menu install' or 'sandvisor menu uninstall' to manage the Windows 11 Explorer context menu.",
                command: "settings set");
        }

        IpcResponse status = await ResourceResolver.FetchStatusAsync(ctx.Ipc, "settings set", cancellationToken)
            .ConfigureAwait(false);
        SandvisorGlobalSettings current = status.State?.Settings ?? new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot);

        List<string> warnings = [];
        string scope;
        string? normalizedUiLanguage = null;

        SandvisorGlobalSettings updated = ApplySettingChange(
            current,
            status,
            key,
            rawValue,
            parsed.HasFlag("yes"),
            ctx,
            warnings,
            out scope,
            out normalizedUiLanguage);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: updated),
            "settings set",
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"Failed to update setting '{key}'.", "settings set");
        }

        if (normalizedUiLanguage is not null)
        {
            ctx.Env.WriteShellUiLanguage(normalizedUiLanguage);
        }

        SandvisorGlobalSettings effective = response.State?.Settings ?? updated;
        ctx.Env.WriteHostProxySettings(new HostProxySettingsSnapshot(effective.HostProxyMode, effective.HostCustomProxyUrl));
        string effectiveValue = BuildEntries(effective)
            .Find(e => string.Equals(e.Key, key, StringComparison.OrdinalIgnoreCase))?.Value ?? rawValue;

        var dto = new CliSettingUpdateDto(key, effectiveValue, scope);
        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("settings set", dto, CliJsonContext.Default.CliSettingUpdateDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(effectiveValue);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Updated '{key}' = '{effectiveValue}' (scope: {scope}).");
        return CliExitCodes.Success;
    }

    private static SandvisorGlobalSettings ApplySettingChange(
        SandvisorGlobalSettings current,
        IpcResponse status,
        string key,
        string rawValue,
        bool hasYes,
        CliContext ctx,
        List<string> warnings,
        out string scope,
        out string? normalizedUiLanguage)
    {
        normalizedUiLanguage = null;

        switch (key)
        {
            // ---------- Admin-only keys ----------
            case "data-root":
            {
                scope = "admin";
                string validatedPath = CliPathHelper.ValidateAbsoluteDataRootPath(rawValue, "settings set");
                ctx.Output.EnsureConfirmed(
                    hasYes,
                    $"changing Sandvisor data-root to '{validatedPath}'",
                    "settings set");
                warnings.Add(
                    "Changing 'data-root' updates state.json only; existing VHDX/telemetry files are not moved automatically, and the Windows Service SCM '--data-root' startup argument still governs the active storage root until reconfigured.");
                return current with { DataRootPath = validatedPath };
            }

            case "warm-standby":
                scope = "admin";
                return current with { EnableWarmStandby = CliValueParsers.ParseBool(rawValue, key, "settings set") };

            case "log-level":
            {
                scope = "admin";
                string normalized = rawValue.Trim().ToLowerInvariant();
                if (normalized is not ("standard" or "debug"))
                {
                    throw CliException.Usage("Invalid 'log-level' value. Valid values: standard, debug.", command: "settings set");
                }

                return current with { LogLevel = normalized };
            }

            case "behavior-monitoring":
            {
                scope = "admin";
                bool enabled = CliValueParsers.ParseBool(rawValue, key, "settings set");
                return current with
                {
                    EnableBehaviorMonitoring = enabled,
                    EnableApiHooking = enabled && current.EnableApiHooking,
                };
            }

            case "api-hooking":
            {
                scope = "admin";
                bool enabled = CliValueParsers.ParseBool(rawValue, key, "settings set");
                if (enabled && !current.EnableBehaviorMonitoring)
                {
                    throw CliException.PreconditionFailed(
                        IpcErrorCodes.PreconditionFailed,
                        "Cannot enable 'api-hooking' while 'behavior-monitoring' is disabled.",
                        hint: "Enable 'behavior-monitoring' first: sandvisor settings set behavior-monitoring true",
                        command: "settings set");
                }

                return current with { EnableApiHooking = enabled };
            }

            case "max-telemetry-mb":
                scope = "admin";
                return current with { MaxTelemetryStorageMb = ParseIntRange(rawValue, 64, 16384, key) };

            case "max-ephemeral-history":
            {
                scope = "admin";
                string trimmed = rawValue.Trim();
                int count = string.Equals(trimmed, "unlimited", StringComparison.OrdinalIgnoreCase)
                    ? SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount
                    : ParseIntRange(
                        trimmed,
                        SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount,
                        SandvisorSettingsBounds.MaxRetainedEphemeralTelemetryCountLimit,
                        key);
                return current with { MaxRetainedEphemeralTelemetryCount = count };
            }

            case "max-activity-mb":
                scope = "admin";
                return current with { MaxActivityStorageMb = ParseIntRange(rawValue, 64, 16384, key) };

            case "template-cpu":
                scope = "admin";
                return current with { TemplateProcessorCount = ParseIntRange(rawValue, 1, Environment.ProcessorCount, key) };

            case "template-memory-mb":
                scope = "admin";
                return current with { TemplateMemoryLimitMb = ParseIntRange(rawValue, 2048, 65536, key) };

            case "template-network":
            {
                scope = "admin";
                NetworkIsolationMode mode = CliValueParsers.ParseNetworkMode(rawValue, "settings set", key);
                NetworkProfileConfig? custom = current.TemplateCustomNetworkProfile is not null
                    ? current.TemplateCustomNetworkProfile with { Mode = mode }
                    : null;
                return current with { TemplateNetworkMode = mode, TemplateCustomNetworkProfile = custom };
            }

            case "template-vpn-adapter":
            {
                scope = "admin";
                if (IsClearToken(rawValue))
                {
                    NetworkProfileConfig? cleared = current.TemplateCustomNetworkProfile is not null
                        ? current.TemplateCustomNetworkProfile with { VpnAdapterId = null, VpnAdapterName = null }
                        : null;
                    return current with { TemplateCustomNetworkProfile = cleared };
                }

                NetworkProfileConfig updatedProfile = BuildVpnCustomProfile(current.TemplateCustomNetworkProfile, rawValue);
                return current with
                {
                    TemplateNetworkMode = NetworkIsolationMode.VpnTunnel,
                    TemplateCustomNetworkProfile = updatedProfile,
                };
            }

            case "template-bridge-adapter":
            {
                scope = "admin";
                if (IsClearToken(rawValue))
                {
                    NetworkProfileConfig? cleared = current.TemplateCustomNetworkProfile is not null
                        ? current.TemplateCustomNetworkProfile with { ExternalAdapterName = null }
                        : null;
                    return current with { TemplateCustomNetworkProfile = cleared };
                }

                NetworkProfileConfig updatedProfile = BuildBridgeCustomProfile(current.TemplateCustomNetworkProfile, rawValue);
                return current with
                {
                    TemplateNetworkMode = NetworkIsolationMode.Transparent,
                    TemplateCustomNetworkProfile = updatedProfile,
                };
            }

            case "template-clipboard":
                scope = "admin";
                return current with { TemplateClipboardMode = CliValueParsers.ParseClipboardMode(rawValue, "settings set", key) };

            case "template-trim-background-services":
                scope = "admin";
                return current with { TemplateTrimBackgroundServices = CliValueParsers.ParseBool(rawValue, key, "settings set") };

            case "template-disable-smart-app-control":
                scope = "admin";
                return current with { TemplateDisableSmartAppControl = CliValueParsers.ParseBool(rawValue, key, "settings set") };

            case "template-username":
                scope = "admin";
                if (!GuestUsernamePolicy.TryNormalize(rawValue, out string templateUsername))
                {
                    throw CliException.Usage(
                        $"Invalid value '{rawValue}' for '{key}'. {GuestUsernamePolicy.RequirementText}",
                        command: "settings set");
                }

                return current with { TemplateGuestUsername = templateUsername };

            // ---------- User-accessible keys ----------
            case "default-template":
            {
                scope = "user";
                if (IsClearToken(rawValue))
                {
                    return current with { DefaultTemplateId = null };
                }

                string templateId = ResourceResolver.ResolveTemplateIdFromStatus(rawValue, status, "settings set");
                return current with { DefaultTemplateId = templateId };
            }

            case "default-lifecycle":
                scope = "user";
                return current with { DefaultLifecycleMode = CliValueParsers.ParseLifecycleMode(rawValue, "settings set") };

            case "default-network":
            {
                scope = "user";
                NetworkIsolationMode mode = CliValueParsers.ParseNetworkMode(rawValue, "settings set", key);
                NetworkProfileConfig? custom = current.DefaultCustomNetworkProfile is not null
                    ? current.DefaultCustomNetworkProfile with { Mode = mode }
                    : null;
                return current with { DefaultNetworkMode = mode, DefaultCustomNetworkProfile = custom };
            }

            case "default-vpn-adapter":
            {
                scope = "user";
                if (IsClearToken(rawValue))
                {
                    NetworkProfileConfig? cleared = current.DefaultCustomNetworkProfile is not null
                        ? current.DefaultCustomNetworkProfile with { VpnAdapterId = null, VpnAdapterName = null }
                        : null;
                    return current with { DefaultCustomNetworkProfile = cleared };
                }

                NetworkProfileConfig updatedProfile = BuildVpnCustomProfile(current.DefaultCustomNetworkProfile, rawValue);
                return current with
                {
                    DefaultNetworkMode = NetworkIsolationMode.VpnTunnel,
                    DefaultCustomNetworkProfile = updatedProfile,
                };
            }

            case "default-bridge-adapter":
            {
                scope = "user";
                if (IsClearToken(rawValue))
                {
                    NetworkProfileConfig? cleared = current.DefaultCustomNetworkProfile is not null
                        ? current.DefaultCustomNetworkProfile with { ExternalAdapterName = null }
                        : null;
                    return current with { DefaultCustomNetworkProfile = cleared };
                }

                NetworkProfileConfig updatedProfile = BuildBridgeCustomProfile(current.DefaultCustomNetworkProfile, rawValue);
                return current with
                {
                    DefaultNetworkMode = NetworkIsolationMode.Transparent,
                    DefaultCustomNetworkProfile = updatedProfile,
                };
            }

            case "default-border-color":
                scope = "user";
                return current with { DefaultBorderAccentHex = CliValueParsers.ValidateHexBorderColor(rawValue, "settings set", key) };

            case "process-exit-grace-seconds":
                scope = "user";
                return current with { ProcessExitGracePeriodSeconds = ParseIntRange(rawValue, 10, 300, key) };

            case "ui-language":
            {
                scope = "user";
                string normalized = ValidateUiLanguage(rawValue);
                normalizedUiLanguage = normalized;
                return current with { UiLanguage = normalized };
            }

            case "ui-theme":
            {
                scope = "user";
                string normalized = rawValue.Trim().ToLowerInvariant();
                if (normalized is not ("system" or "light" or "dark"))
                {
                    throw CliException.Usage("Invalid 'ui-theme' value. Valid values: system, light, dark.", command: "settings set");
                }

                return current with { UiTheme = normalized };
            }

            case "default-cpu":
                scope = "user";
                return current with { DefaultProcessorCount = ParseIntRange(rawValue, 1, Environment.ProcessorCount, key) };

            case "default-memory-mb":
                scope = "user";
                return current with { DefaultMemoryLimitMb = ParseIntRange(rawValue, 1024, 65536, key) };

            case "default-gpu":
                scope = "user";
                return current with { DefaultGpuMode = CliValueParsers.ParseGpuMode(rawValue, "settings set", allowSpecific: false, key) };

            case "default-clipboard":
                scope = "user";
                return current with { DefaultClipboardMode = CliValueParsers.ParseClipboardMode(rawValue, "settings set", key) };

            case "default-drop-location":
            {
                scope = "user";
                string normalized = rawValue.Trim().ToLowerInvariant();
                if (normalized is not ("desktop" or "downloads"))
                {
                    throw CliException.Usage("Invalid 'default-drop-location' value. Valid values: desktop, downloads.", command: "settings set");
                }

                return current with { DefaultDropLocation = normalized };
            }

            case "default-disable-windows-security":
                scope = "user";
                return current with { DefaultDisableWindowsSecurity = CliValueParsers.ParseBool(rawValue, key, "settings set") };

            case "toast-position":
            {
                scope = "user";
                string normalized = rawValue.Trim().ToLowerInvariant();
                if (normalized is not ("bottom-right" or "top-right" or "bottom-left" or "top-left"))
                {
                    throw CliException.Usage(
                        "Invalid 'toast-position' value. Valid values: bottom-right, top-right, bottom-left, top-left.",
                        command: "settings set");
                }

                return current with { ToastPosition = normalized };
            }

            case "animations":
                scope = "user";
                return current with { EnableAnimations = CliValueParsers.ParseBool(rawValue, key, "settings set") };

            case "sidebar-mica":
                scope = "user";
                return current with { EnableSidebarMica = CliValueParsers.ParseBool(rawValue, key, "settings set") };

            case "keep-windows-in-background":
                scope = "user";
                return current with { KeepSandboxWindowsInBackground = CliValueParsers.ParseBool(rawValue, key, "settings set") };

            case "home-file-delivery":
            {
                scope = "user";
                FileDeliveryMode mode = CliValueParsers.ParseDeliveryMode(rawValue, "settings set", key);
                if (mode == FileDeliveryMode.MapReadWrite)
                {
                    throw CliException.Usage(
                        "Setting 'home-file-delivery' does not permit 'map-rw' for safety reasons. Valid values: auto, copy, map-ro.",
                        hint: "Use '--delivery map-rw' explicitly per launch when read-write folder mapping is required.",
                        command: "settings set");
                }

                return current with { HomeFileDeliveryMode = mode };
            }

            case "host-proxy-mode":
            {
                scope = "user";
                string normalized = rawValue.Trim().ToLowerInvariant();
                HostProxyMode mode = normalized switch
                {
                    "system" => HostProxyMode.System,
                    "custom" => HostProxyMode.Custom,
                    "direct" or "off" => HostProxyMode.Direct,
                    _ => throw CliException.Usage(
                        $"Invalid 'host-proxy-mode' value '{rawValue}'. Valid values: system, custom, direct.",
                        command: "settings set"),
                };

                if (mode == HostProxyMode.Custom && string.IsNullOrWhiteSpace(current.HostCustomProxyUrl))
                {
                    throw CliException.PreconditionFailed(
                        "ProxyUrlRequired",
                        "Cannot switch 'host-proxy-mode' to 'custom' before configuring a proxy URL.",
                        hint: "Set a proxy URL first with: sandvisor settings set host-custom-proxy-url http://127.0.0.1:7890",
                        command: "settings set");
                }

                return current with { HostProxyMode = mode };
            }

            case "host-custom-proxy-url":
            {
                scope = "user";
                if (IsClearToken(rawValue))
                {
                    HostProxyMode nextMode = current.HostProxyMode == HostProxyMode.Custom
                        ? HostProxyMode.System
                        : current.HostProxyMode;
                    return current with
                    {
                        HostProxyMode = nextMode,
                        HostCustomProxyUrl = null,
                        AllowPrivateLanHostProxy = false,
                    };
                }

                if (!HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                    rawValue,
                    allowPrivateLanProxy: true,
                    out Uri? parsedProxy,
                    out _,
                    out string? proxyError)
                    || parsedProxy is null)
                {
                    throw CliException.Usage(
                        proxyError ?? $"Invalid 'host-custom-proxy-url' value '{rawValue}'.",
                        hint: "Use an unauthenticated http, https, or socks5 proxy URL such as http://127.0.0.1:7890 or socks5://127.0.0.1:10808.",
                        command: "settings set");
                }

                return current with
                {
                    HostProxyMode = HostProxyMode.Custom,
                    HostCustomProxyUrl = HostProxyPolicy.NormalizeForStorage(parsedProxy),
                };
            }

            case "app-launch-mode":
            {
                scope = "user";
                AppLaunchModePreference mode = rawValue.Trim().ToLowerInvariant() switch
                {
                    "ask" => AppLaunchModePreference.Ask,
                    "ephemeral" => AppLaunchModePreference.Ephemeral,
                    "persistent" => AppLaunchModePreference.Persistent,
                    _ => throw CliException.Usage(
                        $"Invalid 'app-launch-mode' value '{rawValue}'. Valid values: ask, ephemeral, persistent.",
                        command: "settings set"),
                };
                AppDefaultSettings defaults = current.EffectiveAppDefaults;
                return current with
                {
                    AppDefaults = defaults with { LaunchMode = mode, ReclickMode = defaults.ReclickMode.AlignTo(mode) },
                };
            }

            case "app-reclick":
            {
                scope = "user";
                AppReclickPreference preference = rawValue.Trim().ToLowerInvariant() switch
                {
                    "ask" => AppReclickPreference.Ask,
                    "focus" => AppReclickPreference.FocusExisting,
                    "new" => AppReclickPreference.LaunchNewInstance,
                    _ => throw CliException.Usage(
                        $"Invalid 'app-reclick' value '{rawValue}'. Valid values: ask, focus, new.",
                        command: "settings set"),
                };
                AppDefaultSettings defaults = current.EffectiveAppDefaults;
                return current with { AppDefaults = defaults with { ReclickMode = preference.AlignTo(defaults.LaunchMode) } };
            }

            case "app-behavior-monitoring":
                scope = "user";
                return current with
                {
                    AppDefaults = current.EffectiveAppDefaults with
                    {
                        EnableBehaviorMonitoring = CliValueParsers.ParseBool(rawValue, key, "settings set"),
                    },
                };

            case "app-desktop-shortcut":
                scope = "user";
                return current with
                {
                    AppDefaults = current.EffectiveAppDefaults with
                    {
                        CreateDesktopShortcut = CliValueParsers.ParseBool(rawValue, key, "settings set"),
                    },
                };

            case "app-start-menu-shortcut":
                scope = "user";
                return current with
                {
                    AppDefaults = current.EffectiveAppDefaults with
                    {
                        CreateStartMenuShortcut = CliValueParsers.ParseBool(rawValue, key, "settings set"),
                    },
                };

            case "app-isolation":
                scope = "user";
                return rawValue.Trim().ToLowerInvariant() switch
                {
                    "sandbox" => current with { AppDefaults = current.EffectiveAppDefaults with { UseSeparateIsolation = false } },
                    "separate" => current.WithSeparateAppIsolation(),
                    _ => throw CliException.Usage(
                        $"Invalid 'app-isolation' value '{rawValue}'. Valid values: sandbox, separate.",
                        command: "settings set"),
                };

            case "app-network":
            {
                scope = "user";
                NetworkIsolationMode mode = CliValueParsers.ParseNetworkMode(rawValue, "settings set", key);
                return WithAppIsolation(current, warnings, isolation => isolation with
                {
                    NetworkMode = mode,
                    CustomNetworkProfile = isolation.CustomNetworkProfile is { } custom ? custom with { Mode = mode } : null,
                });
            }

            case "app-vpn-adapter":
                scope = "user";
                if (IsClearToken(rawValue))
                {
                    return WithoutAppAdapter(current, warnings, static custom => custom with { VpnAdapterId = null, VpnAdapterName = null });
                }

                return WithAppIsolation(current, warnings, isolation => isolation with
                {
                    NetworkMode = NetworkIsolationMode.VpnTunnel,
                    CustomNetworkProfile = BuildVpnCustomProfile(isolation.CustomNetworkProfile, rawValue),
                });

            case "app-bridge-adapter":
                scope = "user";
                if (IsClearToken(rawValue))
                {
                    return WithoutAppAdapter(current, warnings, static custom => custom with { ExternalAdapterName = null });
                }

                return WithAppIsolation(current, warnings, isolation => isolation with
                {
                    NetworkMode = NetworkIsolationMode.Transparent,
                    CustomNetworkProfile = BuildBridgeCustomProfile(isolation.CustomNetworkProfile, rawValue),
                });

            case "app-clipboard":
            {
                scope = "user";
                ClipboardMode mode = CliValueParsers.ParseClipboardMode(rawValue, "settings set", key);
                return WithAppIsolation(current, warnings, isolation => isolation with { ClipboardMode = mode });
            }

            case "app-gpu":
            {
                scope = "user";
                GpuMode mode = CliValueParsers.ParseGpuMode(rawValue, "settings set", allowSpecific: false, key);
                return WithAppIsolation(current, warnings, isolation => isolation with { GpuMode = mode });
            }

            case "app-border-color":
            {
                scope = "user";
                string accentHex = CliValueParsers.ValidateHexBorderColor(rawValue, "settings set", key);
                return WithAppIsolation(current, warnings, isolation => isolation with { BorderAccentHex = accentHex });
            }

            default:
                throw UnknownSettingKey(key, "settings set");
        }
    }

    /// <summary>
    /// Changes one isolation value for apps. Apps stop following the sandbox defaults, because the value would have no
    /// effect otherwise.
    /// </summary>
    private static SandvisorGlobalSettings WithAppIsolation(
        SandvisorGlobalSettings current,
        List<string> warnings,
        Func<AppIsolationDefaults, AppIsolationDefaults> change)
    {
        if (!current.EffectiveAppDefaults.UseSeparateIsolation)
        {
            warnings.Add(
                "Apps now use their own network, clipboard, GPU, and border values instead of the sandbox defaults. Run 'sandvisor settings set app-isolation sandbox' to undo this.");
        }

        SandvisorGlobalSettings separate = current.WithSeparateAppIsolation();
        AppDefaultSettings defaults = separate.EffectiveAppDefaults;
        return separate with { AppDefaults = defaults with { Isolation = change(defaults.Isolation!) } };
    }

    /// <summary>
    /// Clears an adapter for apps. Nothing changes when apps use no such adapter now.
    /// </summary>
    private static SandvisorGlobalSettings WithoutAppAdapter(
        SandvisorGlobalSettings current,
        List<string> warnings,
        Func<NetworkProfileConfig, NetworkProfileConfig> clear) =>
        current.WithAppIsolationApplied().DefaultCustomNetworkProfile is { } applied && clear(applied) != applied
            ? WithAppIsolation(current, warnings, isolation => isolation with
            {
                CustomNetworkProfile = isolation.CustomNetworkProfile is { } custom ? clear(custom) : null,
            })
            : current;

    private static List<CliSettingEntryDto> BuildEntries(SandvisorGlobalSettings s) =>
    [
        .. BuildSandboxEntries(s),
        .. BuildAppEntries(s.EffectiveAppDefaults, s.WithAppIsolationApplied()),
        new("context-menu-installed", s.ModernContextMenuInstalled ? "true" : "false", "readonly", false),
    ];

    private static CliSettingEntryDto[] BuildAppEntries(AppDefaultSettings defaults, SandvisorGlobalSettings applied) =>
    [
        new("app-launch-mode", defaults.LaunchMode.ToString().ToLowerInvariant(), "user", true),
        new("app-reclick", FormatReclickMode(defaults.ReclickMode), "user", true),
        new("app-behavior-monitoring", defaults.EnableBehaviorMonitoring ? "true" : "false", "user", true),
        new("app-desktop-shortcut", defaults.CreateDesktopShortcut ? "true" : "false", "user", true),
        new("app-start-menu-shortcut", defaults.CreateStartMenuShortcut ? "true" : "false", "user", true),
        new("app-isolation", defaults.UseSeparateIsolation ? "separate" : "sandbox", "user", true),
        new("app-network", CliValueParsers.FormatNetworkModeCli(applied.DefaultNetworkMode), "user", true),
        new("app-vpn-adapter", applied.DefaultCustomNetworkProfile?.VpnAdapterName ?? applied.DefaultCustomNetworkProfile?.VpnAdapterId ?? "", "user", true),
        new("app-bridge-adapter", applied.DefaultCustomNetworkProfile?.ExternalAdapterName ?? "", "user", true),
        new("app-clipboard", CliValueParsers.FormatClipboardModeCli(applied.DefaultClipboardMode), "user", true),
        new("app-gpu", CliValueParsers.FormatGpuModeCli(applied.DefaultGpuMode), "user", true),
        new("app-border-color", applied.DefaultBorderAccentHex, "user", true),
    ];

    private static string FormatReclickMode(AppReclickPreference mode) => mode switch
    {
        AppReclickPreference.FocusExisting => "focus",
        AppReclickPreference.LaunchNewInstance or AppReclickPreference.OpenWindowInSameSandbox => "new",
        _ => "ask",
    };

    private static CliSettingEntryDto[] BuildSandboxEntries(SandvisorGlobalSettings s) =>
    [
        new("data-root", s.DataRootPath, "admin", true),
        new("warm-standby", s.EnableWarmStandby ? "true" : "false", "admin", true),
        new("log-level", s.LogLevel, "admin", true),
        new("behavior-monitoring", s.EnableBehaviorMonitoring ? "true" : "false", "admin", true),
        new("api-hooking", s.EnableApiHooking ? "true" : "false", "admin", true),
        new("max-telemetry-mb", s.MaxTelemetryStorageMb.ToString(CultureInfo.InvariantCulture), "admin", true),
        new("max-ephemeral-history", s.MaxRetainedEphemeralTelemetryCount.ToString(CultureInfo.InvariantCulture), "admin", true),
        new("max-activity-mb", s.MaxActivityStorageMb.ToString(CultureInfo.InvariantCulture), "admin", true),
        new("template-cpu", s.TemplateProcessorCount.ToString(CultureInfo.InvariantCulture), "admin", true),
        new("template-memory-mb", s.TemplateMemoryLimitMb.ToString(CultureInfo.InvariantCulture), "admin", true),
        new("template-network", CliValueParsers.FormatNetworkModeCli(s.TemplateNetworkMode), "admin", true),
        new("template-vpn-adapter", s.TemplateCustomNetworkProfile?.VpnAdapterName ?? s.TemplateCustomNetworkProfile?.VpnAdapterId ?? "", "admin", true),
        new("template-bridge-adapter", s.TemplateCustomNetworkProfile?.ExternalAdapterName ?? "", "admin", true),
        new("template-clipboard", CliValueParsers.FormatClipboardModeCli(s.TemplateClipboardMode), "admin", true),
        new("template-trim-background-services", s.TemplateTrimBackgroundServices ? "true" : "false", "admin", true),
        new("template-disable-smart-app-control", s.TemplateDisableSmartAppControl ? "true" : "false", "admin", true),
        new("template-username", s.TemplateGuestUsername, "admin", true),
        new("default-template", s.DefaultTemplateId ?? "", "user", true),
        new("default-lifecycle", s.DefaultLifecycleMode.ToString().ToLowerInvariant(), "user", true),
        new("default-network", CliValueParsers.FormatNetworkModeCli(s.DefaultNetworkMode), "user", true),
        new("default-vpn-adapter", s.DefaultCustomNetworkProfile?.VpnAdapterName ?? s.DefaultCustomNetworkProfile?.VpnAdapterId ?? "", "user", true),
        new("default-bridge-adapter", s.DefaultCustomNetworkProfile?.ExternalAdapterName ?? "", "user", true),
        new("default-border-color", s.DefaultBorderAccentHex, "user", true),
        new("process-exit-grace-seconds", s.ProcessExitGracePeriodSeconds.ToString(CultureInfo.InvariantCulture), "user", true),
        new("ui-language", s.UiLanguage, "user", true),
        new("ui-theme", s.UiTheme, "user", true),
        new("default-cpu", s.DefaultProcessorCount.ToString(CultureInfo.InvariantCulture), "user", true),
        new("default-memory-mb", s.DefaultMemoryLimitMb.ToString(CultureInfo.InvariantCulture), "user", true),
        new("default-gpu", CliValueParsers.FormatGpuModeCli(s.DefaultGpuMode), "user", true),
        new("default-clipboard", CliValueParsers.FormatClipboardModeCli(s.DefaultClipboardMode), "user", true),
        new("default-drop-location", s.DefaultDropLocation, "user", true),
        new("default-disable-windows-security", s.DefaultDisableWindowsSecurity ? "true" : "false", "user", true),
        new("toast-position", s.ToastPosition, "user", true),
        new("animations", s.EnableAnimations ? "true" : "false", "user", true),
        new("sidebar-mica", s.EnableSidebarMica ? "true" : "false", "user", true),
        new("keep-windows-in-background", s.KeepSandboxWindowsInBackground ? "true" : "false", "user", true),
        new("home-file-delivery", DesktopAppActivator.FormatDeliveryModeCliValue(s.HomeFileDeliveryMode), "user", true),
        new("host-proxy-mode", s.HostProxyMode.ToString().ToLowerInvariant(), "user", true),
        new("host-custom-proxy-url", s.HostCustomProxyUrl ?? "", "user", true),
    ];

    private static NetworkProfileConfig BuildVpnCustomProfile(NetworkProfileConfig? existing, string rawAdapter)
    {
        string trimmed = rawAdapter.Trim();
        ResolvedHostVpnAdapter? resolved = HostVpnAdapterDiscovery.ResolveAdapterBinding(trimmed, trimmed);
        return new NetworkProfileConfig(
            Mode: NetworkIsolationMode.VpnTunnel,
            ExternalAdapterName: existing?.ExternalAdapterName,
            WhitelistRules: existing?.WhitelistRules,
            PortMappings: existing?.PortMappings,
            VpnAdapterId: resolved?.Id ?? trimmed,
            VpnAdapterName: resolved?.Name ?? trimmed);
    }

    private static NetworkProfileConfig BuildBridgeCustomProfile(NetworkProfileConfig? existing, string rawAdapter)
    {
        return new NetworkProfileConfig(
            Mode: NetworkIsolationMode.Transparent,
            ExternalAdapterName: rawAdapter.Trim(),
            WhitelistRules: existing?.WhitelistRules,
            PortMappings: existing?.PortMappings,
            VpnAdapterId: existing?.VpnAdapterId,
            VpnAdapterName: existing?.VpnAdapterName);
    }

    private static string ValidateUiLanguage(string raw)
    {
        string trimmed = raw.Trim();
        if (string.Equals(trimmed, "auto", StringComparison.OrdinalIgnoreCase))
        {
            return "auto";
        }

        for (int i = 0; i < SandvisorLocalizer.SupportedLanguageCodes.Count; i++)
        {
            string supported = SandvisorLocalizer.SupportedLanguageCodes[i];
            if (string.Equals(supported, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return supported;
            }
        }

        throw CliException.Usage(
            $"Invalid 'ui-language' value '{raw}'. Valid values: auto, {string.Join(", ", SandvisorLocalizer.SupportedLanguageCodes)}.",
            command: "settings set");
    }

    private static int ParseIntRange(string raw, int min, int max, string key)
    {
        if (!int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int value)
            || value < min
            || value > max)
        {
            throw CliException.Usage(
                $"Invalid value '{raw}' for '{key}'. Expected an integer between {min} and {max}.",
                command: "settings set");
        }

        return value;
    }

    private static bool IsClearToken(string raw)
    {
        string trimmed = raw.Trim();
        return string.IsNullOrEmpty(trimmed)
            || string.Equals(trimmed, "none", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "clear", StringComparison.OrdinalIgnoreCase);
    }

    private static CliException UnknownSettingKey(string key, string commandContext)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(key, s_allKeys);
        string hint = suggestion is not null
            ? $"Did you mean '{suggestion}'? Run 'sandvisor settings get' to see all valid keys."
            : "Run 'sandvisor settings get' to see all valid keys.";
        return CliException.Usage($"Unknown setting key '{key}'.", hint: hint, command: commandContext);
    }

    private static CliException UnknownSubcommand(string sub) =>
        CliArgumentParser.UnknownSubcommand("settings", sub, s_subcommands);
}
