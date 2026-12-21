using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;

namespace Sandvisor.Cli.Commands;

internal static class NetworkCommand
{
    private static readonly string[] s_subcommands = ["adapters", "vpn-adapters", "set", "acl"];

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "network");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "adapters" => await HandleAdaptersAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "vpn-adapters" => await HandleVpnAdaptersAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "set" => await HandleSetAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "acl" => await HandleAclAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static async Task<int> HandleAdaptersAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "network adapters");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage(
                $"Unexpected positional argument '{parsed.Positionals[0]}'.",
                command: "network adapters");
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.EnumerateHostAdapters),
            "network adapters",
            cancellationToken).ConfigureAwait(false);
        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to enumerate host network adapters.", "network adapters");
        }

        IReadOnlyList<string> adapters = response.HostNetworkAdapters ?? [];
        var dto = new CliNetworkAdaptersDto(adapters, adapters.Count);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("network adapters", dto, CliJsonContext.Default.CliNetworkAdaptersDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < adapters.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(adapters[i]);
            }

            return CliExitCodes.Success;
        }

        if (adapters.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No physical host network adapters detected.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(adapters.Count);
        for (int i = 0; i < adapters.Count; i++)
        {
            rows.Add([adapters[i]]);
        }

        CliTextFormatter.WriteTable(ctx.Output.Stdout, ["ADAPTER"], rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleVpnAdaptersAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs = [new("up-only")];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "network vpn-adapters");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage(
                $"Unexpected positional argument '{parsed.Positionals[0]}'.",
                command: "network vpn-adapters");
        }

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.EnumerateHostVpnAdapters),
            "network vpn-adapters",
            cancellationToken).ConfigureAwait(false);
        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Failed to enumerate host VPN adapters.", "network vpn-adapters");
        }

        IReadOnlyList<HostVpnAdapterInfo> all = response.HostVpnAdapters ?? [];
        bool upOnly = parsed.HasFlag("up-only");
        List<HostVpnAdapterInfo> filtered = upOnly
            ? [.. all.Where(static a => a.IsUp)]
            : [.. all];

        var dto = new CliVpnAdaptersDto(filtered, filtered.Count);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("network vpn-adapters", dto, CliJsonContext.Default.CliVpnAdaptersDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < filtered.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(filtered[i].Name);
            }

            return CliExitCodes.Success;
        }

        if (filtered.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No matching host VPN adapters detected.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(filtered.Count);
        for (int i = 0; i < filtered.Count; i++)
        {
            HostVpnAdapterInfo a = filtered[i];
            rows.Add(
            [
                a.Name,
                a.IsUp ? "up" : "down",
                a.IsLikelyVpn ? "yes" : "no",
                a.HasDefaultRoute ? "yes" : "no",
                a.Ipv4Address ?? "-",
                CliTextFormatter.Truncate(a.Description, 40),
            ]);
        }

        CliTextFormatter.WriteTable(
            ctx.Output.Stdout,
            ["NAME", "STATUS", "LIKELY VPN", "DEFAULT ROUTE", "IPV4", "DESCRIPTION"],
            rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleSetAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("mode", ExpectsValue: true),
            new("vpn-adapter", ExpectsValue: true),
            new("bridge-adapter", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "network set");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli network set <sandbox-id-or-name> --mode <mode> [--vpn-adapter <name-or-id>] [--bridge-adapter <name>]",
                command: "network set");
        }

        string? rawMode = parsed.GetValue("mode");
        if (string.IsNullOrWhiteSpace(rawMode))
        {
            throw CliException.Usage(
                "Option '--mode' is required (air-gapped, internet-only, standard-nat, transparent, vpn-tunnel).",
                command: "network set");
        }

        NetworkIsolationMode mode = CliValueParsers.ParseNetworkMode(rawMode, "network set", "--mode");
        string? vpnAdapter = parsed.GetValue("vpn-adapter");
        string? bridgeAdapter = parsed.GetValue("bridge-adapter");

        (string sandboxId, _, SandboxProfile? profile, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "network set",
                cancellationToken,
                rejectMaintenance: true).ConfigureAwait(false);

        NetworkProfileConfig? existingNet = profile?.Network
            ?? running?.EffectiveNetwork
            ?? (running is not null ? new NetworkProfileConfig(running.NetworkMode) : null);

        if (profile is null && running is not null
            && !CliValueParsers.IsLiveCompatibleEphemeralNetworkSwitch(running.NetworkMode, mode))
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.PreconditionFailed,
                $"Cannot switch running ephemeral sandbox '{sandboxId}' from '{CliValueParsers.FormatNetworkModeCli(running.NetworkMode)}' to '{CliValueParsers.FormatNetworkModeCli(mode)}' without restarting.",
                hint: "Live network switches on running ephemeral sandboxes are supported between air-gapped <-> vpn-tunnel and internet-only <-> standard-nat.",
                command: "network set");
        }

        NetworkProfileConfig updatedNet = CliValueParsers.BuildNetworkProfileWithOverrides(
            existingNet,
            mode,
            vpnAdapter,
            bridgeAdapter,
            "network set");

        return await SendNetworkUpdateAsync(ctx, sandboxId, updatedNet, extraWarnings: null, "network set", cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<int> HandleAclAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli network acl <list|add|remove|clear> <sandbox-id-or-name> ...",
                command: "network acl");
        }

        string action = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return action switch
        {
            "list" => await HandleAclListAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "add" => await HandleAclAddAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "remove" => await HandleAclRemoveAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            "clear" => await HandleAclClearAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw CliException.Usage(
                $"Unknown 'network acl' subcommand '{action}'. Valid subcommands: list, add, remove, clear.",
                command: "network acl"),
        };
    }

    private static async Task<int> HandleAclListAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "network acl list");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli network acl list <sandbox-id-or-name>",
                command: "network acl list");
        }

        (string sandboxId, _, SandboxProfile? profile, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "network acl list",
                cancellationToken).ConfigureAwait(false);

        NetworkProfileConfig network = running?.EffectiveNetwork
            ?? profile?.Network
            ?? new NetworkProfileConfig(running?.NetworkMode ?? NetworkIsolationMode.InternetOnly);

        var dto = new CliNetworkConfigDto(sandboxId, network, RequiresRestart: false, LiveAppliedChanges: null);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("network acl list", dto, CliJsonContext.Default.CliNetworkConfigDto);
            return CliExitCodes.Success;
        }

        IReadOnlyList<NetworkWhitelistRule> rules = network.WhitelistRules ?? [];
        if (ctx.Output.IsQuiet)
        {
            for (int i = 0; i < rules.Count; i++)
            {
                ctx.Output.Stdout.WriteLine(rules[i].Id);
            }

            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine(
            $"Sandbox {sandboxId} | Network mode: {CliValueParsers.FormatNetworkModeCli(network.Mode)} | Whitelist rules: {rules.Count}");
        if (rules.Count == 0)
        {
            ctx.Output.Stdout.WriteLine("No NAT ACL whitelist rules configured.");
            return CliExitCodes.Success;
        }

        var rows = new List<string[]>(rules.Count);
        for (int i = 0; i < rules.Count; i++)
        {
            NetworkWhitelistRule r = rules[i];
            rows.Add([r.Id, r.Protocol, r.RemoteAddressPrefix, r.RemotePorts, r.Description]);
        }

        CliTextFormatter.WriteTable(ctx.Output.Stdout, ["ID", "PROTOCOL", "ADDRESS", "PORTS", "DESCRIPTION"], rows);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleAclAddAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs =
        [
            new("address", ExpectsValue: true),
            new("protocol", ExpectsValue: true),
            new("ports", ExpectsValue: true),
            new("description", ExpectsValue: true),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "network acl add");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli network acl add <sandbox-id-or-name> --address <ipv4-cidr-csv> --protocol <tcp|udp|both|icmp|any> [--ports <ports|*>] [--description <text>]",
                command: "network acl add");
        }

        string? address = parsed.GetValue("address");
        string? protocol = parsed.GetValue("protocol");
        string ports = parsed.GetValue("ports") ?? "*";
        string description = parsed.GetValue("description") ?? string.Empty;

        if (string.IsNullOrWhiteSpace(address))
        {
            throw CliException.Usage("Option '--address' is required (e.g., 192.168.1.0/24 or 10.0.0.5).", command: "network acl add");
        }

        if (string.IsNullOrWhiteSpace(protocol))
        {
            throw CliException.Usage("Option '--protocol' is required (tcp, udp, both, icmp, any).", command: "network acl add");
        }

        if (!WfpIsolationManager.TryValidateWhitelistRule(address, protocol, ports, out string? validationError))
        {
            throw CliException.Usage(
                validationError ?? "Invalid NAT ACL whitelist rule.",
                command: "network acl add");
        }

        (string sandboxId, _, SandboxProfile? profile, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "network acl add",
                cancellationToken,
                rejectMaintenance: true).ConfigureAwait(false);

        NetworkProfileConfig current = profile?.Network
            ?? running?.EffectiveNetwork
            ?? new NetworkProfileConfig(running!.NetworkMode);

        var updatedRules = new List<NetworkWhitelistRule>(current.WhitelistRules ?? []);
        var newRule = new NetworkWhitelistRule(
            Id: "acl-" + Guid.NewGuid().ToString("N")[..8],
            Description: description.Trim(),
            RemoteAddressPrefix: address.Trim(),
            Protocol: protocol.Trim().ToUpperInvariant(),
            RemotePorts: ports.Trim());
        updatedRules.Add(newRule);

        NetworkProfileConfig updatedNetwork = current with { WhitelistRules = updatedRules };
        List<string>? extraWarnings = null;
        if (updatedNetwork.Mode != NetworkIsolationMode.StandardNat)
        {
            extraWarnings =
            [
                $"ACL whitelist rules are enforced only when network mode is 'standard-nat' (current mode: '{CliValueParsers.FormatNetworkModeCli(updatedNetwork.Mode)}').",
            ];
        }

        return await SendNetworkUpdateAsync(ctx, sandboxId, updatedNetwork, extraWarnings, "network acl add", cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<int> HandleAclRemoveAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "network acl remove");
        if (parsed.Positionals.Count != 2)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli network acl remove <sandbox-id-or-name> <rule-id>",
                command: "network acl remove");
        }

        string ruleId = parsed.Positionals[1].Trim();
        (string sandboxId, _, SandboxProfile? profile, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "network acl remove",
                cancellationToken,
                rejectMaintenance: true).ConfigureAwait(false);

        NetworkProfileConfig current = profile?.Network
            ?? running?.EffectiveNetwork
            ?? new NetworkProfileConfig(running!.NetworkMode);

        List<NetworkWhitelistRule> rules = [.. current.WhitelistRules ?? []];
        int removed = rules.RemoveAll(r => string.Equals(r.Id, ruleId, StringComparison.OrdinalIgnoreCase));
        if (removed == 0)
        {
            throw CliException.NotFound(
                $"ACL rule '{ruleId}' was not found on sandbox '{sandboxId}'.",
                hint: $"Run 'sandvisor-cli network acl list {sandboxId}' to see rule IDs.",
                command: "network acl remove");
        }

        NetworkProfileConfig updatedNetwork = current with { WhitelistRules = rules };
        return await SendNetworkUpdateAsync(ctx, sandboxId, updatedNetwork, extraWarnings: null, "network acl remove", cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<int> HandleAclClearAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs = [new("yes", ShortName: "y")];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "network acl clear");
        if (parsed.Positionals.Count != 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli network acl clear <sandbox-id-or-name> [--yes]",
                command: "network acl clear");
        }

        // Check confirmation BEFORE resolving/elevating so we never pop UAC for an unconfirmed clear.
        ctx.Output.EnsureConfirmed(
            parsed.HasFlag("yes"),
            $"clearing all NAT ACL whitelist rules on sandbox '{parsed.Positionals[0].Trim()}'",
            "network acl clear");

        (string sandboxId, _, SandboxProfile? profile, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                parsed.Positionals[0],
                ctx.Ipc,
                "network acl clear",
                cancellationToken,
                rejectMaintenance: true).ConfigureAwait(false);

        NetworkProfileConfig current = profile?.Network
            ?? running?.EffectiveNetwork
            ?? new NetworkProfileConfig(running!.NetworkMode);

        NetworkProfileConfig updatedNetwork = current with { WhitelistRules = [] };
        return await SendNetworkUpdateAsync(ctx, sandboxId, updatedNetwork, extraWarnings: null, "network acl clear", cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<int> SendNetworkUpdateAsync(
        CliContext ctx,
        string sandboxId,
        NetworkProfileConfig network,
        List<string>? extraWarnings,
        string commandContext,
        CancellationToken cancellationToken)
    {
        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateNetworkAcl,
                UpdateNetworkAcl: new UpdateNetworkAclRequest(sandboxId, network)),
            commandContext,
            cancellationToken).ConfigureAwait(false);

        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, $"Failed to update network configuration for '{sandboxId}'.", commandContext);
        }

        NetworkProfileConfig effective = response.Sandbox?.Network ?? network;
        var warnings = new List<string>();
        if (!string.IsNullOrWhiteSpace(response.WarningMessage))
        {
            warnings.Add(response.WarningMessage);
        }

        if (extraWarnings is not null)
        {
            warnings.AddRange(extraWarnings);
        }

        var dto = new CliNetworkConfigDto(
            SandboxId: sandboxId,
            Network: effective,
            RequiresRestart: response.RequiresRestart,
            LiveAppliedChanges: response.LiveAppliedChanges);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(commandContext, dto, CliJsonContext.Default.CliNetworkConfigDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(sandboxId);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"Updated network for '{sandboxId}': mode={CliValueParsers.FormatNetworkModeCli(effective.Mode)}, aclRules={effective.WhitelistRules?.Count ?? 0}."));
        if (response.RequiresRestart)
        {
            ctx.Output.Stdout.WriteLine("Note: Restart the sandbox for network adapter changes to take effect.");
        }

        return CliExitCodes.Success;
    }

    private static CliException UnknownSubcommand(string sub)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(sub, s_subcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor-cli network {suggestion}'? Valid subcommands: {string.Join(", ", s_subcommands)}."
            : $"Valid subcommands: {string.Join(", ", s_subcommands)}.";
        return CliException.Usage($"Unknown 'network' subcommand '{sub}'.", hint: hint, command: "network");
    }
}
