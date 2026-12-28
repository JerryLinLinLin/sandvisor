using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Cli.Infrastructure;

internal static class ResourceResolver
{
    private const int MinGeneratedHexSuffixLength = 8;
    private const int MaxGeneratedHexSuffixLength = 32;

    public static bool IsCanonicalSandboxId(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        string trimmed = input.Trim();
        if (!ResourceIdValidator.IsValidId(trimmed))
        {
            return false;
        }

        if (trimmed.StartsWith("sbx-", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("eph-", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("maint-", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("sb-", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed.Length > 3;
        }

        return IsPureHexSpan(trimmed.AsSpan(), minLength: 12, maxLength: 12, allowUppercase: false);
    }

    public static bool IsGeneratedCanonicalSandboxId(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return false;
        }

        string trimmed = input.Trim();
        if (!ResourceIdValidator.IsValidId(trimmed))
        {
            return false;
        }

        if (HasPrefixedHexSuffix(trimmed, "sbx-")
            || HasPrefixedHexSuffix(trimmed, "eph-")
            || HasPrefixedHexSuffix(trimmed, "sb-"))
        {
            return true;
        }

        if (trimmed.StartsWith("maint-", StringComparison.OrdinalIgnoreCase))
        {
            return IsGeneratedCanonicalTemplateId(trimmed[6..]);
        }

        return IsPureHexSpan(trimmed.AsSpan(), minLength: 12, maxLength: 12, allowUppercase: false);
    }

    public static bool IsCanonicalTemplateId(string input) =>
        !string.IsNullOrWhiteSpace(input)
        && ResourceIdValidator.IsValidId(input.Trim())
        && input.Trim().StartsWith("tpl-", StringComparison.OrdinalIgnoreCase)
        && input.Trim().Length > 4;

    public static bool IsGeneratedCanonicalTemplateId(string input) =>
        !string.IsNullOrWhiteSpace(input)
        && ResourceIdValidator.IsValidId(input.Trim())
        && HasPrefixedHexSuffix(input.Trim(), "tpl-");

    public static bool IsCanonicalBaseImageId(string input) =>
        !string.IsNullOrWhiteSpace(input)
        && ResourceIdValidator.IsValidId(input.Trim())
        && input.Trim().StartsWith("base-", StringComparison.OrdinalIgnoreCase)
        && input.Trim().Length > 5;

    public static bool IsGeneratedCanonicalBaseImageId(string input) =>
        !string.IsNullOrWhiteSpace(input)
        && ResourceIdValidator.IsValidId(input.Trim())
        && HasPrefixedHexSuffix(input.Trim(), "base-");

    public static bool IsCanonicalSnapshotId(string input) =>
        !string.IsNullOrWhiteSpace(input)
        && ResourceIdValidator.IsValidId(input.Trim())
        && input.Trim().StartsWith("snap-", StringComparison.OrdinalIgnoreCase)
        && input.Trim().Length > 5;

    public static bool IsGeneratedCanonicalSnapshotId(string input) =>
        !string.IsNullOrWhiteSpace(input)
        && ResourceIdValidator.IsValidId(input.Trim())
        && HasPrefixedHexSuffix(input.Trim(), "snap-");

    private static bool HasPrefixedHexSuffix(string value, string prefix)
    {
        if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return IsPureHexSpan(
            value.AsSpan(prefix.Length),
            MinGeneratedHexSuffixLength,
            MaxGeneratedHexSuffixLength,
            allowUppercase: true);
    }

    private static bool IsPureHexSpan(ReadOnlySpan<char> span, int minLength, int maxLength, bool allowUppercase)
    {
        if (span.Length < minLength || span.Length > maxLength)
        {
            return false;
        }

        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            bool isLowerHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            bool isUpperHex = allowUppercase && c >= 'A' && c <= 'F';
            if (!isLowerHex && !isUpperHex)
            {
                return false;
            }
        }

        return true;
    }

    public static async Task<string> ResolveSandboxIdForDirectCommandAsync(
        string idOrName,
        CliIpcClient ipc,
        string commandContext,
        CancellationToken cancellationToken)
    {
        string trimmed = idOrName.Trim();
        if (IsGeneratedCanonicalSandboxId(trimmed))
        {
            return trimmed;
        }

        IpcResponse status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);
        string? resolved = TryResolveSandboxIdFromStatus(trimmed, status, commandContext);
        if (resolved is not null)
        {
            return resolved;
        }

        bool hasHiddenResources = !status.HasAdminAccess
            && (status.HasOtherUsersResources || status.HasOtherUsersRunningSandboxes || status.HasActiveTemplateMaintenance);
        if (hasHiddenResources && await ipc.TryEnsureAdminLeaseAsync(commandContext, cancellationToken).ConfigureAwait(false))
        {
            status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);
            return ResolveSandboxIdFromStatus(trimmed, status, commandContext, allowHiddenDispatch: false);
        }

        if (hasHiddenResources && IsCanonicalSandboxId(trimmed))
        {
            return trimmed;
        }

        string hint = hasHiddenResources
            ? "Run 'sandvisor sandbox list' to see your sandboxes, or pass --elevate to resolve sandboxes owned by other users."
            : "Run 'sandvisor sandbox list' to see available sandboxes.";
        throw CliException.NotFound($"Sandbox '{trimmed}' was not found.", hint: hint, command: commandContext);
    }

    public static async Task<string> ResolveTelemetrySandboxIdAsync(
        string idOrName,
        CliIpcClient ipc,
        string commandContext,
        CancellationToken cancellationToken)
    {
        string trimmed = idOrName.Trim();
        if (IsGeneratedCanonicalSandboxId(trimmed))
        {
            return trimmed;
        }

        IpcResponse status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);
        string? resolved = TryResolveSandboxIdFromStatus(trimmed, status, commandContext);
        if (resolved is not null)
        {
            return resolved;
        }

        string? archivedMatch = await TryResolveTelemetrySandboxIdFromOverviewAsync(
            trimmed,
            ipc,
            commandContext,
            cancellationToken).ConfigureAwait(false);
        if (archivedMatch is not null)
        {
            return archivedMatch;
        }

        bool hasHiddenResources = !status.HasAdminAccess
            && (status.HasOtherUsersResources || status.HasOtherUsersRunningSandboxes || status.HasActiveTemplateMaintenance);
        if (hasHiddenResources && await ipc.TryEnsureAdminLeaseAsync(commandContext, cancellationToken).ConfigureAwait(false))
        {
            status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);
            resolved = TryResolveSandboxIdFromStatus(trimmed, status, commandContext);
            if (resolved is not null)
            {
                return resolved;
            }

            archivedMatch = await TryResolveTelemetrySandboxIdFromOverviewAsync(
                trimmed,
                ipc,
                commandContext,
                cancellationToken).ConfigureAwait(false);
            if (archivedMatch is not null)
            {
                return archivedMatch;
            }
        }

        if (hasHiddenResources && IsCanonicalSandboxId(trimmed))
        {
            return trimmed;
        }

        string hint = hasHiddenResources
            ? "Run 'sandvisor telemetry list' to see available sandboxes and behavior history, or pass --elevate for other users' records."
            : "Run 'sandvisor telemetry list' to see available sandboxes and behavior history.";
        throw CliException.NotFound($"Sandbox or behavior record '{trimmed}' was not found.", hint: hint, command: commandContext);
    }

    private static async Task<string?> TryResolveTelemetrySandboxIdFromOverviewAsync(
        string trimmed,
        CliIpcClient ipc,
        string commandContext,
        CancellationToken cancellationToken)
    {
        IpcResponse overviewResponse = await ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetTelemetryOverview),
            commandContext,
            cancellationToken).ConfigureAwait(false);
        if (!overviewResponse.Success || overviewResponse.TelemetryOverview?.Items is null)
        {
            return null;
        }

        IReadOnlyList<TelemetrySandboxOverviewItem> items = overviewResponse.TelemetryOverview.Items;
        for (int i = 0; i < items.Count; i++)
        {
            if (string.Equals(items[i].SandboxId, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return items[i].SandboxId;
            }
        }

        var matched = new List<(string Id, string Name)>();
        for (int i = 0; i < items.Count; i++)
        {
            string? name = items[i].SandboxName;
            if (!string.IsNullOrWhiteSpace(name)
                && string.Equals(name, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                matched.Add((items[i].SandboxId, name));
            }
        }

        if (matched.Count == 1)
        {
            return matched[0].Id;
        }

        if (matched.Count > 1)
        {
            string candidates = string.Join(", ", matched.Select(static m => $"{m.Id} ({m.Name})"));
            throw CliException.Usage(
                $"Behavior record name '{trimmed}' is ambiguous. Matching records: {candidates}.",
                hint: "Specify an exact sandbox ID instead.",
                command: commandContext);
        }

        return null;
    }

    public static string ResolveSandboxIdFromStatus(
        string idOrName,
        IpcResponse status,
        string commandContext,
        bool allowHiddenDispatch)
    {
        string trimmed = idOrName.Trim();
        string? resolved = TryResolveSandboxIdFromStatus(trimmed, status, commandContext);
        if (resolved is not null)
        {
            return resolved;
        }

        // Preserve hidden cross-user / maintenance ElevationRequired semantics strictly for canonical sandbox IDs.
        if (allowHiddenDispatch
            && !status.HasAdminAccess
            && (status.HasOtherUsersResources || status.HasOtherUsersRunningSandboxes || status.HasActiveTemplateMaintenance)
            && IsCanonicalSandboxId(trimmed))
        {
            return trimmed;
        }

        throw CliException.NotFound(
            $"Sandbox '{trimmed}' was not found.",
            hint: "Run 'sandvisor sandbox list' to see available sandboxes.",
            command: commandContext);
    }

    public static async Task<string> ResolveTemplateIdForDirectCommandAsync(
        string idOrName,
        CliIpcClient ipc,
        string commandContext,
        CancellationToken cancellationToken)
    {
        string trimmed = idOrName.Trim();
        if (IsGeneratedCanonicalTemplateId(trimmed))
        {
            return trimmed;
        }

        IpcResponse status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);
        return ResolveTemplateIdFromStatus(trimmed, status, commandContext);
    }

    public static string ResolveTemplateIdFromStatus(
        string idOrName,
        IpcResponse status,
        string commandContext)
    {
        string trimmed = idOrName.Trim();
        IReadOnlyList<SoftwareTemplateRecord> templates = status.State?.Templates ?? [];

        for (int i = 0; i < templates.Count; i++)
        {
            if (string.Equals(templates[i].Id, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return templates[i].Id;
            }
        }

        var matched = new List<SoftwareTemplateRecord>();
        for (int i = 0; i < templates.Count; i++)
        {
            if (string.Equals(templates[i].Name, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                matched.Add(templates[i]);
            }
        }

        if (matched.Count == 1)
        {
            return matched[0].Id;
        }

        if (matched.Count > 1)
        {
            string candidates = string.Join(", ", matched.Select(t => $"{t.Id} ({t.Name})"));
            throw CliException.Usage(
                $"Template name '{trimmed}' is ambiguous. Matching templates: {candidates}.",
                hint: "Specify an exact template ID instead.",
                command: commandContext);
        }

        throw CliException.NotFound(
            $"Software template '{trimmed}' was not found.",
            hint: "Run 'sandvisor template list' to see available templates.",
            command: commandContext);
    }

    public static async Task<string> ResolveBaseImageIdForDirectCommandAsync(
        string idOrName,
        CliIpcClient ipc,
        string commandContext,
        CancellationToken cancellationToken)
    {
        string trimmed = idOrName.Trim();
        if (IsGeneratedCanonicalBaseImageId(trimmed))
        {
            return trimmed;
        }

        IpcResponse status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);
        return ResolveBaseImageIdFromStatus(trimmed, status, commandContext);
    }

    public static string ResolveBaseImageIdFromStatus(
        string idOrName,
        IpcResponse status,
        string commandContext)
    {
        string trimmed = idOrName.Trim();
        IReadOnlyList<BaseImageRecord> images = status.State?.BaseImages ?? [];

        for (int i = 0; i < images.Count; i++)
        {
            if (string.Equals(images[i].Id, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return images[i].Id;
            }
        }

        var matched = new List<BaseImageRecord>();
        for (int i = 0; i < images.Count; i++)
        {
            if (string.Equals(images[i].Name, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                matched.Add(images[i]);
            }
        }

        if (matched.Count == 1)
        {
            return matched[0].Id;
        }

        if (matched.Count > 1)
        {
            string candidates = string.Join(", ", matched.Select(b => $"{b.Id} ({b.Name})"));
            throw CliException.Usage(
                $"Base image name '{trimmed}' is ambiguous. Matching base images: {candidates}.",
                hint: "Specify an exact base image ID instead.",
                command: commandContext);
        }

        throw CliException.NotFound(
            $"Base image '{trimmed}' was not found.",
            hint: "Run 'sandvisor image list' to see available base images.",
            command: commandContext);
    }

    public static async Task<(string SandboxId, string SnapshotId)> ResolveSandboxAndSnapshotIdsAsync(
        string sandboxIdOrName,
        string snapshotIdOrName,
        CliIpcClient ipc,
        string commandContext,
        CancellationToken cancellationToken)
    {
        string trimmedSandbox = sandboxIdOrName.Trim();
        string trimmedSnapshot = snapshotIdOrName.Trim();

        if (IsGeneratedCanonicalSandboxId(trimmedSandbox) && IsGeneratedCanonicalSnapshotId(trimmedSnapshot))
        {
            return (trimmedSandbox, trimmedSnapshot);
        }

        IpcResponse status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);
        string? resolvedSandboxId = TryResolveSandboxIdFromStatus(trimmedSandbox, status, commandContext);
        SandboxProfile? profile = resolvedSandboxId is not null ? FindSandboxProfile(status, resolvedSandboxId) : null;

        bool hasHiddenResources = !status.HasAdminAccess
            && (status.HasOtherUsersResources || status.HasOtherUsersRunningSandboxes);

        if (resolvedSandboxId is null || (profile is null && !IsGeneratedCanonicalSnapshotId(trimmedSnapshot)))
        {
            if (hasHiddenResources)
            {
                bool elevated = await ipc.TryEnsureAdminLeaseAsync(commandContext, cancellationToken).ConfigureAwait(false);
                if (elevated)
                {
                    status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);
                    resolvedSandboxId = ResolveSandboxIdFromStatus(trimmedSandbox, status, commandContext, allowHiddenDispatch: false);
                    profile = FindSandboxProfile(status, resolvedSandboxId);
                }
                else if (IsCanonicalSandboxId(trimmedSandbox))
                {
                    if (IsGeneratedCanonicalSnapshotId(trimmedSnapshot))
                    {
                        return (trimmedSandbox, trimmedSnapshot);
                    }

                    throw CliException.ElevationRequired(
                        $"Sandbox '{trimmedSandbox}' is not accessible under your standard user account.",
                        command: commandContext);
                }
            }

            if (resolvedSandboxId is null)
            {
                string hint = hasHiddenResources
                    ? "Run 'sandvisor sandbox list' to see your sandboxes, or pass --elevate to access sandboxes owned by other users."
                    : "Run 'sandvisor sandbox list' to see available sandboxes.";
                throw CliException.NotFound($"Sandbox '{trimmedSandbox}' was not found.", hint: hint, command: commandContext);
            }
        }

        if (IsGeneratedCanonicalSnapshotId(trimmedSnapshot))
        {
            return (resolvedSandboxId, trimmedSnapshot);
        }

        if (profile is null)
        {
            throw CliException.NotFound(
                $"Sandbox '{resolvedSandboxId}' was not found.",
                command: commandContext);
        }

        for (int i = 0; i < profile.Snapshots.Count; i++)
        {
            if (string.Equals(profile.Snapshots[i].Id, trimmedSnapshot, StringComparison.OrdinalIgnoreCase))
            {
                return (resolvedSandboxId, profile.Snapshots[i].Id);
            }
        }

        var matchedSnapshots = new List<SnapshotRecord>();
        for (int i = 0; i < profile.Snapshots.Count; i++)
        {
            if (string.Equals(profile.Snapshots[i].Name, trimmedSnapshot, StringComparison.OrdinalIgnoreCase))
            {
                matchedSnapshots.Add(profile.Snapshots[i]);
            }
        }

        if (matchedSnapshots.Count == 1)
        {
            return (resolvedSandboxId, matchedSnapshots[0].Id);
        }

        if (matchedSnapshots.Count > 1)
        {
            string candidates = string.Join(", ", matchedSnapshots.Select(s => $"{s.Id} ({s.Name})"));
            throw CliException.Usage(
                $"Snapshot name '{trimmedSnapshot}' on sandbox '{resolvedSandboxId}' is ambiguous. Matching snapshots: {candidates}.",
                hint: "Specify an exact snapshot ID instead.",
                command: commandContext);
        }

        throw CliException.NotFound(
            $"Snapshot '{trimmedSnapshot}' was not found on sandbox '{resolvedSandboxId}'.",
            hint: $"Run 'sandvisor snapshot list {resolvedSandboxId}' to see available snapshots.",
            command: commandContext);
    }

    public static async Task<(string SandboxId, IpcResponse Status, SandboxProfile? Profile, RunningSandboxInfo? Running)>
        ResolveSandboxDetailsWithElevationAsync(
            string idOrName,
            CliIpcClient ipc,
            string commandContext,
            CancellationToken cancellationToken,
            bool rejectMaintenance = false)
    {
        string trimmed = idOrName.Trim();
        IpcResponse status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);

        string? sandboxId = TryResolveSandboxIdFromStatus(trimmed, status, commandContext);
        SandboxProfile? profile = sandboxId is not null ? FindSandboxProfile(status, sandboxId) : null;
        RunningSandboxInfo? running = sandboxId is not null ? FindRunningSandbox(status, sandboxId) : null;

        if (profile is null && running is null)
        {
            bool hasHiddenResources = !status.HasAdminAccess
                && (status.HasOtherUsersResources || status.HasOtherUsersRunningSandboxes || status.HasActiveTemplateMaintenance);

            if (hasHiddenResources)
            {
                bool elevated = await ipc.TryEnsureAdminLeaseAsync(commandContext, cancellationToken).ConfigureAwait(false);
                if (elevated)
                {
                    status = await FetchStatusAsync(ipc, commandContext, cancellationToken).ConfigureAwait(false);
                    sandboxId = ResolveSandboxIdFromStatus(trimmed, status, commandContext, allowHiddenDispatch: false);
                    profile = FindSandboxProfile(status, sandboxId);
                    running = FindRunningSandbox(status, sandboxId);
                }
                else if (IsCanonicalSandboxId(trimmed))
                {
                    throw CliException.ElevationRequired(
                        $"Sandbox '{trimmed}' is not accessible under your standard user account.",
                        command: commandContext);
                }
            }

            if (profile is null && running is null)
            {
                string hint = hasHiddenResources
                    ? "Run 'sandvisor sandbox list' to see your sandboxes, or pass --elevate to inspect sandboxes owned by other users."
                    : "Run 'sandvisor sandbox list' to see available sandboxes.";
                throw CliException.NotFound(
                    $"Sandbox '{trimmed}' was not found.",
                    hint: hint,
                    command: commandContext);
            }
        }

        if (rejectMaintenance && sandboxId!.StartsWith("maint-", StringComparison.OrdinalIgnoreCase))
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.PreconditionFailed,
                $"Template maintenance session '{sandboxId}' does not support '{commandContext}'.",
                command: commandContext);
        }

        return (sandboxId!, status, profile, running);
    }

    private static string? TryResolveSandboxIdFromStatus(
        string trimmed,
        IpcResponse status,
        string commandContext)
    {
        IReadOnlyList<SandboxProfile> persisted = status.State?.Sandboxes ?? [];
        IReadOnlyList<RunningSandboxInfo> running = status.RunningSandboxes ?? [];

        for (int i = 0; i < persisted.Count; i++)
        {
            if (string.Equals(persisted[i].Id, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return persisted[i].Id;
            }
        }

        for (int i = 0; i < running.Count; i++)
        {
            if (string.Equals(running[i].SandboxId, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return running[i].SandboxId;
            }
        }

        var matched = new List<(string Id, string Name)>();
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < persisted.Count; i++)
        {
            if (string.Equals(persisted[i].Name, trimmed, StringComparison.OrdinalIgnoreCase)
                && seenIds.Add(persisted[i].Id))
            {
                matched.Add((persisted[i].Id, persisted[i].Name));
            }
        }

        for (int i = 0; i < running.Count; i++)
        {
            if (string.Equals(running[i].Name, trimmed, StringComparison.OrdinalIgnoreCase)
                && seenIds.Add(running[i].SandboxId))
            {
                matched.Add((running[i].SandboxId, running[i].Name));
            }
        }

        if (matched.Count == 1)
        {
            return matched[0].Id;
        }

        if (matched.Count > 1)
        {
            string candidates = string.Join(", ", matched.Select(m => $"{m.Id} ({m.Name})"));
            throw CliException.Usage(
                $"Sandbox name '{trimmed}' is ambiguous. Matching sandboxes: {candidates}.",
                hint: "Specify an exact sandbox ID instead.",
                command: commandContext);
        }

        return null;
    }

    public static async Task<IpcResponse> FetchStatusAsync(
        CliIpcClient ipc,
        string commandContext,
        CancellationToken cancellationToken)
    {
        IpcResponse response = await ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            commandContext,
            cancellationToken).ConfigureAwait(false);
        if (!response.Success)
        {
            throw CliException.FromIpcResponse(response, "Unable to query Sandvisor service.", commandContext);
        }

        return response;
    }

    public static SandboxProfile? FindSandboxProfile(IpcResponse status, string sandboxId)
    {
        IReadOnlyList<SandboxProfile>? sandboxes = status.State?.Sandboxes;
        if (sandboxes is null)
        {
            return null;
        }

        for (int i = 0; i < sandboxes.Count; i++)
        {
            if (string.Equals(sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return sandboxes[i];
            }
        }

        return null;
    }

    public static RunningSandboxInfo? FindRunningSandbox(IpcResponse status, string sandboxId)
    {
        IReadOnlyList<RunningSandboxInfo>? running = status.RunningSandboxes;
        if (running is null)
        {
            return null;
        }

        for (int i = 0; i < running.Count; i++)
        {
            if (string.Equals(running[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return running[i];
            }
        }

        return null;
    }
}
