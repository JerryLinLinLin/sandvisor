using Sandvisor.Core.Models;

namespace Sandvisor.Core.Software;

/// <summary>
/// Identifies template apps that the user has not saved yet, and finds the saved app for an inventory entry.
/// </summary>
public static class SandboxAppIdentity
{
    private const int MaxAutoIdLength = 56;

    /// <summary>
    /// Returns the ID of an app that is not saved yet. It is the same for every Windows user, so it is never saved:
    /// the service assigns a new ID when the app is first saved.
    /// </summary>
    public static string BuildAutoAppId(string templateId, string appKey)
    {
        string safe = WingetIdValidator.SanitizeIconKey($"{templateId}-{appKey}");
        return safe.Length <= MaxAutoIdLength ? $"app-{safe}" : $"app-{safe[..MaxAutoIdLength]}";
    }

    /// <summary>
    /// Maps the auto ID of every app that <paramref name="ownerSid"/> saved to the ID of the saved app. A sandbox that
    /// was started before the app was saved still carries the auto ID. When several copies of an app are saved, the
    /// first one is the original.
    /// </summary>
    public static Dictionary<string, string> MapAutoIdsToSavedApps(IReadOnlyList<SandboxAppEntry>? savedApps, string? ownerSid)
    {
        var savedIdsByAutoId = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < (savedApps?.Count ?? 0); i++)
        {
            SandboxAppEntry app = savedApps![i];
            if (string.Equals(app.OwnerSid, ownerSid, StringComparison.OrdinalIgnoreCase))
            {
                savedIdsByAutoId.TryAdd(BuildAutoAppId(app.TemplateId, app.AppKey), app.Id);
            }
        }

        return savedIdsByAutoId;
    }

    /// <summary>
    /// Returns <paramref name="running"/> with the auto IDs of saved apps replaced by their saved IDs.
    /// </summary>
    public static RunningSandboxInfo WithSavedAppIds(RunningSandboxInfo running, Dictionary<string, string> savedIdsByAutoId)
    {
        ArgumentNullException.ThrowIfNull(running);
        ArgumentNullException.ThrowIfNull(savedIdsByAutoId);

        if (savedIdsByAutoId.Count == 0 || running.LaunchedAppId is null)
        {
            return running;
        }

        return running with
        {
            LaunchedAppId = savedIdsByAutoId.GetValueOrDefault(running.LaunchedAppId, running.LaunchedAppId),
            ActiveAppIds = running.ActiveAppIds is { } activeIds
                ? [.. activeIds.Select(id => savedIdsByAutoId.GetValueOrDefault(id, id))]
                : null,
        };
    }

    /// <summary>
    /// Returns, for each inventory entry, whether the user already has it on the Apps page or hid it.
    /// </summary>
    public static bool[] FindSavedApps(
        string templateId,
        IReadOnlyList<TemplateSoftwareEntry> inventory,
        IReadOnlyList<SandboxAppEntry>? savedApps)
    {
        ArgumentNullException.ThrowIfNull(inventory);

        List<SandboxAppEntry> saved = savedApps is null
            ? []
            : [.. savedApps.Where(app => string.Equals(app.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))];
        var savedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < saved.Count; i++)
        {
            savedKeys.Add(saved[i].AppKey);
            if (!string.IsNullOrWhiteSpace(saved[i].WingetId))
            {
                savedKeys.Add(GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(saved[i].WingetId, saved[i].DisplayName));
            }
        }

        int[] matches = TemplateSoftwareMerger.MatchSameApps(
            [.. inventory.Select(static entry => new SoftwareIdentity(entry.WingetId, entry.DisplayName))],
            [.. saved.Select(static app => new SoftwareIdentity(app.WingetId, app.DisplayName))]);
        bool[] isSaved = new bool[inventory.Count];
        for (int i = 0; i < inventory.Count; i++)
        {
            isSaved[i] = matches[i] >= 0
                || savedKeys.Contains(GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(inventory[i].WingetId, inventory[i].DisplayName));
        }

        return isSaved;
    }
}
