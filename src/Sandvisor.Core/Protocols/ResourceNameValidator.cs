namespace Sandvisor.Core.Protocols;

public static class ResourceNameValidator
{
    public const int MaxLength = 120;

    public static bool TryNormalize(string? rawName, out string normalizedName)
    {
        if (string.IsNullOrWhiteSpace(rawName))
        {
            normalizedName = string.Empty;
            return false;
        }

        string trimmed = rawName.Trim();
        if (trimmed.Length == 0 || trimmed.Length > MaxLength)
        {
            normalizedName = string.Empty;
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            if (char.IsControl(trimmed[i]))
            {
                normalizedName = string.Empty;
                return false;
            }
        }

        normalizedName = trimmed;
        return true;
    }

    /// <summary>
    /// Turns a name that comes from a guest into one that <see cref="TryNormalize"/> accepts, so the app can be saved
    /// under it later. Returns null when nothing readable is left.
    /// </summary>
    public static string? CleanGuestName(string? rawName)
    {
        string cleaned = string.Concat((rawName ?? string.Empty).Where(static ch => !char.IsControl(ch))).Trim();
        if (cleaned.Length > MaxLength)
        {
            cleaned = cleaned[..MaxLength].TrimEnd();
        }

        return cleaned.Length == 0 ? null : cleaned;
    }
}
