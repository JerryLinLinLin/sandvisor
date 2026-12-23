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
}
