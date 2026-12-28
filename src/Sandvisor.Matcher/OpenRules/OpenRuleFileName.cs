namespace Sandvisor.Matcher.OpenRules;

/// <summary>Shared leaf-name policy for editable packs stored beside the service profile.</summary>
public static class OpenRuleFileName
{
    public static bool IsValid(string? name)
    {
        if (name is not { Length: > 0 and <= 128 } || !char.IsAsciiLetterOrDigit(name[0])
            || !name.EndsWith(".json", StringComparison.OrdinalIgnoreCase)
            || name.Equals("engines.json", StringComparison.OrdinalIgnoreCase)
            || name.Equals("rule-config.json", StringComparison.OrdinalIgnoreCase)
            || !name.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
        {
            return false;
        }

        // Windows resolves device names even when followed by multiple extensions.
        string stem = name[..name.IndexOf('.')].ToUpperInvariant();
        return stem is not ("NUL" or "PRN" or "AUX" or "CON")
            && !(stem.Length == 4 && char.IsAsciiDigit(stem[3]) && stem[..3] is "COM" or "LPT");
    }
}
