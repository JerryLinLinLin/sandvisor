using System.Collections.Frozen;
using System.Text.RegularExpressions;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Protocols;

/// <summary>
/// Validates the Windows account name created inside new templates. The accepted name is written
/// into the unattend answer file, SYSTEM setup scripts, and the guest service command line, so only
/// a strict ASCII allowlist is accepted rather than every name Windows would tolerate.
/// </summary>
public static partial class GuestUsernamePolicy
{
    /// <summary>Longest account name Windows accepts for a local user (SAM limit).</summary>
    public const int MaxLength = 20;

    /// <summary>English description of the accepted names for CLI and service validation errors.</summary>
    public const string RequirementText =
        "Use 1-20 letters, digits, periods, hyphens, or underscores, start with a letter or digit, do not end with a period, and avoid names reserved by Windows.";

    // Account families Windows creates on its own: first-boot setup, desktop window manager sessions, and
    // font driver host sessions. The guest treats these sessions as system sessions, never as the user.
    private static readonly string[] s_reservedPrefixes = ["defaultuser", "DWM-", "UMFD-"];

    // Windows refuses an account name that matches an existing user or group, and name lookups for
    // well-known principals resolve to the built-in SID instead of the new account.
    private static readonly FrozenSet<string> s_reservedNames = new[]
    {
        "Administrator", "Guest", "DefaultAccount", "WDAGUtilityAccount", "WsiAccount",
        "Administrators", "Guests", "Users", "Replicator", "IIS_IUSRS", "None",
        "SYSTEM", "LocalSystem", "LocalService", "NetworkService", "LOCAL", "NETWORK", "SERVICE",
        "BATCH", "INTERACTIVE", "DIALUP", "ANONYMOUS", "Everyone", "RESTRICTED", "PROXY", "SELF",
        "IUSR", "BUILTIN", "TrustedInstaller",
        "Default", "Public", "desktop.ini",

        // Built-in accounts and groups of localized Windows images, as far as the allowlist would accept them.
        "Gast", "Benutzer", "Hauptbenutzer", "Administratoren", "Gasten", "Gebruikers",
        "Administrateur", "Administrateurs", "Utilisateurs",
        "Administrador", "Administradores", "Invitado", "Invitados", "Usuarios",
        "Convidado", "Convidados", "Utilizadores",
        "Gjest", "Gjester", "Brukere", "Brugere", "Administratorer",
        "Administratorzy", "Rendszergazda",
    }.ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Returns the trimmed account name, or the built-in default when <paramref name="value"/> is blank.
    /// Returns <see langword="false"/> when a non-blank name cannot be used.
    /// </summary>
    public static bool TryNormalize(string? value, out string username)
    {
        string trimmed = value?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
        {
            username = SandvisorConstants.DefaultGuestUsername;
            return true;
        }

        if (!AllowedNameRegex().IsMatch(trimmed)
            || s_reservedNames.Contains(trimmed)
            || HasReservedPrefix(trimmed)
            || DeviceNameRegex().IsMatch(trimmed))
        {
            username = SandvisorConstants.DefaultGuestUsername;
            return false;
        }

        username = trimmed;
        return true;
    }

    private static bool HasReservedPrefix(string name)
    {
        foreach (string prefix in s_reservedPrefixes)
        {
            if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    [GeneratedRegex(@"\A[A-Za-z0-9](?:[A-Za-z0-9._-]{0,18}[A-Za-z0-9_-])?\z", RegexOptions.CultureInvariant)]
    private static partial Regex AllowedNameRegex();

    // The profile folder shares the account name, and Windows reserves these names with or without an extension.
    [GeneratedRegex(@"\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|\z)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex DeviceNameRegex();
}
