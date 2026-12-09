namespace Sandvisor.Core.Localization;

/// <summary>
/// Metadata describing a supported localization catalog and its BCP-47 culture matching rules.
/// </summary>
public sealed record LanguageDescriptor(
    string Code,
    string NativeName,
    IReadOnlyList<string> CulturePrefixes,
    string FallbackCode = "en-US");
