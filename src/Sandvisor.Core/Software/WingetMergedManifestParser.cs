using System.Globalization;
using System.Text;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Software;

/// <summary>
/// Zero-reflection Native AOT YAML parser tailored to Microsoft WinGet v2 CDN payloads:
/// <c>versionData.mszyml</c> version-index documents and merged package manifests
/// (<c>ManifestType: merged</c>) emitted by Microsoft's <c>yaml-cpp</c> pipeline.
/// Handles double-quoted Unicode escapes (<c>\uXXXX</c>, <c>\UXXXXXXXX</c>, <c>\xXX</c>),
/// single-quoted strings, multi-line plain/quoted continuations, literal/folded block scalars,
/// indentless nested sequences, BCP-47 localization selection, and installer field inheritance.
/// </summary>
public static class WingetMergedManifestParser
{
    public sealed record VersionManifestReference(
        string Version,
        string RelativePath,
        string Sha256Hex);

    private sealed class LocaleBlock
    {
        public string Locale { get; set; } = string.Empty;
        public string? PackageName { get; set; }
        public string? Publisher { get; set; }
        public string? Author { get; set; }
        public string? Copyright { get; set; }
        public string? ShortDescription { get; set; }
        public string? Description { get; set; }
        public string? PackageUrl { get; set; }
        public string? PublisherUrl { get; set; }
        public string? PublisherSupportUrl { get; set; }
        public string? License { get; set; }
        public string? LicenseUrl { get; set; }
        public string? ReleaseNotes { get; set; }
        public string? ReleaseNotesUrl { get; set; }
        public List<string> Tags { get; } = [];
    }

    private sealed class InstallerEntry
    {
        public string? Architecture { get; set; }
        public string? InstallerType { get; set; }
        public string? NestedInstallerType { get; set; }
        public string? Scope { get; set; }
        public string? InstallerUrl { get; set; }
        public string? InstallerSha256 { get; set; }
        public string? ReleaseDate { get; set; }
    }

    public static bool TryExtractVersionManifestRef(
        string versionDataYaml,
        string? preferredVersion,
        out VersionManifestReference? reference)
    {
        reference = null;
        if (string.IsNullOrWhiteSpace(versionDataYaml))
        {
            return false;
        }

        string[] lines = SplitLines(versionDataYaml);
        bool inVersions = false;
        var entries = new List<VersionManifestReference>();
        string? curVersion = null;
        string? curPath = null;
        string? curSha = null;

        void FlushCurrent()
        {
            if (!string.IsNullOrWhiteSpace(curVersion)
                && IsSafeManifestRelativePath(curPath)
                && CatalogFeedClient.IsValidSha256Hex(curSha))
            {
                entries.Add(new VersionManifestReference(
                    curVersion!.Trim(),
                    curPath!.Trim(),
                    curSha!.Trim().ToLowerInvariant()));
            }

            curVersion = null;
            curPath = null;
            curSha = null;
        }

        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            int indent = CountIndent(line);
            ReadOnlySpan<char> trimmed = line.AsSpan(indent);
            if (trimmed[0] == '#')
            {
                continue;
            }

            if (indent == 0)
            {
                if (trimmed.StartsWith("vD:", StringComparison.Ordinal))
                {
                    inVersions = true;
                    continue;
                }

                if (trimmed[0] != '-')
                {
                    if (inVersions)
                    {
                        FlushCurrent();
                        inVersions = false;
                    }

                    continue;
                }
            }

            if (!inVersions)
            {
                continue;
            }

            bool isNewItem = trimmed[0] == '-' && (trimmed.Length == 1 || trimmed[1] == ' ');
            if (isNewItem)
            {
                FlushCurrent();
                ReadOnlySpan<char> afterDash = trimmed.Length > 2 ? trimmed[2..].TrimStart() : ReadOnlySpan<char>.Empty;
                if (TrySplitKeyValue(afterDash, out string k, out string rawV))
                {
                    AssignVersionField(k, ParseInlineScalar(rawV), ref curVersion, ref curPath, ref curSha);
                }
            }
            else if (TrySplitKeyValue(trimmed, out string k, out string rawV))
            {
                AssignVersionField(k, ParseInlineScalar(rawV), ref curVersion, ref curPath, ref curSha);
            }
        }

        FlushCurrent();
        if (entries.Count == 0)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(preferredVersion))
        {
            string wanted = preferredVersion.Trim();
            for (int i = 0; i < entries.Count; i++)
            {
                if (string.Equals(entries[i].Version, wanted, StringComparison.OrdinalIgnoreCase))
                {
                    reference = entries[i];
                    return true;
                }
            }
        }

        reference = entries[0];
        return true;
    }

    public static bool IsSafeManifestRelativePath(string? relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            return false;
        }

        string trimmed = relativePath.Trim();
        if (trimmed.Length > 512
            || !trimmed.StartsWith("manifests/", StringComparison.Ordinal)
            || trimmed.Contains("..", StringComparison.Ordinal)
            || trimmed.Contains('\\', StringComparison.Ordinal)
            || trimmed.Contains('?', StringComparison.Ordinal)
            || trimmed.Contains('#', StringComparison.Ordinal))
        {
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char ch = trimmed[i];
            if (char.IsControl(ch))
            {
                return false;
            }
        }

        return true;
    }

    public static string? BuildGitHubManifestUrl(string wingetId, string? version, string? relativePath = null)
    {
        if (!WingetIdValidator.TryNormalize(wingetId, out string normalizedId))
        {
            return null;
        }

        // Preferred: strip the trailing CDN cache shard segment from rP (e.g. manifests/7/7zip/7zip/26.06/67fd -> manifests/7/7zip/7zip/26.06).
        if (IsSafeManifestRelativePath(relativePath))
        {
            string[] segments = relativePath!.Trim().Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length >= 5)
            {
                var sb = new StringBuilder("https://github.com/microsoft/winget-pkgs/tree/master");
                for (int i = 0; i < segments.Length - 1; i++)
                {
                    sb.Append('/');
                    sb.Append(Uri.EscapeDataString(segments[i]));
                }

                return sb.ToString();
            }
        }

        if (string.IsNullOrWhiteSpace(version))
        {
            return null;
        }

        char first = char.ToLowerInvariant(normalizedId[0]);
        string[] idParts = normalizedId.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var fallback = new StringBuilder("https://github.com/microsoft/winget-pkgs/tree/master/manifests/");
        fallback.Append(first);
        for (int i = 0; i < idParts.Length; i++)
        {
            fallback.Append('/');
            fallback.Append(Uri.EscapeDataString(idParts[i]));
        }

        fallback.Append('/');
        fallback.Append(Uri.EscapeDataString(version.Trim()));
        return fallback.ToString();
    }

    public static string BuildPercentEncodedRelativePath(string relativePath)
    {
        string[] segments = relativePath.Trim().TrimStart('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        var sb = new StringBuilder(relativePath.Length + 16);
        for (int i = 0; i < segments.Length; i++)
        {
            if (i > 0)
            {
                sb.Append('/');
            }

            sb.Append(Uri.EscapeDataString(segments[i]));
        }

        return sb.ToString();
    }

    public static WingetPackageDetails ParseMergedManifest(
        string yamlText,
        string preferredLanguage,
        string fallbackWingetId,
        string? manifestWebUrl = null)
    {
        string[] lines = SplitLines(yamlText ?? string.Empty);

        var rootLocale = new LocaleBlock();
        var localizations = new List<LocaleBlock>();
        var installers = new List<InstallerEntry>();

        string wingetId = fallbackWingetId;
        string? packageVersion = null;
        string? rootInstallerType = null;
        string? rootNestedInstallerType = null;
        string? rootScope = null;
        string? rootReleaseDate = null;

        int i = 0;
        while (i < lines.Length)
        {
            string line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                i++;
                continue;
            }

            int indent = CountIndent(line);
            ReadOnlySpan<char> trimmed = line.AsSpan(indent);
            if (trimmed[0] == '#' || indent > 0)
            {
                i++;
                continue;
            }

            if (!TrySplitKeyValue(trimmed, out string key, out string rawValue))
            {
                i++;
                continue;
            }

            if (string.Equals(key, "Tags", StringComparison.Ordinal) && rawValue.Length == 0)
            {
                i = ParseStringSequence(lines, i + 1, parentIndent: 0, rootLocale.Tags);
                continue;
            }

            if (string.Equals(key, "Localization", StringComparison.Ordinal) && rawValue.Length == 0)
            {
                i = ParseLocalizations(lines, i + 1, localizations);
                continue;
            }

            if (string.Equals(key, "Installers", StringComparison.Ordinal) && rawValue.Length == 0)
            {
                i = ParseInstallers(lines, i + 1, installers);
                continue;
            }

            if (rawValue.Length == 0)
            {
                // Skip other nested top-level collections (Commands, FileExtensions, Icons, Documentations, etc.).
                i = SkipBlock(lines, i + 1, parentIndent: 0);
                continue;
            }

            string value = ReadScalarValue(lines, ref i, keyIndent: 0, rawValue);
            switch (key)
            {
                case "PackageIdentifier":
                    if (!string.IsNullOrWhiteSpace(value))
                    {
                        wingetId = value.Trim();
                    }

                    break;
                case "PackageVersion":
                    packageVersion = NullIfWhiteSpace(value);
                    break;
                case "PackageLocale":
                    rootLocale.Locale = value.Trim();
                    break;
                case "InstallerType":
                    rootInstallerType = NullIfWhiteSpace(value);
                    break;
                case "NestedInstallerType":
                    rootNestedInstallerType = NullIfWhiteSpace(value);
                    break;
                case "Scope":
                    rootScope = NullIfWhiteSpace(value);
                    break;
                case "ReleaseDate":
                    rootReleaseDate = NullIfWhiteSpace(value);
                    break;
                default:
                    AssignLocaleField(rootLocale, key, value);
                    break;
            }
        }

        // Build candidate locale pool: root document locale + all Localization[] entries.
        var allLocales = new List<LocaleBlock>(1 + localizations.Count) { rootLocale };
        allLocales.AddRange(localizations);

        LocaleBlock? preferredBlock = ResolveBestLocale(allLocales, preferredLanguage);
        LocaleBlock? englishBlock = ResolveBestLocale(allLocales, "en-US");

        string? PickText(Func<LocaleBlock, string?> selector)
        {
            if (preferredBlock is not null)
            {
                string? v = selector(preferredBlock);
                if (!string.IsNullOrWhiteSpace(v))
                {
                    return v.Trim();
                }
            }

            if (englishBlock is not null)
            {
                string? v = selector(englishBlock);
                if (!string.IsNullOrWhiteSpace(v))
                {
                    return v.Trim();
                }
            }

            string? rootVal = selector(rootLocale);
            return string.IsNullOrWhiteSpace(rootVal) ? null : rootVal.Trim();
        }

        IReadOnlyList<string> tags = PickTags(preferredBlock, englishBlock, rootLocale);
        InstallerEntry? bestInstaller = SelectPreferredInstaller(installers);

        string? installerType = NullIfWhiteSpace(bestInstaller?.InstallerType) ?? rootInstallerType;
        string? nestedType = NullIfWhiteSpace(bestInstaller?.NestedInstallerType) ?? rootNestedInstallerType;
        if (!string.IsNullOrWhiteSpace(installerType)
            && !string.IsNullOrWhiteSpace(nestedType)
            && string.Equals(installerType, "zip", StringComparison.OrdinalIgnoreCase))
        {
            installerType = $"{installerType} ({nestedType})";
        }

        string? scope = NullIfWhiteSpace(bestInstaller?.Scope) ?? rootScope;
        string? releaseDate = NullIfWhiteSpace(bestInstaller?.ReleaseDate) ?? rootReleaseDate;
        string? resolvedManifestUrl = manifestWebUrl ?? BuildGitHubManifestUrl(wingetId, packageVersion);

        return new WingetPackageDetails(
            WingetId: wingetId,
            PackageName: PickText(static b => b.PackageName) ?? wingetId,
            PackageVersion: packageVersion,
            Publisher: PickText(static b => b.Publisher),
            Author: PickText(static b => b.Author),
            Copyright: PickText(static b => b.Copyright),
            ShortDescription: PickText(static b => b.ShortDescription),
            Description: PickText(static b => b.Description),
            PackageUrl: PickText(static b => b.PackageUrl),
            PublisherUrl: PickText(static b => b.PublisherUrl),
            PublisherSupportUrl: PickText(static b => b.PublisherSupportUrl),
            License: PickText(static b => b.License),
            LicenseUrl: PickText(static b => b.LicenseUrl),
            ReleaseDate: releaseDate,
            ReleaseNotes: PickText(static b => b.ReleaseNotes),
            ReleaseNotesUrl: PickText(static b => b.ReleaseNotesUrl),
            InstallerType: installerType,
            Architecture: NullIfWhiteSpace(bestInstaller?.Architecture),
            Scope: scope,
            InstallerUrl: NullIfWhiteSpace(bestInstaller?.InstallerUrl),
            InstallerSha256: NullIfWhiteSpace(bestInstaller?.InstallerSha256)?.ToLowerInvariant(),
            ManifestWebUrl: resolvedManifestUrl,
            Tags: tags);
    }

    private static int ParseLocalizations(string[] lines, int startIndex, List<LocaleBlock> results)
    {
        int i = startIndex;
        LocaleBlock? current = null;
        int listDashIndent = -1;
        int itemPropIndent = -1;

        while (i < lines.Length)
        {
            string line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                i++;
                continue;
            }

            int indent = CountIndent(line);
            ReadOnlySpan<char> trimmed = line.AsSpan(indent);
            if (trimmed[0] == '#')
            {
                i++;
                continue;
            }

            bool isDash = trimmed[0] == '-' && (trimmed.Length == 1 || trimmed[1] == ' ');
            if (indent == 0 && !isDash)
            {
                break;
            }

            if (listDashIndent < 0)
            {
                if (!isDash)
                {
                    break;
                }

                listDashIndent = indent;
            }

            if (indent < listDashIndent)
            {
                break;
            }

            if (indent == listDashIndent && isDash)
            {
                current = new LocaleBlock();
                results.Add(current);
                ReadOnlySpan<char> afterDash = trimmed.Length > 2 ? trimmed[2..].TrimStart() : ReadOnlySpan<char>.Empty;
                itemPropIndent = indent + 2;
                if (afterDash.IsEmpty)
                {
                    i++;
                    continue;
                }

                if (TrySplitKeyValue(afterDash, out string firstKey, out string firstRaw))
                {
                    if (string.Equals(firstKey, "Tags", StringComparison.Ordinal) && firstRaw.Length == 0)
                    {
                        i = ParseStringSequence(lines, i + 1, itemPropIndent, current.Tags);
                        continue;
                    }

                    if (firstRaw.Length == 0)
                    {
                        i = SkipBlock(lines, i + 1, itemPropIndent);
                        continue;
                    }

                    string val = ReadScalarValue(lines, ref i, itemPropIndent, firstRaw);
                    AssignLocaleField(current, firstKey, val);
                    continue;
                }

                i++;
                continue;
            }

            if (current is null)
            {
                i++;
                continue;
            }

            // Strictly bind scalar keys ONLY at itemPropIndent so nested Documentations[] keys never overwrite.
            if (indent > itemPropIndent)
            {
                i++;
                continue;
            }

            if (indent == itemPropIndent && !isDash && TrySplitKeyValue(trimmed, out string key, out string rawValue))
            {
                if (string.Equals(key, "Tags", StringComparison.Ordinal) && rawValue.Length == 0)
                {
                    i = ParseStringSequence(lines, i + 1, itemPropIndent, current.Tags);
                    continue;
                }

                if (rawValue.Length == 0)
                {
                    i = SkipBlock(lines, i + 1, itemPropIndent);
                    continue;
                }

                string val = ReadScalarValue(lines, ref i, itemPropIndent, rawValue);
                AssignLocaleField(current, key, val);
                continue;
            }

            i++;
        }

        return i;
    }

    private static int ParseInstallers(string[] lines, int startIndex, List<InstallerEntry> results)
    {
        int i = startIndex;
        InstallerEntry? current = null;
        int listDashIndent = -1;
        int itemPropIndent = -1;

        while (i < lines.Length)
        {
            string line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                i++;
                continue;
            }

            int indent = CountIndent(line);
            ReadOnlySpan<char> trimmed = line.AsSpan(indent);
            if (trimmed[0] == '#')
            {
                i++;
                continue;
            }

            bool isDash = trimmed[0] == '-' && (trimmed.Length == 1 || trimmed[1] == ' ');
            if (indent == 0 && !isDash)
            {
                break;
            }

            if (listDashIndent < 0)
            {
                if (!isDash)
                {
                    break;
                }

                listDashIndent = indent;
            }

            if (indent < listDashIndent)
            {
                break;
            }

            if (indent == listDashIndent && isDash)
            {
                current = new InstallerEntry();
                results.Add(current);
                ReadOnlySpan<char> afterDash = trimmed.Length > 2 ? trimmed[2..].TrimStart() : ReadOnlySpan<char>.Empty;
                itemPropIndent = indent + 2;
                if (afterDash.IsEmpty)
                {
                    i++;
                    continue;
                }

                if (TrySplitKeyValue(afterDash, out string firstKey, out string firstRaw))
                {
                    if (firstRaw.Length == 0)
                    {
                        i = SkipBlock(lines, i + 1, itemPropIndent);
                        continue;
                    }

                    string val = ReadScalarValue(lines, ref i, itemPropIndent, firstRaw);
                    AssignInstallerField(current, firstKey, val);
                    continue;
                }

                i++;
                continue;
            }

            if (current is null)
            {
                i++;
                continue;
            }

            // Strictly bind scalar keys ONLY at itemPropIndent so nested AppsAndFeaturesEntries/NestedInstallerFiles never overwrite.
            if (indent > itemPropIndent)
            {
                i++;
                continue;
            }

            if (indent == itemPropIndent && !isDash && TrySplitKeyValue(trimmed, out string key, out string rawValue))
            {
                if (rawValue.Length == 0)
                {
                    i = SkipBlock(lines, i + 1, itemPropIndent);
                    continue;
                }

                string val = ReadScalarValue(lines, ref i, itemPropIndent, rawValue);
                AssignInstallerField(current, key, val);
                continue;
            }

            i++;
        }

        return i;
    }

    private static int ParseStringSequence(string[] lines, int startIndex, int parentIndent, List<string> target)
    {
        int i = startIndex;
        int dashIndent = -1;
        while (i < lines.Length)
        {
            string line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                i++;
                continue;
            }

            int indent = CountIndent(line);
            ReadOnlySpan<char> trimmed = line.AsSpan(indent);
            if (trimmed[0] == '#')
            {
                i++;
                continue;
            }

            bool isDash = trimmed[0] == '-' && (trimmed.Length == 1 || trimmed[1] == ' ');
            if (indent < parentIndent || (indent == parentIndent && !isDash))
            {
                break;
            }

            if (dashIndent < 0)
            {
                if (!isDash)
                {
                    break;
                }

                dashIndent = indent;
            }

            if (indent != dashIndent || !isDash)
            {
                break;
            }

            ReadOnlySpan<char> itemRaw = trimmed.Length > 2 ? trimmed[2..].Trim() : ReadOnlySpan<char>.Empty;
            if (!itemRaw.IsEmpty)
            {
                string parsed = ParseInlineScalar(itemRaw.ToString());
                if (!string.IsNullOrWhiteSpace(parsed))
                {
                    target.Add(parsed.Trim());
                }
            }

            i++;
        }

        return i;
    }

    private static int SkipBlock(string[] lines, int startIndex, int parentIndent)
    {
        int i = startIndex;
        while (i < lines.Length)
        {
            string line = lines[i];
            if (string.IsNullOrWhiteSpace(line))
            {
                i++;
                continue;
            }

            int indent = CountIndent(line);
            ReadOnlySpan<char> trimmed = line.AsSpan(indent);
            if (trimmed[0] == '#')
            {
                i++;
                continue;
            }

            bool isDash = trimmed[0] == '-' && (trimmed.Length == 1 || trimmed[1] == ' ');
            if (indent < parentIndent || (indent == parentIndent && !isDash))
            {
                break;
            }

            i++;
        }

        return i;
    }

    private static string ReadScalarValue(string[] lines, ref int index, int keyIndent, string rawValue)
    {
        // Block scalars: |, |-, |+, >, >-, >+ with optional explicit indentation digits (e.g. |-2, >2).
        if (TryParseBlockScalarHeader(rawValue, out bool folded, out char chomp, out int explicitIndent))
        {
            index++;
            return ReadBlockScalar(lines, ref index, keyIndent, folded, chomp, explicitIndent);
        }

        // Double-quoted scalar (potentially multi-line wrapped by yaml-cpp) — O(N) incremental closure check.
        if (rawValue.Length > 0 && rawValue[0] == '"')
        {
            var combined = new StringBuilder(rawValue);
            bool escaped = false;
            bool closed = AdvanceDoubleQuotedClosure(rawValue.AsSpan(), startIndex: 1, ref escaped);
            index++;
            while (!closed && index < lines.Length)
            {
                string nextLine = lines[index];
                if (string.IsNullOrWhiteSpace(nextLine))
                {
                    combined.Append('\n');
                    escaped = false;
                    index++;
                    continue;
                }

                int nextIndent = CountIndent(nextLine);
                if (nextIndent <= keyIndent)
                {
                    break;
                }

                if (combined.Length > 0 && combined[^1] != '\n')
                {
                    combined.Append(' ');
                }

                escaped = false;
                ReadOnlySpan<char> segment = nextLine.AsSpan(nextIndent);
                combined.Append(segment);
                closed = AdvanceDoubleQuotedClosure(segment, startIndex: 0, ref escaped);
                index++;
            }

            return UnescapeDoubleQuoted(combined.ToString());
        }

        // Single-quoted scalar (potentially multi-line wrapped by yaml-cpp, e.g. ReleaseNotes) — O(N) incremental check.
        if (rawValue.Length > 0 && rawValue[0] == '\'')
        {
            var combined = new StringBuilder(rawValue);
            bool closed = AdvanceSingleQuotedClosure(rawValue.AsSpan(), startIndex: 1);
            index++;
            while (!closed && index < lines.Length)
            {
                string nextLine = lines[index];
                if (string.IsNullOrWhiteSpace(nextLine))
                {
                    combined.Append('\n');
                    index++;
                    continue;
                }

                int nextIndent = CountIndent(nextLine);
                if (nextIndent <= keyIndent)
                {
                    break;
                }

                if (combined.Length > 0 && combined[^1] != '\n')
                {
                    combined.Append(' ');
                }

                ReadOnlySpan<char> segment = nextLine.AsSpan(nextIndent);
                combined.Append(segment);
                closed = AdvanceSingleQuotedClosure(segment, startIndex: 0);
                index++;
            }

            return UnescapeSingleQuoted(combined.ToString());
        }

        // Plain scalar (may wrap across indented continuation lines)
        var plain = new StringBuilder(rawValue);
        index++;
        while (index < lines.Length)
        {
            string nextLine = lines[index];
            if (string.IsNullOrWhiteSpace(nextLine))
            {
                // Check if another indented continuation line follows the blank line.
                int lookahead = index + 1;
                while (lookahead < lines.Length && string.IsNullOrWhiteSpace(lines[lookahead]))
                {
                    lookahead++;
                }

                if (lookahead < lines.Length && CountIndent(lines[lookahead]) > keyIndent)
                {
                    ReadOnlySpan<char> peek = lines[lookahead].AsSpan(CountIndent(lines[lookahead]));
                    if (peek[0] != '#' && !IsDashStart(peek) && !TrySplitKeyValue(peek, out _, out _))
                    {
                        plain.Append('\n');
                        index = lookahead;
                        continue;
                    }
                }

                break;
            }

            int nextIndent = CountIndent(nextLine);
            if (nextIndent <= keyIndent)
            {
                break;
            }

            ReadOnlySpan<char> nextTrimmed = nextLine.AsSpan(nextIndent);
            if (nextTrimmed[0] == '#' || IsDashStart(nextTrimmed))
            {
                break;
            }

            if (plain.Length > 0 && plain[^1] != '\n')
            {
                plain.Append(' ');
            }

            plain.Append(nextTrimmed);
            index++;
        }

        return plain.ToString().Trim();
    }

    private static bool TryParseBlockScalarHeader(
        string rawValue,
        out bool folded,
        out char chomp,
        out int explicitIndent)
    {
        folded = false;
        chomp = '\0';
        explicitIndent = 0;

        if (string.IsNullOrEmpty(rawValue) || (rawValue[0] != '|' && rawValue[0] != '>'))
        {
            return false;
        }

        folded = rawValue[0] == '>';
        for (int i = 1; i < rawValue.Length; i++)
        {
            char ch = rawValue[i];
            if ((ch == '-' || ch == '+') && chomp == '\0')
            {
                chomp = ch;
            }
            else if (ch >= '1' && ch <= '9' && explicitIndent == 0)
            {
                explicitIndent = ch - '0';
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    private static string ReadBlockScalar(
        string[] lines,
        ref int index,
        int keyIndent,
        bool folded,
        char chomp,
        int explicitIndent)
    {
        var blockLines = new List<string>();
        int blockIndent = explicitIndent > 0 ? keyIndent + explicitIndent : -1;

        while (index < lines.Length)
        {
            string line = lines[index];
            if (string.IsNullOrWhiteSpace(line))
            {
                blockLines.Add(string.Empty);
                index++;
                continue;
            }

            int indent = CountIndent(line);
            if (indent <= keyIndent)
            {
                break;
            }

            if (blockIndent < 0)
            {
                blockIndent = indent;
            }

            int strip = Math.Min(indent, blockIndent);
            blockLines.Add(line[strip..]);
            index++;
        }

        while (blockLines.Count > 0 && blockLines[^1].Length == 0 && chomp != '+')
        {
            blockLines.RemoveAt(blockLines.Count - 1);
        }

        if (!folded)
        {
            return string.Join('\n', blockLines);
        }

        var sb = new StringBuilder();
        for (int idx = 0; idx < blockLines.Count; idx++)
        {
            string cur = blockLines[idx];
            if (cur.Length == 0)
            {
                sb.Append('\n');
                continue;
            }

            if (sb.Length > 0 && sb[^1] != '\n')
            {
                sb.Append(' ');
            }

            sb.Append(cur);
        }

        return sb.ToString();
    }

    private static string ParseInlineScalar(string raw)
    {
        if (string.IsNullOrEmpty(raw))
        {
            return string.Empty;
        }

        if (raw[0] == '"')
        {
            return UnescapeDoubleQuoted(raw);
        }

        if (raw[0] == '\'')
        {
            return UnescapeSingleQuoted(raw);
        }

        return raw.Trim();
    }

    private static bool AdvanceDoubleQuotedClosure(ReadOnlySpan<char> segment, int startIndex, ref bool escaped)
    {
        for (int i = startIndex; i < segment.Length; i++)
        {
            char ch = segment[i];
            if (escaped)
            {
                escaped = false;
                continue;
            }

            if (ch == '\\')
            {
                escaped = true;
                continue;
            }

            if (ch == '"')
            {
                return true;
            }
        }

        return false;
    }

    private static bool AdvanceSingleQuotedClosure(ReadOnlySpan<char> segment, int startIndex)
    {
        for (int i = startIndex; i < segment.Length; i++)
        {
            if (segment[i] == '\'')
            {
                if (i + 1 < segment.Length && segment[i + 1] == '\'')
                {
                    i++;
                    continue;
                }

                return true;
            }
        }

        return false;
    }

    internal static string UnescapeDoubleQuoted(string raw)
    {
        if (raw.Length < 2 || raw[0] != '"')
        {
            return raw;
        }

        var sb = new StringBuilder(raw.Length);
        for (int i = 1; i < raw.Length; i++)
        {
            char ch = raw[i];
            if (ch == '"')
            {
                break;
            }

            if (ch != '\\' || i + 1 >= raw.Length)
            {
                sb.Append(ch);
                continue;
            }

            char esc = raw[++i];
            switch (esc)
            {
                case '"': sb.Append('"'); break;
                case '\\': sb.Append('\\'); break;
                case '/': sb.Append('/'); break;
                case 'n': sb.Append('\n'); break;
                case 'r': sb.Append('\r'); break;
                case 't': sb.Append('\t'); break;
                case '0': sb.Append('\0'); break;
                case 'b': sb.Append('\b'); break;
                case 'f': sb.Append('\f'); break;
                case 'x' when i + 2 < raw.Length
                    && byte.TryParse(raw.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out byte xVal):
                    sb.Append((char)xVal);
                    i += 2;
                    break;
                case 'u' when i + 4 < raw.Length
                    && ushort.TryParse(raw.AsSpan(i + 1, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ushort uVal):
                    sb.Append((char)uVal);
                    i += 4;
                    break;
                case 'U' when i + 8 < raw.Length
                    && int.TryParse(raw.AsSpan(i + 1, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int cpVal)
                    && Rune.TryCreate(cpVal, out Rune rune):
                    sb.Append(rune.ToString());
                    i += 8;
                    break;
                default:
                    sb.Append(esc);
                    break;
            }
        }

        return sb.ToString();
    }

    internal static string UnescapeSingleQuoted(string raw)
    {
        if (raw.Length < 2 || raw[0] != '\'')
        {
            return raw;
        }

        var sb = new StringBuilder(raw.Length);
        for (int i = 1; i < raw.Length; i++)
        {
            if (raw[i] == '\'')
            {
                if (i + 1 < raw.Length && raw[i + 1] == '\'')
                {
                    sb.Append('\'');
                    i++;
                    continue;
                }

                break;
            }

            sb.Append(raw[i]);
        }

        return sb.ToString();
    }

    private static LocaleBlock? ResolveBestLocale(List<LocaleBlock> blocks, string? language)
    {
        if (blocks.Count == 0 || string.IsNullOrWhiteSpace(language))
        {
            return null;
        }

        string norm = language.Trim();
        string[] priorities;
        if (norm.StartsWith("zh-TW", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith("zh-HK", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith("zh-MO", StringComparison.OrdinalIgnoreCase)
            || norm.StartsWith("zh-Hant", StringComparison.OrdinalIgnoreCase))
        {
            priorities = ["zh-TW", "zh-Hant-TW", "zh-Hant", "zh-HK", "zh-MO"];
        }
        else if (norm.StartsWith("zh", StringComparison.OrdinalIgnoreCase))
        {
            priorities = ["zh-CN", "zh-Hans-CN", "zh-Hans", "zh-SG"];
        }
        else if (norm.StartsWith("ja", StringComparison.OrdinalIgnoreCase))
        {
            priorities = ["ja-JP", "ja"];
        }
        else
        {
            priorities = [norm, "en-US", "en"];
        }

        for (int p = 0; p < priorities.Length; p++)
        {
            for (int b = 0; b < blocks.Count; b++)
            {
                if (string.Equals(blocks[b].Locale, priorities[p], StringComparison.OrdinalIgnoreCase))
                {
                    return blocks[b];
                }
            }
        }

        // Prefix match fallback for regional English tags (e.g., en-GB).
        if (norm.StartsWith("en", StringComparison.OrdinalIgnoreCase))
        {
            for (int b = 0; b < blocks.Count; b++)
            {
                if (blocks[b].Locale.StartsWith("en-", StringComparison.OrdinalIgnoreCase))
                {
                    return blocks[b];
                }
            }
        }

        return null;
    }

    private static List<string> PickTags(LocaleBlock? preferred, LocaleBlock? english, LocaleBlock root)
    {
        List<string>? source = preferred?.Tags is { Count: > 0 }
            ? preferred.Tags
            : (english?.Tags is { Count: > 0 }
                ? english.Tags
                : (root.Tags.Count > 0 ? root.Tags : null));
        if (source is null)
        {
            return [];
        }

        var unique = new List<string>(Math.Min(source.Count, 12));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < source.Count && unique.Count < 12; i++)
        {
            string tag = source[i].Trim();
            if (tag.Length > 0 && seen.Add(tag))
            {
                unique.Add(tag);
            }
        }

        return unique;
    }

    private static InstallerEntry? SelectPreferredInstaller(List<InstallerEntry> installers)
    {
        if (installers.Count == 0)
        {
            return null;
        }

        string[] archOrder = ["x64", "neutral", "x86", "arm64"];
        for (int a = 0; a < archOrder.Length; a++)
        {
            for (int i = 0; i < installers.Count; i++)
            {
                if (string.Equals(installers[i].Architecture, archOrder[a], StringComparison.OrdinalIgnoreCase))
                {
                    return installers[i];
                }
            }
        }

        return installers[0];
    }

    private static void AssignVersionField(
        string key,
        string value,
        ref string? version,
        ref string? path,
        ref string? sha)
    {
        switch (key)
        {
            case "v":
                version = value;
                break;
            case "rP":
                path = value;
                break;
            case "s256H":
                sha = value;
                break;
        }
    }

    private static void AssignLocaleField(LocaleBlock block, string key, string value)
    {
        switch (key)
        {
            case "PackageLocale": block.Locale = value.Trim(); break;
            case "PackageName": block.PackageName = NullIfWhiteSpace(value); break;
            case "Publisher": block.Publisher = NullIfWhiteSpace(value); break;
            case "Author": block.Author = NullIfWhiteSpace(value); break;
            case "Copyright": block.Copyright = NullIfWhiteSpace(value); break;
            case "ShortDescription": block.ShortDescription = NullIfWhiteSpace(value); break;
            case "Description": block.Description = NullIfWhiteSpace(value); break;
            case "PackageUrl": block.PackageUrl = NullIfWhiteSpace(value); break;
            case "PublisherUrl": block.PublisherUrl = NullIfWhiteSpace(value); break;
            case "PublisherSupportUrl": block.PublisherSupportUrl = NullIfWhiteSpace(value); break;
            case "License": block.License = NullIfWhiteSpace(value); break;
            case "LicenseUrl": block.LicenseUrl = NullIfWhiteSpace(value); break;
            case "ReleaseNotes": block.ReleaseNotes = NullIfWhiteSpace(value); break;
            case "ReleaseNotesUrl": block.ReleaseNotesUrl = NullIfWhiteSpace(value); break;
        }
    }

    private static void AssignInstallerField(InstallerEntry entry, string key, string value)
    {
        switch (key)
        {
            case "Architecture": entry.Architecture = NullIfWhiteSpace(value); break;
            case "InstallerType": entry.InstallerType = NullIfWhiteSpace(value); break;
            case "NestedInstallerType": entry.NestedInstallerType = NullIfWhiteSpace(value); break;
            case "Scope": entry.Scope = NullIfWhiteSpace(value); break;
            case "InstallerUrl": entry.InstallerUrl = NullIfWhiteSpace(value); break;
            case "InstallerSha256": entry.InstallerSha256 = NullIfWhiteSpace(value); break;
            case "ReleaseDate": entry.ReleaseDate = NullIfWhiteSpace(value); break;
        }
    }

    private static bool TrySplitKeyValue(ReadOnlySpan<char> span, out string key, out string rawValue)
    {
        key = string.Empty;
        rawValue = string.Empty;
        if (span.IsEmpty || span[0] is '"' or '\'' or '-')
        {
            return false;
        }

        int colon = span.IndexOf(':');
        if (colon <= 0)
        {
            return false;
        }

        // YAML mapping separator requires ':' at end of line or followed by whitespace.
        if (colon + 1 < span.Length && !char.IsWhiteSpace(span[colon + 1]))
        {
            return false;
        }

        ReadOnlySpan<char> keySpan = span[..colon].Trim();
        if (keySpan.IsEmpty)
        {
            return false;
        }

        key = keySpan.ToString();
        rawValue = colon + 1 < span.Length ? span[(colon + 1)..].Trim().ToString() : string.Empty;
        return true;
    }

    private static bool IsDashStart(ReadOnlySpan<char> trimmed) =>
        trimmed.Length > 0 && trimmed[0] == '-' && (trimmed.Length == 1 || trimmed[1] == ' ');

    private static int CountIndent(string line)
    {
        int count = 0;
        while (count < line.Length && line[count] == ' ')
        {
            count++;
        }

        return count;
    }

    private static string[] SplitLines(string text)
    {
        string normalized = text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        return normalized.Split('\n');
    }

    private static string? NullIfWhiteSpace(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
