using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;
using YamlDotNet.RepresentationModel;

namespace Sandvisor.Tests.Helpers;

internal static partial class AgentSkillFrontmatterValidator
{
    public sealed record ParsedFrontmatter(
        string Name,
        string Description,
        string? License,
        string? Compatibility,
        string? AllowedTools,
        IReadOnlyDictionary<string, string>? Metadata,
        string Body);

    public sealed record ValidationResult(
        ParsedFrontmatter? Frontmatter,
        IReadOnlyList<string> Errors)
    {
        public bool IsValid => Errors.Count == 0 && Frontmatter is not null;
    }

    private enum ContainerKind
    {
        MappingExpectingKey = 0,
        MappingExpectingValue = 1,
        Sequence = 2,
    }

    private sealed class ContainerFrame(ContainerKind kind, HashSet<string>? keys)
    {
        public ContainerKind Kind { get; set; } = kind;

        public HashSet<string>? Keys { get; } = keys;
    }

    private const int MaxSkillNameLength = 64;
    private const int MaxDescriptionLength = 1024;
    private const int MaxCompatibilityLength = 500;
    private const int MaxSkillLines = 500;
    private const string ExplicitYamlStringTag = "tag:yaml.org,2002:str";

    private static readonly UTF8Encoding s_strictUtf8NoBom = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    private static readonly HashSet<string> s_allowedTopLevelFields = new(StringComparer.Ordinal)
    {
        "name",
        "description",
        "license",
        "compatibility",
        "metadata",
        "allowed-tools",
    };

    private static readonly HashSet<string> s_yamlNonStringKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "null",
        "~",
        "true",
        "false",
        "yes",
        "no",
        "on",
        "off",
        "y",
        "n",
        ".inf",
        "+.inf",
        "-.inf",
        ".nan",
    };

    public static ValidationResult ValidateBytes(
        ReadOnlySpan<byte> rawBytes,
        string? expectedDirectoryName = null,
        bool allowCrLf = false,
        bool allowVersionPlaceholder = false)
    {
        var errors = new List<string>();
        if (rawBytes.Length >= 3 && rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF)
        {
            errors.Add("AS002: SKILL.md must not begin with a UTF-8 BOM.");
            return new ValidationResult(null, errors);
        }

        string text;
        try
        {
            text = s_strictUtf8NoBom.GetString(rawBytes);
        }
        catch (DecoderFallbackException ex)
        {
            errors.Add($"AS002: SKILL.md is not valid UTF-8 ({ex.Message}).");
            return new ValidationResult(null, errors);
        }

        if (!allowCrLf)
        {
            if (text.Contains('\r', StringComparison.Ordinal))
            {
                errors.Add("Emitted SKILL.md must use LF line endings (CR found).");
            }

            if (!text.EndsWith('\n'))
            {
                errors.Add("Emitted SKILL.md must end with a trailing LF newline.");
            }
        }

        string normalized = allowCrLf
            ? text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\r", "\n", StringComparison.Ordinal)
            : text;

        ValidationResult textResult = ValidateText(
            normalized,
            expectedDirectoryName: expectedDirectoryName,
            allowVersionPlaceholder: allowVersionPlaceholder);

        if (errors.Count == 0)
        {
            return textResult;
        }

        errors.AddRange(textResult.Errors);
        return new ValidationResult(null, errors);
    }

    public static ValidationResult ValidateText(
        string lfContent,
        string? expectedDirectoryName = null,
        bool allowVersionPlaceholder = false)
    {
        var errors = new List<string>();

        if (string.IsNullOrEmpty(lfContent))
        {
            errors.Add("AS002: SKILL.md content is empty.");
            return new ValidationResult(null, errors);
        }

        if (lfContent.Contains('\r', StringComparison.Ordinal))
        {
            errors.Add("SKILL.md text must use LF line endings (CR found).");
            return new ValidationResult(null, errors);
        }

        int lineCount = CountLines(lfContent);
        if (lineCount > MaxSkillLines)
        {
            errors.Add($"AS010: SKILL.md has {lineCount} lines, exceeding the {MaxSkillLines}-line limit.");
        }

        if (!TryExtractFrontmatter(lfContent, out string frontmatterYaml, out string body, out string? extractError))
        {
            errors.Add(extractError!);
            return new ValidationResult(null, errors);
        }

        if (frontmatterYaml.Contains('\t', StringComparison.Ordinal))
        {
            errors.Add("AS002: YAML frontmatter must not contain tab characters.");
        }

        if (!allowVersionPlaceholder && lfContent.Contains("{{CLI_VERSION}}", StringComparison.Ordinal))
        {
            errors.Add("Rendered SKILL.md still contains an unresolved '{{CLI_VERSION}}' placeholder.");
        }

        if (string.IsNullOrWhiteSpace(body))
        {
            errors.Add("SKILL.md must include a non-empty Markdown body after frontmatter.");
        }

        ValidateNoDuplicateKeys(frontmatterYaml, errors);

        var yamlStream = new YamlStream();
        try
        {
            using var reader = new StringReader(frontmatterYaml);
            yamlStream.Load(reader);
        }
        catch (YamlException ex)
        {
            errors.Add($"AS002: frontmatter is not valid YAML: {ex.Message}");
            return new ValidationResult(null, errors);
        }

        if (yamlStream.Documents.Count != 1)
        {
            errors.Add($"AS002: frontmatter must contain exactly 1 YAML document (found {yamlStream.Documents.Count}).");
            return new ValidationResult(null, errors);
        }

        if (yamlStream.Documents[0].RootNode is not YamlMappingNode rootMapping)
        {
            errors.Add("AS002: frontmatter root must be a YAML mapping.");
            return new ValidationResult(null, errors);
        }

        var entries = new Dictionary<string, (YamlScalarNode KeyNode, YamlNode ValueNode)>(StringComparer.Ordinal);
        foreach (KeyValuePair<YamlNode, YamlNode> entry in rootMapping.Children)
        {
            if (entry.Key is not YamlScalarNode keyScalar)
            {
                errors.Add("AS002: top-level frontmatter keys must be scalar strings.");
                continue;
            }

            string? key = ValidateStringScalar(keyScalar, "frontmatter key", errors, checkPlainPortability: false);
            if (key is null)
            {
                continue;
            }

            if (!s_allowedTopLevelFields.Contains(key))
            {
                errors.Add($"Unexpected top-level frontmatter field '{key}'.");
                continue;
            }

            entries[key] = (keyScalar, entry.Value);
        }

        string? name = null;
        if (!entries.TryGetValue("name", out (YamlScalarNode KeyNode, YamlNode ValueNode) nameEntry))
        {
            errors.Add("AS003: missing required frontmatter field 'name'.");
        }
        else
        {
            name = ValidateStringScalar(nameEntry.ValueNode, "name", errors, checkPlainPortability: true);
            if (name is not null)
            {
                ValidateSingleLineScalar(nameEntry.KeyNode, nameEntry.ValueNode, "name", errors);
                ValidateName(name, expectedDirectoryName, errors);
            }
        }

        string? description = null;
        if (!entries.TryGetValue("description", out (YamlScalarNode KeyNode, YamlNode ValueNode) descEntry))
        {
            errors.Add("AS005: missing required frontmatter field 'description'.");
        }
        else
        {
            description = ValidateStringScalar(descEntry.ValueNode, "description", errors, checkPlainPortability: true);
            if (description is not null)
            {
                ValidateSingleLineScalar(descEntry.KeyNode, descEntry.ValueNode, "description", errors);
                if (string.IsNullOrWhiteSpace(description))
                {
                    errors.Add("AS005: frontmatter field 'description' must not be empty.");
                }
                else if (description.Length > MaxDescriptionLength)
                {
                    errors.Add($"AS005: frontmatter field 'description' is {description.Length} chars (max {MaxDescriptionLength}).");
                }

                if (description.Contains('<', StringComparison.Ordinal) || description.Contains('>', StringComparison.Ordinal))
                {
                    errors.Add("Frontmatter field 'description' must not contain angle brackets ('<' or '>').");
                }
            }
        }

        string? license = null;
        if (entries.TryGetValue("license", out (YamlScalarNode KeyNode, YamlNode ValueNode) licenseEntry))
        {
            license = ValidateStringScalar(licenseEntry.ValueNode, "license", errors, checkPlainPortability: true);
            if (license is not null)
            {
                ValidateSingleLineScalar(licenseEntry.KeyNode, licenseEntry.ValueNode, "license", errors);
                if (string.IsNullOrWhiteSpace(license))
                {
                    errors.Add("AS006: frontmatter field 'license' must not be empty when present.");
                }
            }
        }

        string? compatibility = null;
        if (entries.TryGetValue("compatibility", out (YamlScalarNode KeyNode, YamlNode ValueNode) compatEntry))
        {
            compatibility = ValidateStringScalar(compatEntry.ValueNode, "compatibility", errors, checkPlainPortability: true);
            if (compatibility is not null)
            {
                ValidateSingleLineScalar(compatEntry.KeyNode, compatEntry.ValueNode, "compatibility", errors);
                if (string.IsNullOrWhiteSpace(compatibility))
                {
                    errors.Add("AS007: frontmatter field 'compatibility' must not be empty when present.");
                }
                else if (compatibility.Length > MaxCompatibilityLength)
                {
                    errors.Add($"AS007: frontmatter field 'compatibility' is {compatibility.Length} chars (max {MaxCompatibilityLength}).");
                }
            }
        }

        string? allowedTools = null;
        if (entries.TryGetValue("allowed-tools", out (YamlScalarNode KeyNode, YamlNode ValueNode) toolsEntry))
        {
            allowedTools = ValidateStringScalar(toolsEntry.ValueNode, "allowed-tools", errors, checkPlainPortability: true);
            if (allowedTools is not null)
            {
                ValidateSingleLineScalar(toolsEntry.KeyNode, toolsEntry.ValueNode, "allowed-tools", errors);
                if (string.IsNullOrWhiteSpace(allowedTools))
                {
                    errors.Add("AS009: frontmatter field 'allowed-tools' must not be empty when present.");
                }
            }
        }

        Dictionary<string, string>? metadata = null;
        if (entries.TryGetValue("metadata", out (YamlScalarNode KeyNode, YamlNode ValueNode) metaEntry))
        {
            if (metaEntry.ValueNode is not YamlMappingNode metaMapping)
            {
                errors.Add("AS008: frontmatter field 'metadata' must be a YAML mapping of string keys to string values.");
            }
            else
            {
                metadata = new Dictionary<string, string>(StringComparer.Ordinal);
                foreach (KeyValuePair<YamlNode, YamlNode> kvp in metaMapping.Children)
                {
                    string? metaKey = ValidateStringScalar(kvp.Key, "metadata key", errors, checkPlainPortability: false);
                    string fieldLabel = metaKey is not null ? $"metadata.{metaKey}" : "metadata value";
                    string? metaValue = ValidateStringScalar(kvp.Value, fieldLabel, errors, checkPlainPortability: true);
                    if (kvp.Key is YamlScalarNode metaKeyScalar && metaValue is not null)
                    {
                        ValidateSingleLineScalar(metaKeyScalar, kvp.Value, fieldLabel, errors);
                    }

                    if (metaKey is not null && metaValue is not null)
                    {
                        metadata[metaKey] = metaValue;
                    }
                }
            }
        }

        if (errors.Count > 0 || name is null || description is null)
        {
            return new ValidationResult(null, errors);
        }

        var parsed = new ParsedFrontmatter(
            Name: name,
            Description: description,
            License: license,
            Compatibility: compatibility,
            AllowedTools: allowedTools,
            Metadata: metadata,
            Body: body);
        return new ValidationResult(parsed, errors);
    }

    public static IReadOnlySet<string> ExtractReferencedRelativePaths(string markdownBody)
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        MatchCollection matches = ReferencePathRegex().Matches(markdownBody);
        for (int i = 0; i < matches.Count; i++)
        {
            paths.Add(matches[i].Value);
        }

        return paths;
    }

    public static void AssertStrictUtf8NoBomLfBytes(ReadOnlySpan<byte> rawBytes, string label)
    {
        if (rawBytes.Length >= 3 && rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF)
        {
            throw new InvalidOperationException($"{label} must not start with a UTF-8 BOM.");
        }

        string text = s_strictUtf8NoBom.GetString(rawBytes);
        if (text.Contains('\r', StringComparison.Ordinal))
        {
            throw new InvalidOperationException($"{label} must use LF line endings (CR found).");
        }
    }

    private static bool TryExtractFrontmatter(
        string lfContent,
        out string frontmatterYaml,
        out string body,
        out string? error)
    {
        frontmatterYaml = string.Empty;
        body = string.Empty;
        error = null;

        if (!lfContent.StartsWith("---\n", StringComparison.Ordinal))
        {
            error = "AS002: SKILL.md must start at byte 0 with '---\\n'.";
            return false;
        }

        int lineStart = 4;
        while (lineStart <= lfContent.Length)
        {
            int nextNewline = lfContent.IndexOf('\n', lineStart);
            int lineEnd = nextNewline >= 0 ? nextNewline : lfContent.Length;
            ReadOnlySpan<char> line = lfContent.AsSpan(lineStart, lineEnd - lineStart);

            if (line.SequenceEqual("---"))
            {
                frontmatterYaml = lfContent[4..lineStart];
                body = nextNewline >= 0 ? lfContent[(nextNewline + 1)..] : string.Empty;

                if (string.IsNullOrWhiteSpace(frontmatterYaml))
                {
                    error = "AS002: YAML frontmatter block is empty.";
                    return false;
                }

                return true;
            }

            if (nextNewline < 0)
            {
                break;
            }

            lineStart = nextNewline + 1;
        }

        error = "AS002: YAML frontmatter is missing a closing '---' delimiter.";
        return false;
    }

    private static void ValidateNoDuplicateKeys(string frontmatterYaml, List<string> errors)
    {
        var stack = new Stack<ContainerFrame>();
        try
        {
            using var reader = new StringReader(frontmatterYaml);
            var parser = new Parser(reader);
            while (parser.MoveNext())
            {
                ParsingEvent? current = parser.Current;
                if (current is null)
                {
                    continue;
                }

                if (current is AnchorAlias aliasEvent)
                {
                    errors.Add($"AS002: YAML alias '*{aliasEvent.Value}' at line {aliasEvent.Start.Line} is not portable in SKILL.md frontmatter.");
                }

                if (stack.Count == 0)
                {
                    if (current is MappingStart)
                    {
                        stack.Push(new ContainerFrame(ContainerKind.MappingExpectingKey, new HashSet<string>(StringComparer.Ordinal)));
                    }
                    else if (current is SequenceStart)
                    {
                        stack.Push(new ContainerFrame(ContainerKind.Sequence, null));
                    }

                    continue;
                }

                ContainerFrame top = stack.Peek();
                switch (top.Kind)
                {
                    case ContainerKind.MappingExpectingKey:
                        if (current is MappingEnd)
                        {
                            stack.Pop();
                        }
                        else if (current is Scalar keyScalar)
                        {
                            if (!top.Keys!.Add(keyScalar.Value))
                            {
                                errors.Add($"AS002: duplicate YAML mapping key '{keyScalar.Value}' at line {keyScalar.Start.Line}.");
                            }

                            top.Kind = ContainerKind.MappingExpectingValue;
                        }
                        else if (current is AnchorAlias)
                        {
                            top.Kind = ContainerKind.MappingExpectingValue;
                        }
                        else if (current is MappingStart)
                        {
                            top.Kind = ContainerKind.MappingExpectingValue;
                            stack.Push(new ContainerFrame(ContainerKind.MappingExpectingKey, new HashSet<string>(StringComparer.Ordinal)));
                        }
                        else if (current is SequenceStart)
                        {
                            top.Kind = ContainerKind.MappingExpectingValue;
                            stack.Push(new ContainerFrame(ContainerKind.Sequence, null));
                        }

                        break;

                    case ContainerKind.MappingExpectingValue:
                        top.Kind = ContainerKind.MappingExpectingKey;
                        if (current is MappingStart)
                        {
                            stack.Push(new ContainerFrame(ContainerKind.MappingExpectingKey, new HashSet<string>(StringComparer.Ordinal)));
                        }
                        else if (current is SequenceStart)
                        {
                            stack.Push(new ContainerFrame(ContainerKind.Sequence, null));
                        }

                        break;

                    case ContainerKind.Sequence:
                        if (current is SequenceEnd)
                        {
                            stack.Pop();
                        }
                        else if (current is MappingStart)
                        {
                            stack.Push(new ContainerFrame(ContainerKind.MappingExpectingKey, new HashSet<string>(StringComparer.Ordinal)));
                        }
                        else if (current is SequenceStart)
                        {
                            stack.Push(new ContainerFrame(ContainerKind.Sequence, null));
                        }

                        break;
                }
            }
        }
        catch (YamlException)
        {
            // Reported cleanly by YamlStream.Load immediately after.
        }
    }

    private static string? ValidateStringScalar(
        YamlNode node,
        string fieldName,
        List<string> errors,
        bool checkPlainPortability)
    {
        if (node is not YamlScalarNode scalar)
        {
            errors.Add($"Frontmatter field '{fieldName}' must be a YAML string scalar.");
            return null;
        }

        string value = scalar.Value ?? string.Empty;
        bool hasExplicitStringTag = !scalar.Tag.IsEmpty && string.Equals(scalar.Tag.Value, ExplicitYamlStringTag, StringComparison.Ordinal);

        if (!scalar.Tag.IsEmpty && !hasExplicitStringTag)
        {
            errors.Add($"Frontmatter field '{fieldName}' must not use non-string YAML tag '{scalar.Tag.Value}'.");
            return null;
        }

        if (scalar.Style == ScalarStyle.Plain && !hasExplicitStringTag)
        {
            if (IsYamlNonStringPlainLiteral(value))
            {
                errors.Add($"Frontmatter field '{fieldName}' has unquoted YAML non-string literal '{value}'; quote it to guarantee string typing across YAML 1.1/1.2 parsers.");
                return null;
            }

            if (checkPlainPortability)
            {
                if (value.Contains(": ", StringComparison.Ordinal) || value.EndsWith(':'))
                {
                    errors.Add($"Plain scalar frontmatter field '{fieldName}' must not contain ': ' or end with ':'.");
                }

                if (value.Contains(" #", StringComparison.Ordinal))
                {
                    errors.Add($"Plain scalar frontmatter field '{fieldName}' must not contain ' #'.");
                }
            }
        }

        return value;
    }

    private static void ValidateSingleLineScalar(
        YamlScalarNode keyNode,
        YamlNode valueNode,
        string fieldName,
        List<string> errors)
    {
        if (valueNode is not YamlScalarNode scalar)
        {
            return;
        }

        if (scalar.Style is ScalarStyle.Folded or ScalarStyle.Literal)
        {
            errors.Add($"Frontmatter field '{fieldName}' must be a single-line scalar (block scalar '{scalar.Style}' breaks line-wise harnesses such as Kiro CLI).");
        }

        if ((scalar.Value ?? string.Empty).Contains('\n', StringComparison.Ordinal))
        {
            errors.Add($"Frontmatter field '{fieldName}' must not contain embedded newlines.");
        }

        if (keyNode.Start.Line != scalar.Start.Line || scalar.Start.Line != scalar.End.Line)
        {
            errors.Add($"Frontmatter field '{fieldName}' must occupy a single physical line (key line {keyNode.Start.Line}, value lines {scalar.Start.Line}-{scalar.End.Line}).");
        }
    }

    private static void ValidateName(string name, string? expectedDirectoryName, List<string> errors)
    {
        string normalized = name.Trim().Normalize(NormalizationForm.FormKC);
        if (!string.Equals(name, normalized, StringComparison.Ordinal))
        {
            errors.Add($"AS003: skill name '{name}' must be NFKC-normalized without leading or trailing whitespace.");
        }

        if (normalized.Length == 0 || normalized.Length > MaxSkillNameLength)
        {
            errors.Add($"AS003: skill name length must be 1-{MaxSkillNameLength} characters (got {normalized.Length}).");
        }
        else if (!ValidSkillNameRegex().IsMatch(normalized))
        {
            errors.Add($"AS003: skill name '{name}' must be lowercase alphanumeric with single interior hyphens.");
        }

        if (!string.IsNullOrWhiteSpace(expectedDirectoryName))
        {
            string normalizedDir = expectedDirectoryName.Normalize(NormalizationForm.FormKC);
            if (!string.Equals(normalized, normalizedDir, StringComparison.Ordinal))
            {
                errors.Add($"AS004: skill name '{normalized}' must match directory name '{normalizedDir}'.");
            }
        }
    }

    private static bool IsYamlNonStringPlainLiteral(string value)
    {
        string trimmed = value.Trim();
        if (trimmed.Length == 0 || s_yamlNonStringKeywords.Contains(trimmed))
        {
            return true;
        }

        if (YamlNumericLiteralRegex().IsMatch(trimmed) || YamlIsoDateRegex().IsMatch(trimmed))
        {
            return true;
        }

        return double.TryParse(trimmed, NumberStyles.Float, CultureInfo.InvariantCulture, out _);
    }

    private static int CountLines(string lfContent)
    {
        int count = 0;
        for (int i = 0; i < lfContent.Length; i++)
        {
            if (lfContent[i] == '\n')
            {
                count++;
            }
        }

        if (lfContent.Length > 0 && lfContent[^1] != '\n')
        {
            count++;
        }

        return count;
    }

    [GeneratedRegex("^[a-z0-9]+(?:-[a-z0-9]+)*$", RegexOptions.CultureInvariant)]
    private static partial Regex ValidSkillNameRegex();

    [GeneratedRegex(@"^(?:[-+]?(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0[0-7_]+|[0-9][0-9_]*(?:\.[0-9_]*)?(?:[eE][-+]?[0-9_]+)?|\.[0-9][0-9_]*(?:[eE][-+]?[0-9_]+)?))$", RegexOptions.CultureInvariant)]
    private static partial Regex YamlNumericLiteralRegex();

    [GeneratedRegex(@"^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?)?$", RegexOptions.CultureInvariant)]
    private static partial Regex YamlIsoDateRegex();

    [GeneratedRegex(@"references/[A-Za-z0-9._-]+\.md", RegexOptions.CultureInvariant)]
    private static partial Regex ReferencePathRegex();
}
