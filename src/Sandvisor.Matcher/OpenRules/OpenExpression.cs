using System.Globalization;
using System.Text.RegularExpressions;
using Sandvisor.Matcher.Matching;
using static Sandvisor.Matcher.OpenRules.OpenRuleSet;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// A compiled, immutable predicate. All inputs remain scoped to the current event.
/// Unknown values survive negation, including when a predicate is used as an exception.
/// </summary>
internal sealed partial class OpenExpression
{
    private enum Form
    {
        Leaf,
        Map,
        All,
        Any,
        Not,
    }

    private const int PatternCost = 64;

    // The cost of a condition covers a text of this length. Longer ones take longer to search.
    private const int CharsPerCost = 1_024;

    // What the conditions compared by this thread have cost. A rule session evaluates a record on one thread.
    [ThreadStatic]
    private static int t_checks;

    // Whether this thread gave up on a pattern and left its condition open. The rule may still be decided by others.
    [ThreadStatic]
    private static bool t_patternTimedOut;

    private readonly Form _form;
    private readonly OpenExpression[] _children = [];
    private readonly Condition? _term;
    private readonly string? _list;
    private readonly bool? _caseSensitive;
    private readonly StringComparison _comparison;
    private readonly Regex[]? _patterns;
    private readonly WindowsPathPattern[]? _paths;
    private readonly ulong? _number;
    private readonly double? _decimalNumber;

    private OpenExpression(Form form, OpenExpression[] children, bool legacy = false)
    {
        _form = form;
        _children = children;
        HasCommandTerm = children.Any(static child => child.HasCommandTerm);
        TargetsLog = children.Any(static child => child.TargetsLog);
        UsesOptionalInput = children.Any(static child => child.UsesOptionalInput);
        Cost = legacy ? 1 : children.Sum(static child => child.Cost);
        if (legacy)
        {
            LegacyTerms = Array.ConvertAll(children, static child => child._term!);
        }
    }

    private OpenExpression(
        string name,
        Condition term,
        string? list = null,
        bool? caseSensitive = null,
        bool legacy = false)
    {
        _form = Form.Leaf;
        _term = term;
        _list = list;
        _caseSensitive = caseSensitive;
        bool exact = caseSensitive ?? (term.Operator == "equals" && term.ExactCase);
        _comparison = exact ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        Cost = Charge(term.Operator, term.Choices.Length);
        HasCommandTerm = term.Operator is "commandTerm" or "commandSwitch";
        TargetsLog = TargetsEventLog(name, term, legacy);
        UsesOptionalInput = name is "object.create" or ObservedObject or "file.read" || TargetsLog
            || term.Field == "data" || (!Allows(name, term.Field) && AllowsInput(name, term.Field));
        if (term.Operator is "regex" or "glob")
        {
            _patterns = Array.ConvertAll(term.Choices, choice => CompilePattern(choice, term.Operator == "glob", exact));
        }
        else if (term.Operator == "windowsPath")
        {
            _paths = Array.ConvertAll(term.Choices, choice => new WindowsPathPattern(choice, exact));
        }
        else if (term.Operator is "lt" or "lte" or "gt" or "gte")
        {
            if (IsDecimalNumericField(term.Field))
            {
                _decimalNumber = TryDecimalNumber(term.Choices[0], out double parsedDecimal)
                    ? parsedDecimal
                    : throw new InvalidDataException("Expected non-negative finite decimal text.");
            }
            else
            {
                _number = TryNumber(term.Choices[0], out ulong parsedInteger)
                    ? parsedInteger
                    : throw new InvalidDataException("Expected unsigned decimal text.");
            }
        }
    }

    internal bool UsesOptionalInput { get; }

    internal bool TargetsLog { get; }

    internal bool HasCommandTerm { get; }

    internal int Cost { get; }

    internal Condition[]? LegacyTerms { get; }

    /// <summary>Returns the cost of the conditions that this thread compared since the last call.</summary>
    internal static int TakeChecks()
    {
        int checks = t_checks;
        t_checks = 0;
        return checks;
    }

    /// <summary>Returns whether this thread gave up on a pattern since the last call.</summary>
    internal static bool TakePatternTimeout()
    {
        bool timedOut = t_patternTimedOut;
        t_patternTimedOut = false;
        return timedOut;
    }

    internal static OpenExpression FromLegacy(Condition[] terms, string eventName) =>
        new(Form.Map, Array.ConvertAll(terms, term => new OpenExpression(eventName, term, legacy: true)), legacy: true);

    internal static string? ReadField(OpenEvent item, string field)
    {
        // TrustLevel is always derived from the authoritative OpenEvent property, never from untrusted Fields.
        if (field == "trustLevel")
        {
            return item.TrustLevel == EventTrustLevel.HostVerified ? "HostVerified" : "GuestReported";
        }

        if (item.Fields.TryGetValue(field, out string? observed))
        {
            // An unresolved return status or caller cannot prove a negative or count as a distinct value.
            if (item.Event is ApiCall or ApiSignal && field is "outcome" or "trust" && observed == "unknown")
            {
                return null;
            }

            return observed;
        }

        if (field == "commandLength")
        {
            string? text = item.Fields.GetValueOrDefault("commandLine")
                ?? (item.Event == "script.observe" ? item.Fields.GetValueOrDefault("content") : null);
            return text is { Length: > 0 } command
                ? command.Length.ToString(CultureInfo.InvariantCulture)
                : null;
        }

        if (field == "extensionChanged" && item.Event == "file.rename")
        {
            const int MaxRenameFieldChars = 32_768;
            PathFields oldParts = PathFields.File(item.Fields.GetValueOrDefault("oldPath"), MaxRenameFieldChars);
            PathFields newParts = PathFields.File(item.Fields.GetValueOrDefault("path"), MaxRenameFieldChars);
            if (oldParts.Extension is null || newParts.Extension is null)
            {
                return null;
            }

            return string.Equals(oldParts.Extension, newParts.Extension, StringComparison.OrdinalIgnoreCase)
                ? "false"
                : "true";
        }

        if (AllowsInput(item.Event, field))
        {
            return null;
        }

        // Replay input accepts only original fields. Derive the same value for
        // comparison and distinct counts, without consulting the host file system.
        const int MaxFieldChars = 32_768;
        PathFields parts = item.Event is "process.start" or ProcessCpu
            ? PathFields.Image(item.Fields.GetValueOrDefault("imagePath"), item.Fields.GetValueOrDefault("process"), MaxFieldChars)
            : PathFields.File(
                item.Fields.GetValueOrDefault(field.StartsWith("old", StringComparison.Ordinal) ? "oldPath" : "path"),
                MaxFieldChars);
        t_checks += (parts.FullPath?.Length ?? 0) / CharsPerCost;
        return field switch
        {
            "arguments" when item.Event == "process.start" => CommandBoundary.ArgumentTail(
                item.Fields.GetValueOrDefault("commandLine"), parts.FullPath, parts.FileName, MaxFieldChars),
            "fileName" or "oldFileName" => parts.FileName,
            "stem" or "oldStem" => parts.Stem,
            "nameLength" or "oldNameLength" => parts.NameLength,
            "directory" or "oldDirectory" => parts.Directory,
            "extension" or "oldExtension" => parts.Extension,
            "stream" or "oldStream" => parts.Stream,
            _ => null,
        };
    }

    internal bool? Match(OpenEvent item)
    {
        if (_form == Form.Not)
        {
            return !_children[0].Match(item);
        }

        if (_term is not { } term)
        {
            return EvidenceLogic.Evaluate(_children, item, _form == Form.Any, static (child, current) => child.Match(current));
        }

        string? value = ReadField(item, term.Field);
        if (value is null)
        {
            t_checks++;
            return null;
        }

        t_checks += Cost * (1 + (value.Length / CharsPerCost));
        if (term.Operator == "notEmpty")
        {
            return !string.IsNullOrWhiteSpace(value);
        }

        // Source fields can be absent or blank. For derived parts an empty
        // string instead means the observed file has no such suffix or stream.
        if (value.Length == 0 && AllowsInput(item.Event, term.Field))
        {
            return null;
        }

        if (_patterns is not null)
        {
            return MatchesPattern(value);
        }

        if (_paths is not null)
        {
            // Validate the entire observation before a non-match can be inverted.
            if (GuestDrivePath.Normalize(value) is not { } guestPath)
            {
                return null;
            }

            foreach (WindowsPathPattern path in _paths)
            {
                if (path.Match(guestPath))
                {
                    return true;
                }
            }

            return false;
        }

        if (_decimalNumber is { } decimalLimit)
        {
            return MatchesDecimalNumber(term.Operator, value, decimalLimit);
        }

        if (_number is { } limit)
        {
            return MatchesNumber(term.Operator, value, limit);
        }

        foreach (string choice in term.Choices)
        {
            bool matched = term.Operator switch
            {
                "equals" => value.Equals(choice, _comparison),
                "startsWith" => value.StartsWith(choice, _comparison),
                "endsWith" => value.EndsWith(choice, _comparison),
                "contains" => value.Contains(choice, _comparison),
                "commandTerm" or "commandSwitch" => HasTerm(value, choice, term.Operator == "commandSwitch"),
                _ => throw new InvalidOperationException("Invalid compiled predicate."),
            };
            if (matched)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsDecimalNumericField(string field) => field is "entropy" or "cpuPercent";

    private static bool TargetsEventLog(string name, Condition term, bool legacy)
    {
        if (name is not ("file.read" or "file.delete"))
        {
            return false;
        }

        if (legacy)
        {
            return term.Field == "path"
                && term.Choices.Any(static path => path.EndsWith(".evtx", StringComparison.OrdinalIgnoreCase));
        }

        if (term.Field == "extension")
        {
            return term.Choices.Any(static value => value.Equals("evtx", StringComparison.OrdinalIgnoreCase));
        }

        return term.Field is "path" or "directory" or "fileName" && term.Choices.Any(static value =>
            value.Contains(".evtx", StringComparison.OrdinalIgnoreCase)
            || value.Contains(@"Winevt\Logs", StringComparison.OrdinalIgnoreCase)
            || value.Contains(@"Winevt\\Logs", StringComparison.OrdinalIgnoreCase)
            || value.Contains("Winevt/Logs", StringComparison.OrdinalIgnoreCase));
    }

    private static int Charge(string op, int count) => op switch
    {
        "regex" or "glob" => PatternCost * count,
        "windowsPath" => 8 * count,
        "notEmpty" => 1,
        _ => count,
    };

    private static bool TryNumber(string text, out ulong result) =>
        ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out result);

    private static bool TryDecimalNumber(string text, out double result)
    {
        if (double.TryParse(text, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out double parsed)
            && !double.IsNaN(parsed) && !double.IsInfinity(parsed) && parsed >= 0.0)
        {
            result = parsed;
            return true;
        }

        result = 0.0;
        return false;
    }

    private static bool? MatchesNumber(string op, string value, ulong limit)
    {
        if (!TryNumber(value, out ulong actual))
        {
            return null;
        }

        return op switch
        {
            "lt" => actual < limit,
            "lte" => actual <= limit,
            "gt" => actual > limit,
            "gte" => actual >= limit,
            _ => throw new InvalidOperationException("Invalid compiled comparison."),
        };
    }

    private static bool? MatchesDecimalNumber(string op, string value, double limit)
    {
        if (!TryDecimalNumber(value, out double actual))
        {
            return null;
        }

        return op switch
        {
            "lt" => actual < limit,
            "lte" => actual <= limit,
            "gt" => actual > limit,
            "gte" => actual >= limit,
            _ => throw new InvalidOperationException("Invalid compiled comparison."),
        };
    }

    private bool HasTerm(string text, string term, bool option)
    {
        for (int offset = 0; offset <= text.Length - term.Length;)
        {
            int start = text.IndexOf(term, offset, _comparison);
            if (start < 0)
            {
                return false;
            }

            if (CommandBoundary.IsTerm(text, option, start, start + term.Length))
            {
                return true;
            }

            offset = start + 1;
        }

        return false;
    }

    private static Regex CompilePattern(string text, bool glob, bool exact)
    {
        RegexOptions options = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
        if (!exact)
        {
            options |= RegexOptions.IgnoreCase;
        }

        if (glob)
        {
            // Match the whole field. A backslash in a Windows path is always literal.
            options |= RegexOptions.Singleline;
            text = @"\A" + Regex.Escape(text)
                .Replace(@"\*", ".*", StringComparison.Ordinal)
                .Replace(@"\?", ".", StringComparison.Ordinal) + @"\z";
        }
        else
        {
            ValidatePattern(text);
        }

        try
        {
            return new Regex(text, options, TimeSpan.FromMilliseconds(100));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            // Pattern parser exceptions may include authored values.
            throw new InvalidDataException("Invalid or unsupported pattern.");
        }
    }

    private bool? MatchesPattern(string value)
    {
        bool? result = false;
        foreach (Regex pattern in _patterns!)
        {
            bool? matched = MatchesPattern(pattern, value);
            if (matched == true)
            {
                return true;
            }

            if (matched is null)
            {
                result = null;
            }
        }

        t_patternTimedOut |= result is null;
        return result;
    }

    private static bool? MatchesPattern(Regex pattern, string value)
    {
        // The limit is wall-clock time, so a busy computer that pauses this thread can exceed it on the shortest
        // text. A record is evaluated only once, and a pause seldom repeats: try again before the match is lost.
        const int Attempts = 2;
        for (int attempt = 0; attempt < Attempts; attempt++)
        {
            try
            {
                return pattern.IsMatch(value);
            }
            catch (RegexMatchTimeoutException)
            {
                // The pattern keeps the states that it has built, so the next attempt has less to do.
            }
        }

        return null;
    }
}
