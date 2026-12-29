using System.Globalization;

namespace Sandvisor.Cli.Infrastructure;

internal readonly record struct CliOptionSpec(
    string LongName,
    string? ShortName = null,
    bool ExpectsValue = false,
    bool Repeatable = false);

internal sealed class ParsedCommandArgs
{
    private readonly Dictionary<string, List<string>> _values;
    private readonly HashSet<string> _flags;

    public ParsedCommandArgs(
        Dictionary<string, List<string>> values,
        HashSet<string> flags,
        IReadOnlyList<string> positionals)
    {
        _values = values;
        _flags = flags;
        Positionals = positionals;
    }

    public IReadOnlyList<string> Positionals { get; }

    public bool HasFlag(string longName) => _flags.Contains(longName);

    public bool HasOption(string longName) => _values.ContainsKey(longName);

    public string? GetValue(string longName) =>
        _values.TryGetValue(longName, out List<string>? list) && list.Count > 0
            ? list[^1]
            : null;

    public IReadOnlyList<string> GetValues(string longName) =>
        _values.TryGetValue(longName, out List<string>? list)
            ? list
            : [];

    public int? GetInt(string longName, int min, int max, string? command = null)
    {
        string? raw = GetValue(longName);
        if (raw is null)
        {
            return null;
        }

        if (!int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed)
            || parsed < min
            || parsed > max)
        {
            throw CliException.Usage(
                $"Invalid value '{raw}' for option '--{longName}'. Expected an integer between {min} and {max}.",
                command: command);
        }

        return parsed;
    }

    public long? GetLong(string longName, long min, long max, string? command = null)
    {
        string? raw = GetValue(longName);
        if (raw is null)
        {
            return null;
        }

        if (!long.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed)
            || parsed < min
            || parsed > max)
        {
            throw CliException.Usage(
                $"Invalid value '{raw}' for option '--{longName}'. Expected an integer between {min} and {max}.",
                command: command);
        }

        return parsed;
    }

    public bool? GetMutuallyExclusiveBool(string trueFlag, string falseFlag, string? command = null)
    {
        bool hasTrue = HasFlag(trueFlag);
        bool hasFalse = HasFlag(falseFlag);
        if (hasTrue && hasFalse)
        {
            throw CliException.Usage(
                $"Options '--{trueFlag}' and '--{falseFlag}' cannot be used together.",
                command: command);
        }

        if (hasTrue)
        {
            return true;
        }

        if (hasFalse)
        {
            return false;
        }

        return null;
    }
}

internal static class CliArgumentParser
{
    public const int MinTimeoutSeconds = 1;
    public const int MaxTimeoutSeconds = 86_400;

    // Known command options that consume the immediately following token as a value,
    // ensuring values like '--args -h' or '--search -q' are never stripped as global flags.
    private static readonly HashSet<string> s_valueExpectingCommandOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "--args", "--search", "--filter", "--name", "--description",
        "--sandbox", "--template", "--mode", "--delivery", "--target",
        "--network", "--vpn-adapter", "--bridge-adapter", "--clipboard",
        "--gpu", "--gpu-device", "--paths-file", "--operation-id",
        "--cpu", "--memory-mb", "--border-color", "--add-share", "--remove-share",
        "--host", "--guest", "--address", "--protocol", "--ports",
        "--tab", "--page", "--page-size", "--logic", "--sort", "--after-seq", "--boot-seq", "--model",
        "--path", "--output", "-o", "--pid", "--base-image", "--iso", "--index",
        "--actions", "--after", "--before", "--before-ts", "--limit", "--category", "--severity", "--min-severity",
        "--channel", "--ref", "--scope", "--project-dir", "--agent", "--dir",
        "--lifecycle",
        "--shell", "-s", "--workdir", "-w", "--env", "-e",
        "--max-output-kb", "--output-encoding", "--max-mb", "--guest-ip", "--eve", "--events",
        "--hwnd", "--x", "--y", "--width", "--height",
        "--from-x", "--from-y", "--to-x", "--to-y", "--duration-ms",
        "--delta", "--button", "--method", "--snapshot-id", "--text", "--key",
        "--max-depth", "--max-nodes", "--screenshot", "--rect", "--max-width",
        "--format", "--quality", "--exe", "--file",
        "--window-title", "--automation-id", "--lease-ttl",
    };

    internal static HashSet<string> BuildValueExpectingOptionSet(ReadOnlySpan<CliOptionSpec> specs)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < specs.Length; i++)
        {
            if (!specs[i].ExpectsValue)
            {
                continue;
            }

            set.Add("--" + specs[i].LongName);
            if (!string.IsNullOrWhiteSpace(specs[i].ShortName))
            {
                set.Add("-" + specs[i].ShortName);
            }
        }

        return set;
    }

    public static (CliGlobalOptions Globals, string[] RemainingArgs) ExtractGlobalOptions(
        string[] args,
        CliRuntimeEnvironment env)
    {
        bool json = false;
        bool quiet = false;
        bool noColor = env.HasNoColorEnv();
        bool elevate = false;
        bool noElevate = false;
        bool nonInteractive = false;
        bool help = false;
        bool version = false;
        TimeSpan? timeout = null;

        var remaining = new List<string>(args.Length);
        bool afterDoubleDash = false;
        bool nextTokenIsOptionValue = false;

        for (int i = 0; i < args.Length; i++)
        {
            string token = args[i];
            if (afterDoubleDash)
            {
                remaining.Add(token);
                continue;
            }

            if (nextTokenIsOptionValue)
            {
                nextTokenIsOptionValue = false;
                remaining.Add(token);
                continue;
            }

            if (string.Equals(token, "--", StringComparison.Ordinal))
            {
                afterDoubleDash = true;
                remaining.Add(token);
                continue;
            }

            if (string.Equals(token, "--json", StringComparison.OrdinalIgnoreCase))
            {
                json = true;
                continue;
            }

            if (string.Equals(token, "--quiet", StringComparison.OrdinalIgnoreCase)
                || string.Equals(token, "-q", StringComparison.Ordinal))
            {
                quiet = true;
                continue;
            }

            if (string.Equals(token, "--no-color", StringComparison.OrdinalIgnoreCase))
            {
                noColor = true;
                continue;
            }

            if (string.Equals(token, "--elevate", StringComparison.OrdinalIgnoreCase))
            {
                elevate = true;
                continue;
            }

            if (string.Equals(token, "--no-elevate", StringComparison.OrdinalIgnoreCase))
            {
                noElevate = true;
                continue;
            }

            if (string.Equals(token, "--non-interactive", StringComparison.OrdinalIgnoreCase))
            {
                nonInteractive = true;
                continue;
            }

            if (string.Equals(token, "--help", StringComparison.OrdinalIgnoreCase)
                || string.Equals(token, "-h", StringComparison.OrdinalIgnoreCase))
            {
                help = true;
                continue;
            }

            if (string.Equals(token, "--version", StringComparison.OrdinalIgnoreCase)
                || string.Equals(token, "-V", StringComparison.Ordinal))
            {
                version = true;
                continue;
            }

            if (string.Equals(token, "--timeout", StringComparison.OrdinalIgnoreCase))
            {
                if (i + 1 >= args.Length)
                {
                    throw CliException.Usage("Option '--timeout' requires a positive integer value in seconds.");
                }

                timeout = ParseTimeoutSeconds(args[++i]);
                continue;
            }

            if (token.StartsWith("--timeout=", StringComparison.OrdinalIgnoreCase))
            {
                timeout = ParseTimeoutSeconds(token["--timeout=".Length..]);
                continue;
            }

            remaining.Add(token);
            if (s_valueExpectingCommandOptions.Contains(token))
            {
                nextTokenIsOptionValue = true;
            }
        }

        if (json && quiet)
        {
            throw CliException.Usage("Options '--json' and '--quiet' cannot be used together.");
        }

        if (elevate && noElevate)
        {
            throw CliException.Usage("Options '--elevate' and '--no-elevate' cannot be used together.");
        }

        if (elevate && nonInteractive)
        {
            throw CliException.Usage("Options '--elevate' and '--non-interactive' cannot be used together.");
        }

        CliOutputMode outputMode = json
            ? CliOutputMode.Json
            : quiet
                ? CliOutputMode.Quiet
                : CliOutputMode.Human;

        CliElevationPolicy elevationPolicy = elevate
            ? CliElevationPolicy.ForceElevate
            : noElevate
                ? CliElevationPolicy.NoElevate
                : CliElevationPolicy.Auto;

        var globals = new CliGlobalOptions(
            OutputMode: outputMode,
            NoColor: noColor,
            ElevationPolicy: elevationPolicy,
            NonInteractive: nonInteractive,
            HelpRequested: help,
            VersionRequested: version,
            TimeoutOverride: timeout);

        return (globals, [.. remaining]);
    }

    public static ParsedCommandArgs Parse(
        ReadOnlySpan<string> args,
        IReadOnlyList<CliOptionSpec> specs,
        string commandName)
    {
        var byLong = new Dictionary<string, CliOptionSpec>(specs.Count, StringComparer.OrdinalIgnoreCase);
        var byShort = new Dictionary<string, CliOptionSpec>(specs.Count, StringComparer.Ordinal);
        var knownNames = new List<string>(specs.Count);

        for (int i = 0; i < specs.Count; i++)
        {
            CliOptionSpec spec = specs[i];
            byLong[spec.LongName] = spec;
            knownNames.Add("--" + spec.LongName);
            if (!string.IsNullOrEmpty(spec.ShortName))
            {
                byShort[spec.ShortName] = spec;
            }
        }

        var values = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var flags = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var positionals = new List<string>();
        bool afterDoubleDash = false;

        for (int i = 0; i < args.Length; i++)
        {
            string token = args[i];
            if (afterDoubleDash)
            {
                positionals.Add(token);
                continue;
            }

            if (string.Equals(token, "--", StringComparison.Ordinal))
            {
                afterDoubleDash = true;
                continue;
            }

            if (token.StartsWith("--", StringComparison.Ordinal) && token.Length > 2)
            {
                string body = token[2..];
                int eqIndex = body.IndexOf('=', StringComparison.Ordinal);
                string optName = eqIndex >= 0 ? body[..eqIndex] : body;
                string? inlineVal = eqIndex >= 0 ? body[(eqIndex + 1)..] : null;

                if (!byLong.TryGetValue(optName, out CliOptionSpec spec))
                {
                    string? suggestion = SuggestClosest("--" + optName, knownNames);
                    string hint = suggestion is not null
                        ? $"Did you mean '{suggestion}'? Run 'sandvisor {commandName} --help' to see valid options."
                        : $"Run 'sandvisor {commandName} --help' to see valid options.";
                    throw CliException.Usage(
                        $"Unknown option '--{optName}' for command '{commandName}'.",
                        hint: hint,
                        command: commandName);
                }

                if (spec.ExpectsValue)
                {
                    string value;
                    if (inlineVal is not null)
                    {
                        value = inlineVal;
                    }
                    else
                    {
                        if (i + 1 >= args.Length)
                        {
                            throw CliException.Usage(
                                $"Option '--{spec.LongName}' requires a value.",
                                hint: $"Run 'sandvisor {commandName} --help' for usage.",
                                command: commandName);
                        }

                        value = args[++i];
                    }

                    AddOptionValue(values, spec, value, commandName);
                }
                else
                {
                    if (inlineVal is not null)
                    {
                        throw CliException.Usage(
                            $"Flag '--{spec.LongName}' does not accept a value.",
                            command: commandName);
                    }

                    flags.Add(spec.LongName);
                }

                continue;
            }

            if (token.StartsWith('-') && token.Length > 1)
            {
                string shortKey = token[1..];
                string? inlineVal = null;
                int eqIndex = shortKey.IndexOf('=', StringComparison.Ordinal);
                if (eqIndex >= 0)
                {
                    inlineVal = shortKey[(eqIndex + 1)..];
                    shortKey = shortKey[..eqIndex];
                }

                if (!byShort.TryGetValue(shortKey, out CliOptionSpec spec))
                {
                    // Allow negative numeric literals (e.g., '-1') as positional values when not a defined short flag.
                    if (inlineVal is null && char.IsAsciiDigit(token[1]))
                    {
                        positionals.Add(token);
                        continue;
                    }

                    string? suggestion = SuggestClosest(token, knownNames);
                    string hint = suggestion is not null
                        ? $"Did you mean '{suggestion}'? Run 'sandvisor {commandName} --help' to see valid options."
                        : $"Run 'sandvisor {commandName} --help' to see valid options.";
                    throw CliException.Usage(
                        $"Unknown option '{token}' for command '{commandName}'.",
                        hint: hint,
                        command: commandName);
                }

                if (spec.ExpectsValue)
                {
                    string value;
                    if (inlineVal is not null)
                    {
                        value = inlineVal;
                    }
                    else
                    {
                        if (i + 1 >= args.Length)
                        {
                            throw CliException.Usage(
                                $"Option '-{shortKey}' (--{spec.LongName}) requires a value.",
                                command: commandName);
                        }

                        value = args[++i];
                    }

                    AddOptionValue(values, spec, value, commandName);
                }
                else
                {
                    if (inlineVal is not null)
                    {
                        throw CliException.Usage(
                            $"Flag '-{shortKey}' (--{spec.LongName}) does not accept a value.",
                            command: commandName);
                    }

                    flags.Add(spec.LongName);
                }

                continue;
            }

            positionals.Add(token);
        }

        return new ParsedCommandArgs(values, flags, positionals);
    }

    public static string? SuggestClosest(string input, IReadOnlyList<string> candidates, int maxDistance = 2)
    {
        if (string.IsNullOrWhiteSpace(input) || candidates.Count == 0)
        {
            return null;
        }

        string normalized = input.Trim().ToLowerInvariant();
        string? best = null;
        int bestDistance = maxDistance + 1;

        for (int i = 0; i < candidates.Count; i++)
        {
            string candidate = candidates[i];
            int dist = ComputeLevenshteinDistance(normalized, candidate.ToLowerInvariant());
            if (dist < bestDistance)
            {
                bestDistance = dist;
                best = candidate;
            }
        }

        return best;
    }

    private static void AddOptionValue(
        Dictionary<string, List<string>> values,
        CliOptionSpec spec,
        string value,
        string commandName)
    {
        if (!values.TryGetValue(spec.LongName, out List<string>? list))
        {
            list = [];
            values[spec.LongName] = list;
        }
        else if (!spec.Repeatable)
        {
            throw CliException.Usage(
                $"Option '--{spec.LongName}' may only be specified once.",
                command: commandName);
        }

        list.Add(value);
    }

    private static TimeSpan ParseTimeoutSeconds(string raw)
    {
        if (!int.TryParse(raw.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int seconds)
            || seconds < MinTimeoutSeconds
            || seconds > MaxTimeoutSeconds)
        {
            throw CliException.Usage(
                $"Invalid --timeout value '{raw}'. Expected an integer between {MinTimeoutSeconds} and {MaxTimeoutSeconds} seconds.");
        }

        return TimeSpan.FromSeconds(seconds);
    }

    private static int ComputeLevenshteinDistance(string source, string target)
    {
        if (source.Length == 0)
        {
            return target.Length;
        }

        if (target.Length == 0)
        {
            return source.Length;
        }

        int[] prev = new int[target.Length + 1];
        int[] curr = new int[target.Length + 1];

        for (int j = 0; j <= target.Length; j++)
        {
            prev[j] = j;
        }

        for (int i = 1; i <= source.Length; i++)
        {
            curr[0] = i;
            for (int j = 1; j <= target.Length; j++)
            {
                int cost = source[i - 1] == target[j - 1] ? 0 : 1;
                curr[j] = Math.Min(
                    Math.Min(curr[j - 1] + 1, prev[j] + 1),
                    prev[j - 1] + cost);
            }

            (prev, curr) = (curr, prev);
        }

        return prev[target.Length];
    }

    public static CliException UnknownSubcommand(
        string commandPrefix,
        string subcommand,
        IReadOnlyList<string> validSubcommands)
    {
        string? suggestion = SuggestClosest(subcommand, validSubcommands);
        string validList = string.Join(", ", validSubcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor {commandPrefix} {suggestion}'? Valid subcommands: {validList}."
            : $"Valid subcommands: {validList}.";
        return CliException.Usage(
            $"Unknown '{commandPrefix}' subcommand '{subcommand}'.",
            hint: hint,
            command: commandPrefix);
    }
}
