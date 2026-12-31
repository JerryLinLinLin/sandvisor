using System.Buffers;
using System.IO.Enumeration;
using System.Text;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Finds commands that stop, remove or reconfigure the agent, an event tracing session, an event log, a file system
/// filter or a Windows security component. Installers stop and configure their own services every day, so for services
/// the name must match too. They have no use for the other commands, which count whatever their target is.
/// </summary>
internal static class TamperCommandLine
{
    private const int MaxNesting = 4;

    // Keeps the work small for a hostile line that repeats a command thousands of times.
    private const int MaxArguments = 64;

    // No service name is this long.
    private const int MaxPatternLength = 256;

    // Also found where the line cannot be taken apart, for example because it is quoted too many times.
    private static readonly string[] s_unusualCommands =
    [
        "Stop-EtwTraceSession",
        "Set-EtwTraceProvider",
        "Remove-EtwTraceProvider",
        "fltmc unload",
        "logman stop",
        "logman delete",
        "logman update",
        "wevtutil cl",
        "wevtutil sl",
    ];

    private static readonly SearchValues<char> s_doubleQuotes = SearchValues.Create("\"\u201C\u201D\u201E");
    private static readonly SearchValues<char> s_singleQuotes = SearchValues.Create("'\u2018\u2019\u201A\u201B");
    private static readonly SearchValues<char> s_curlyQuotes =
        SearchValues.Create("\u201C\u201D\u201E\u2018\u2019\u201A\u201B");
    private static readonly char[] s_quotesAndBackslash = [.. "\"'\\\u201C\u201D\u201E\u2018\u2019\u201A\u201B"];

    private static readonly HashSet<string> s_commands = new(StringComparer.OrdinalIgnoreCase)
    {
        "sc",
        "net",
        "net1",
        "fltmc",
        "logman",
        "wevtutil",
        "spsv",
        "Stop-Service",
        "Suspend-Service",
        "Set-Service",
        "Remove-Service",
        "Stop-EtwTraceSession",
        "Set-EtwTraceProvider",
        "Remove-EtwTraceProvider",
    };

    private static readonly HashSet<string> s_securityServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "WinDefend",
        "WdNisSvc",
        "WdNisDrv",
        "WdFilter",
        "WdBoot",
        "MDCoreSvc",
        "Sense",
        "MsSecCore",
        "MsSecFlt",
        "MsSecWfp",
        "SecurityHealthService",
        "wscsvc",
        "webthreatdefsvc",
        "SgrmAgent",
        "SgrmBroker",
        "EventLog",
        "mpssvc",
        "mpsdrv",
        "BFE",

        // Security products whose service names do not show it. See s_securityProducts for the others.
        "CSFalconService",
        "CSAgent",
        "SentinelAgent",
        "SentinelStaticEngine",
        "SentinelHelperService",
        "SentinelMonitor",
        "CbDefense",
        "CbDefenseSensor",
        "cyserver",
        "CyveraService",
        "xagt",
        "ElasticEndpoint",
        "Elastic Endpoint",
        "HuntressAgent",
        "WazuhSvc",
        "SAVService",
        "SAVAdminService",
        "SntpService",
        "hmpalertsvc",
        "SepMasterService",
        "SmcService",
        "ccEvtMgr",
        "ccSetMgr",
        "masvc",
        "macmnsvc",
        "McShield",
        "McTaskManager",
        "mfefire",
        "mfemms",
        "mfevtp",
        "klnagent",
        "kavfs",
        "kavfsslp",
        "VSSERV",
        "bdredline",
        "EPSecurityService",
        "EPIntegrationService",
        "EPProtectedService",
        "EPUpdateService",
        "ntrtscan",
        "tmlisten",
        "TmCCSF",
        "TMBMServer",
        "ds_agent",
        "MBAMService",
        "MBEndpointAgent",
        "WRSVC",
        "aswbIDSAgent",
        "AntiVirService",
        "AntiVirSchedulerService",
        "PSANHost",
        "fshoster",

        // Display names, which "net stop" and Stop-Service accept as well.
        "Windows Event Log",
        "Windows Firewall",
        "Windows Security Service",
        "Security Center",
        "Base Filtering Engine",
    };

    // The rest of these names is a version, a bitness or the session of a user.
    private static readonly string[] s_servicePrefixes = ["WinFsp", "webthreatdefusersvc", "AVP", "Sysmon"];

    // Parts of service names and display names that only security products use.
    private static readonly string[] s_securityProducts =
    [
        "Defender",
        "Antivirus",
        "Anti-Virus",
        "Antimalware",
        "Anti-Malware",
        "Avast",
        "Avira",
        "Bitdefender",
        "Carbon Black",
        "CarbonBlack",
        "CrowdStrike",
        "Cybereason",
        "Cylance",
        "F-Secure",
        "Kaspersky",
        "Malwarebytes",
        "McAfee",
        "Norton",
        "Sophos",
        "Symantec",
        "Trellix",
        "Trend Micro",
        "Webroot",
    ];

    /// <summary>
    /// Returns whether <paramref name="commandLine"/> contains such a command, also inside quotes, as in
    /// <c>cmd /c "sc stop WinDefend"</c>. The caller chooses the first word of a command line freely, so
    /// <paramref name="imageName"/> says which program really runs.
    /// </summary>
    public static bool IsTampering(string? imageName, string commandLine, string agentServiceName)
    {
        string program = CommandName(imageName ?? string.Empty);
        string line = s_commands.Contains(program)
            ? string.Concat(program, " ", commandLine.AsSpan(FirstWordLength(commandLine)))
            : commandLine;
        var analysis = new Analysis(agentServiceName);

        // PowerShell takes curly quotes for straight ones, also as the other end of a pair. cmd and most programs
        // take them for text. A line can be written for either.
        return MentionsUnusualCommand(line)
            || analysis.ContainsTampering(line, nesting: 0)
            || (line.AsSpan().ContainsAny(s_curlyQuotes)
                && analysis.ContainsTampering(StraightenQuotes(line), nesting: 0));
    }

    private sealed class Analysis(string agentServiceName)
    {
        private readonly string _agentServiceName = agentServiceName;

        // A long line can name the same few words thousands of times.
        private readonly Dictionary<string, bool> _protectedWords = new(StringComparer.OrdinalIgnoreCase);

        public bool ContainsTampering(string text, int nesting)
        {
            if (nesting > MaxNesting)
            {
                text = RemoveQuotes(text);
            }

            List<List<string>> commands = Split(text);
            bool? mentionsProtectedService = null;
            foreach (List<string> command in commands)
            {
                for (int i = 0; i < command.Count; i++)
                {
                    string name = CommandName(command[i]);
                    if (s_commands.Contains(name)
                        && IsTamperingCommand(
                            name,
                            command.GetRange(i + 1, Math.Min(MaxArguments, command.Count - i - 1)),
                            isCutOff: command.Count - i - 1 > MaxArguments,
                            commands,
                            ref mentionsProtectedService))
                    {
                        return true;
                    }

                    if (command[i].Length < text.Length
                        && command[i].AsSpan().ContainsAny(" \t\r\n")
                        && ContainsTampering(command[i], nesting + 1))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private bool IsTamperingCommand(
            string name,
            List<string> arguments,
            bool isCutOff,
            List<List<string>> commands,
            ref bool? mentionsProtectedService)
        {
            switch (name.ToLowerInvariant())
            {
                case "fltmc":
                    return TryTakeVerb(arguments, isCutOff, "unload", "detach");
                case "logman":
                    return TryTakeVerb(arguments, isCutOff, "stop", "delete", "update");
                case "wevtutil":
                    return TryTakeVerb(arguments, isCutOff, "cl", "clear-log", "sl", "set-log");
                case "stop-etwtracesession":
                case "set-etwtraceprovider":
                case "remove-etwtraceprovider":
                    return true;
                case "sc":
                    // sc [\\server] verb name
                    _ = arguments.RemoveAll(static a => a.StartsWith(@"\\", StringComparison.Ordinal));
                    return TryTakeVerb(arguments, isCutOff, "stop", "pause", "delete", "config", "sdset")
                        && arguments.Count > 0
                        && (IsProtectedService(arguments[0]) || IsKnownOnlyAtRunTime(arguments[0]));
                case "net":
                case "net1":
                    return TryTakeVerb(arguments, isCutOff, "stop", "pause")
                        && NamesProtectedService(
                            arguments.FindAll(static a => !IsOption(a)).Take(1),
                            isCutOff,
                            commands,
                            ref mentionsProtectedService);
                case "set-service":
                    return NamesProtectedService(
                        WithoutNewTexts(arguments), isCutOff, commands, ref mentionsProtectedService);
                case "stop-service":
                case "spsv":
                case "suspend-service":
                case "remove-service":
                    return NamesProtectedService(arguments, isCutOff, commands, ref mentionsProtectedService);
                default:
                    return false;
            }
        }

        /// <summary>
        /// Whether one of the arguments names a protected service. When the name is not written out, it counts
        /// only if a protected one appears elsewhere, as in <c>Get-Service WinDefend | Stop-Service</c>, because
        /// ordinary scripts do that as well.
        /// </summary>
        private bool NamesProtectedService(
            IEnumerable<string> arguments,
            bool isCutOff,
            List<List<string>> commands,
            ref bool? mentionsProtectedService)
        {
            bool isNameWrittenOut = false;
            bool isPartUnknown = isCutOff;
            foreach (string argument in arguments)
            {
                if (IsProtectedService(argument))
                {
                    return true;
                }

                isNameWrittenOut |= !IsOption(argument);
                isPartUnknown |= IsKnownOnlyAtRunTime(argument);
            }

            return (!isNameWrittenOut || isPartUnknown)
                && (mentionsProtectedService ??= commands.Exists(command => command.Exists(IsProtectedService)));
        }

        /// <summary>
        /// <c>Set-Service</c> gives the service a new description or display name with these. For the other
        /// commands, <c>-DisplayName</c> says which service is meant.
        /// </summary>
        private static IEnumerable<string> WithoutNewTexts(List<string> arguments)
        {
            for (int i = 0; i < arguments.Count; i++)
            {
                string argument = arguments[i];
                int colon = argument.IndexOf(':', StringComparison.Ordinal);
                string option = colon < 0 ? argument : argument[..colon];
                if (option.Length < 3
                    || !("-Description".StartsWith(option, StringComparison.OrdinalIgnoreCase)
                        || "-DisplayName".StartsWith(option, StringComparison.OrdinalIgnoreCase)))
                {
                    yield return argument;
                }
                else if (colon < 0 || colon == argument.Length - 1)
                {
                    i++;
                }
            }
        }

        private bool IsProtectedService(string word)
        {
            // What is left of the quotes when a line is quoted several times.
            string name = OptionValue(word).Trim(s_quotesAndBackslash);
            if (name.Length == 0)
            {
                return false;
            }

            if (!_protectedWords.TryGetValue(name, out bool isProtected))
            {
                isProtected = string.Equals(name, _agentServiceName, StringComparison.OrdinalIgnoreCase)
                    || s_securityServices.Contains(name)
                    || s_servicePrefixes.Any(prefix => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    || s_securityProducts.Any(product => name.Contains(product, StringComparison.OrdinalIgnoreCase))
                    || MatchesProtectedService(name);
                _protectedWords.Add(name, isProtected);
            }

            return isProtected;
        }

        private bool MatchesProtectedService(string pattern)
        {
            if (!pattern.AsSpan().ContainsAny('*', '?'))
            {
                return false;
            }

            return pattern.Length > MaxPatternLength
                || Matches(_agentServiceName)
                || s_securityServices.Any(Matches);

            bool Matches(string service) => FileSystemName.MatchesSimpleExpression(pattern, service, ignoreCase: true);
        }
    }

    private static bool MentionsUnusualCommand(string text)
    {
        foreach (string command in s_unusualCommands)
        {
            for (int start = 0; (start = text.IndexOf(command, start, StringComparison.OrdinalIgnoreCase)) >= 0;)
            {
                start += command.Length;
                if (start == text.Length || !(char.IsLetterOrDigit(text[start]) || text[start] is '.' or '-' or '_'))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static string StraightenQuotes(string text) => string.Create(text.Length, text, static (result, source) =>
    {
        for (int i = 0; i < source.Length; i++)
        {
            result[i] = s_doubleQuotes.Contains(source[i]) ? '"' : s_singleQuotes.Contains(source[i]) ? '\'' : source[i];
        }
    });

    private static string RemoveQuotes(string text) => string.Create(text.Length, text, static (result, source) =>
    {
        for (int i = 0; i < source.Length; i++)
        {
            result[i] = s_quotesAndBackslash.Contains(source[i]) ? ' ' : source[i];
        }
    });

    /// <summary>
    /// Finds and removes the verb. Options may come before it, and some of them have a value of their own, as in
    /// <c>logman -s SERVER stop NAME</c>. If there are so many that the verb is out of sight, it counts as found.
    /// </summary>
    private static bool TryTakeVerb(List<string> arguments, bool isCutOff, params string[] verbs)
    {
        for (int i = 0; i < arguments.Count; i++)
        {
            if (verbs.Contains(arguments[i], StringComparer.OrdinalIgnoreCase))
            {
                arguments.RemoveAt(i);
                return true;
            }

            if (!IsOption(arguments[i]) && (i == 0 || !IsOption(arguments[i - 1])))
            {
                return false;
            }
        }

        return isCutOff;
    }

    /// <summary>
    /// The length of the first word, which stands for the program. It ends at a blank outside of quotes, may be
    /// empty, and is never looked at by the program itself.
    /// </summary>
    private static int FirstWordLength(string commandLine)
    {
        bool isQuoted = false;
        for (int i = 0; i < commandLine.Length; i++)
        {
            if (commandLine[i] == '"')
            {
                isQuoted = !isQuoted;
            }
            else if (!isQuoted && commandLine[i] is ' ' or '\t')
            {
                return i;
            }
        }

        return commandLine.Length;
    }

    private static bool IsOption(string argument) => argument.Length > 0 && argument[0] is '-' or '/';

    /// <summary><c>-Name:x</c> and <c>/ms:x</c> carry their value in the same word.</summary>
    private static string OptionValue(string argument) =>
        IsOption(argument) ? argument[(argument.IndexOf(':', StringComparison.Ordinal) + 1)..] : argument;

    private static bool IsKnownOnlyAtRunTime(string argument) =>
        argument.Length > 0 && (argument[0] is '$' or '(' or '@' || argument.AsSpan().ContainsAny("%!*?"));

    /// <summary>
    /// <c>C:\Windows\System32\sc.exe</c>, <c>@sc</c>, <c>SC</c> and the end of <c>cmd /csc</c> all run the same
    /// program.
    /// </summary>
    private static string CommandName(string word)
    {
        ReadOnlySpan<char> name = word.AsSpan().Trim(s_quotesAndBackslash).Trim('@').Trim(s_quotesAndBackslash);
        if (name.StartsWith("/c", StringComparison.OrdinalIgnoreCase)
            || name.StartsWith("/k", StringComparison.OrdinalIgnoreCase))
        {
            name = name[2..];
        }

        name = name[(name.LastIndexOfAny('\\', '/') + 1)..];
        return (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name).ToString();
    }

    /// <summary>
    /// Splits a line into commands and words the way cmd and PowerShell do, as far as both agree. Quoted text stays
    /// one word, with the quotes removed.
    /// </summary>
    private static List<List<string>> Split(string text)
    {
        List<List<string>> commands = [];
        List<string> command = [];
        var word = new StringBuilder();
        bool isInWord = false;
        bool isVariable = false;
        char quote = '\0';

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            char next = i + 1 < text.Length ? text[i + 1] : '\0';
            if (c == '\\' && next == '"')
            {
                _ = word.Append('"');
                isInWord = true;
                i++;
            }
            else if (c == '`' || (c == '^' && quote == '\0'))
            {
                // Escape characters, also used to break up words. Before a line end they continue the line.
                i += next == '\r' && i + 2 < text.Length && text[i + 2] == '\n' ? 2 : next == '\n' ? 1 : 0;
            }
            else if (quote != '\0')
            {
                if (c == quote || (IsCurly(quote) && IsSameKind(c, quote)))
                {
                    quote = '\0';
                }
                else
                {
                    _ = word.Append(c);
                }
            }
            else if (s_doubleQuotes.Contains(c)
                || (s_singleQuotes.Contains(c) && !isInWord && text.AsSpan(i + 1).ContainsAny(s_singleQuotes)))
            {
                quote = c;
                isInWord = true;
            }
            else if (c is '&' or '|' or ';' or '\n')
            {
                EndWord();
                commands.Add(command);
                command = [];
            }
            else if (c is '(' or ')' or '{' or '}')
            {
                EndWord();
                command.Add(c.ToString());
            }
            else if (c is ',' or '<' or '>'
                || char.IsWhiteSpace(c)
                || (c == '=' && (word.Length == 0 || isVariable)))
            {
                // PowerShell needs no blanks around the = of an assignment: $x=Stop-Service.
                EndWord();
            }
            else
            {
                _ = word.Append(c);
                isInWord = true;
                isVariable |= c == '$';
            }
        }

        EndWord();
        commands.Add(command);
        return commands;

        static bool IsCurly(char ch) => s_curlyQuotes.Contains(ch);

        static bool IsSameKind(char ch, char other) => s_doubleQuotes.Contains(ch)
            ? s_doubleQuotes.Contains(other)
            : s_singleQuotes.Contains(ch) && s_singleQuotes.Contains(other);

        void EndWord()
        {
            if (word.Length > 0)
            {
                command.Add(word.ToString());
                _ = word.Clear();
            }

            isInWord = false;
            isVariable = false;
        }
    }
}
