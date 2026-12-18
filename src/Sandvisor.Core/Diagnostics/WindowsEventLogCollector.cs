using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Diagnostics;

/// <summary>
/// Native AOT-safe Windows Event Log collector using <c>wevtapi.dll</c> P/Invoke.
/// Queries bounded Warning/Error/Critical events from the past 48 hours across
/// application crashes, Service Control Manager, Hyper-V HCS/Worker, HNS, and WinNat
/// with a strict wall-clock timeout so diagnostic export can never hang.
/// </summary>
public static partial class WindowsEventLogCollector
{
    private sealed class SafeEvtHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeEvtHandle()
            : base(ownsHandle: true)
        {
        }

        public SafeEvtHandle(nint existingHandle)
            : base(ownsHandle: true)
        {
            SetHandle(existingHandle);
        }

        protected override bool ReleaseHandle()
        {
            return NativeMethods.EvtClose(handle) != 0;
        }
    }

    private readonly record struct EventChannelSpec(
        string ChannelName,
        string XPathQuery,
        int MaxEvents,
        string[]? KeywordFilter = null);

    private const uint EvtQueryChannelPath = 0x00000001u;
    private const uint EvtQueryReverseDirection = 0x00000200u;
    private const uint EvtRenderEventXml = 1u;
    private const int ErrorAccessDenied = 5;
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorNoMoreItems = 259;
    private const int ErrorEvtChannelNotFound = 15007;

    private const int MaxTotalEvents = 50;
    private const int MaxRenderedCharsPerEvent = 600;
    private const uint EvtNextTimeoutMs = 250u;
    private static readonly TimeSpan s_defaultTimeout = TimeSpan.FromSeconds(3);

    private const long LookbackWindowMs = 48L * 60 * 60 * 1000;

    private static readonly string[] s_scmKeywords =
    [
        "Sandvisor",
        "vmcompute",
        "vmms",
        "hns",
        "WinNat",
        "Host Compute",
        "Host Network",
    ];

    private static readonly EventChannelSpec[] s_channels =
    [
        new(
            "Application",
            $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {LookbackWindowMs}] and (Provider[@Name='.NET Runtime'] or Provider[@Name='Application Error'] or Provider[@Name='Windows Error Reporting'] or Provider[@Name='SandvisorService'] or Provider[@Name='Sandvisor'])]]",
            MaxEvents: 15),
        new(
            "System",
            $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {LookbackWindowMs}] and Provider[@Name='Service Control Manager']]]",
            MaxEvents: 10,
            KeywordFilter: s_scmKeywords),
        new(
            "Microsoft-Windows-Hyper-V-Compute-Admin",
            $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {LookbackWindowMs}]]]",
            MaxEvents: 10),
        new(
            "Microsoft-Windows-Hyper-V-Compute-Operational",
            $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {LookbackWindowMs}]]]",
            MaxEvents: 8),
        new(
            "Microsoft-Windows-Hyper-V-Worker-Admin",
            $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {LookbackWindowMs}]]]",
            MaxEvents: 8),
        new(
            "Microsoft-Windows-Host-Network-Service-Admin",
            $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {LookbackWindowMs}]]]",
            MaxEvents: 8),
        new(
            "Microsoft-Windows-WinNat/Oper",
            $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {LookbackWindowMs}]]]",
            MaxEvents: 6),
    ];

    public static async Task<string> CollectSummaryAsync(
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        TimeSpan effectiveTimeout = timeout ?? s_defaultTimeout;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);

        try
        {
            return await Task.Run(() => CollectSummarySync(timeoutCts.Token), CancellationToken.None)
                .WaitAsync(effectiveTimeout, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return "Windows Event Log Summary\r\n=========================\r\n(timed out while querying Windows Event Log)\r\n";
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return "Windows Event Log Summary\r\n=========================\r\n(timed out while querying Windows Event Log)\r\n";
        }
    }

    private static string CollectSummarySync(CancellationToken cancellationToken)
    {
        var sb = new StringBuilder(4096);
        sb.AppendLine("Windows Event Log Summary (last 48h, Warning/Error/Critical)");
        sb.AppendLine("============================================================");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"CapturedAtUtc: {DateTimeOffset.UtcNow:O}"));
        sb.AppendLine();

        int remainingTotal = MaxTotalEvents;
        for (int i = 0; i < s_channels.Length && remainingTotal > 0; i++)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                sb.AppendLine("[collection timed out; remaining channels skipped]");
                break;
            }

            EventChannelSpec spec = s_channels[i];
            int channelBudget = Math.Min(spec.MaxEvents, remainingTotal);
            int collected = AppendChannelEvents(sb, spec, channelBudget, cancellationToken);
            remainingTotal -= collected;
        }

        return sb.ToString();
    }

    private static unsafe int AppendChannelEvents(
        StringBuilder sb,
        EventChannelSpec spec,
        int maxEvents,
        CancellationToken cancellationToken)
    {
        sb.AppendLine(CultureInfo.InvariantCulture, $"--- {spec.ChannelName} ---");

        nint rawQuery = NativeMethods.EvtQuery(
            session: nint.Zero,
            path: spec.ChannelName,
            query: spec.XPathQuery,
            flags: EvtQueryChannelPath | EvtQueryReverseDirection);
        if (rawQuery == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            string reason = error switch
            {
                ErrorAccessDenied => "(requires administrator)",
                ErrorEvtChannelNotFound => "(channel not installed)",
                _ => string.Create(CultureInfo.InvariantCulture, $"(query failed: Win32={error})"),
            };
            sb.AppendLine(reason);
            sb.AppendLine();
            return 0;
        }

        using var queryHandle = new SafeEvtHandle(rawQuery);
        int emitted = 0;
        int scanned = 0;
        const int MaxScanPerChannel = 64;
        nint* batch = stackalloc nint[8];

        while (emitted < maxEvents && scanned < MaxScanPerChannel && !cancellationToken.IsCancellationRequested)
        {
            uint batchSize = (uint)Math.Min(8, MaxScanPerChannel - scanned);
            int ok = NativeMethods.EvtNext(
                queryHandle.DangerousGetHandle(),
                batchSize,
                batch,
                EvtNextTimeoutMs,
                flags: 0,
                out uint returned);

            if (ok == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                if (error != ErrorNoMoreItems && emitted == 0)
                {
                    sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"(enumeration stopped: Win32={error})"));
                }

                break;
            }

            if (returned == 0)
            {
                break;
            }

            for (uint idx = 0; idx < returned; idx++)
            {
                using var evtHandle = new SafeEvtHandle(batch[idx]);
                scanned++;
                if (emitted >= maxEvents || cancellationToken.IsCancellationRequested)
                {
                    continue;
                }

                string? xml = TryRenderEventXml(evtHandle.DangerousGetHandle());
                if (string.IsNullOrWhiteSpace(xml))
                {
                    continue;
                }

                string formatted = FormatEventXmlSummary(xml);
                if (string.IsNullOrWhiteSpace(formatted))
                {
                    continue;
                }

                if (spec.KeywordFilter is { Length: > 0 } && !ContainsAnyKeyword(formatted, spec.KeywordFilter))
                {
                    continue;
                }

                sb.AppendLine(formatted);
                emitted++;
            }
        }

        if (emitted == 0)
        {
            sb.AppendLine("(no matching Warning/Error events in last 48h)");
        }

        sb.AppendLine();
        return emitted;
    }

    private static unsafe string? TryRenderEventXml(nint eventHandle)
    {
        uint bufferUsed = 0;
        uint propertyCount = 0;
        int ok = NativeMethods.EvtRender(
            context: nint.Zero,
            fragment: eventHandle,
            flags: EvtRenderEventXml,
            bufferSize: 0,
            buffer: null,
            out bufferUsed,
            out propertyCount);

        if (ok != 0 || Marshal.GetLastPInvokeError() != ErrorInsufficientBuffer || bufferUsed == 0)
        {
            return null;
        }

        // Cap per-event XML allocation at 64 KB to stay bounded against pathological payloads.
        if (bufferUsed > 64 * 1024)
        {
            return null;
        }

        int charLength = checked((int)((bufferUsed + 1) / sizeof(char)));
        char[] buffer = new char[charLength];
        fixed (char* bufferPtr = buffer)
        {
            ok = NativeMethods.EvtRender(
                context: nint.Zero,
                fragment: eventHandle,
                flags: EvtRenderEventXml,
                bufferSize: bufferUsed,
                buffer: bufferPtr,
                out uint actualBytes,
                out propertyCount);
            if (ok == 0 || actualBytes == 0)
            {
                return null;
            }

            int actualChars = Math.Min(buffer.Length, (int)(actualBytes / sizeof(char)));
            while (actualChars > 0 && buffer[actualChars - 1] == '\0')
            {
                actualChars--;
            }

            return new string(buffer, 0, actualChars);
        }
    }

    internal static string FormatEventXmlSummary(string xml)
    {
        string timeCreated = string.Empty;
        string provider = string.Empty;
        string eventId = string.Empty;
        string level = string.Empty;
        string computer = string.Empty;
        var dataParts = new List<string>(8);

        try
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                IgnoreComments = true,
                IgnoreWhitespace = true,
            };

            using var stringReader = new StringReader(xml);
            using var reader = XmlReader.Create(stringReader, settings);
            bool hasNode = reader.Read();
            while (hasNode)
            {
                if (reader.NodeType != XmlNodeType.Element)
                {
                    hasNode = reader.Read();
                    continue;
                }

                string localName = reader.LocalName;
                if (string.Equals(localName, "Provider", StringComparison.Ordinal))
                {
                    provider = reader.GetAttribute("Name") ?? provider;
                    hasNode = reader.Read();
                }
                else if (string.Equals(localName, "TimeCreated", StringComparison.Ordinal))
                {
                    timeCreated = reader.GetAttribute("SystemTime") ?? timeCreated;
                    hasNode = reader.Read();
                }
                else if (string.Equals(localName, "EventID", StringComparison.Ordinal))
                {
                    // ReadElementContentAsString advances past the end tag to the next sibling node.
                    eventId = reader.ReadElementContentAsString().Trim();
                    hasNode = !reader.EOF;
                }
                else if (string.Equals(localName, "Level", StringComparison.Ordinal))
                {
                    level = reader.ReadElementContentAsString().Trim();
                    hasNode = !reader.EOF;
                }
                else if (string.Equals(localName, "Computer", StringComparison.Ordinal))
                {
                    computer = reader.ReadElementContentAsString().Trim();
                    hasNode = !reader.EOF;
                }
                else if (string.Equals(localName, "Data", StringComparison.Ordinal))
                {
                    string? name = reader.GetAttribute("Name");
                    string val = DiagnosticExceptionFormatter.SanitizeInlineText(reader.ReadElementContentAsString());
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        dataParts.Add(string.IsNullOrWhiteSpace(name) ? val : $"{name}={val}");
                    }

                    hasNode = !reader.EOF;
                }
                else
                {
                    hasNode = reader.Read();
                }
            }
        }
        catch (XmlException)
        {
            return DiagnosticExceptionFormatter.TruncateSingleLine(xml, MaxRenderedCharsPerEvent);
        }

        string levelTag = level switch
        {
            "1" => "CRT",
            "2" => "ERR",
            "3" => "WRN",
            _ => $"L{level}",
        };

        var sb = new StringBuilder(256);
        sb.Append(string.IsNullOrWhiteSpace(timeCreated) ? "-" : timeCreated);
        sb.Append(" [");
        sb.Append(levelTag);
        sb.Append("] [");
        sb.Append(string.IsNullOrWhiteSpace(provider) ? "Unknown" : provider);
        sb.Append("] EventId=");
        sb.Append(string.IsNullOrWhiteSpace(eventId) ? "?" : eventId);
        if (!string.IsNullOrWhiteSpace(computer))
        {
            sb.Append(" ComputerName=");
            sb.Append(computer);
        }

        if (dataParts.Count > 0)
        {
            sb.Append(" | ");
            sb.Append(DiagnosticExceptionFormatter.TruncateSingleLine(string.Join("; ", dataParts), MaxRenderedCharsPerEvent));
        }

        return sb.ToString();
    }

    private static bool ContainsAnyKeyword(string text, string[] keywords)
    {
        for (int i = 0; i < keywords.Length; i++)
        {
            if (text.Contains(keywords[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static unsafe partial class NativeMethods
    {
        [LibraryImport("wevtapi.dll", EntryPoint = "EvtQuery", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial nint EvtQuery(nint session, string? path, string? query, uint flags);

        [LibraryImport("wevtapi.dll", EntryPoint = "EvtNext", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int EvtNext(
            nint resultSet,
            uint eventsSize,
            nint* events,
            uint timeout,
            uint flags,
            out uint returned);

        [LibraryImport("wevtapi.dll", EntryPoint = "EvtRender", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int EvtRender(
            nint context,
            nint fragment,
            uint flags,
            uint bufferSize,
            char* buffer,
            out uint bufferUsed,
            out uint propertyCount);

        [LibraryImport("wevtapi.dll", EntryPoint = "EvtClose", SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        internal static partial int EvtClose(nint handle);
    }
}
