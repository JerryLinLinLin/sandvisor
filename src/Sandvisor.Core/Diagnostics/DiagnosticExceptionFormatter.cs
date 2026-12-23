using System.ComponentModel;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Diagnostics;

/// <summary>
/// Shared Native AOT-safe exception formatter used across <c>RollingDiagnosticLogger</c>,
/// <c>GuestDiagnosticRingBuffer</c>, and <c>SetupDiagnosticLog</c>. Preserves nested
/// <see cref="Exception.InnerException"/> chains, <see cref="AggregateException.InnerExceptions"/>,
/// native Win32/socket error codes, and HCS/HCN structured error documents with strict bounds.
/// </summary>
public static class DiagnosticExceptionFormatter
{
    public const int DefaultMaxDepth = 5;
    public const int DefaultMaxAggregateChildren = 6;
    public const int DefaultMaxDocumentChars = 3072;

    public static void AppendException(
        StringBuilder sb,
        Exception exception,
        bool includeLeadingSeparator,
        int maxDepth = DefaultMaxDepth,
        int maxAggregateChildren = DefaultMaxAggregateChildren,
        int maxDocumentChars = DefaultMaxDocumentChars)
    {
        ArgumentNullException.ThrowIfNull(sb);
        ArgumentNullException.ThrowIfNull(exception);

        if (includeLeadingSeparator)
        {
            sb.Append(" | ");
        }

        var visited = new HashSet<Exception>(ReferenceEqualityComparer.Instance);
        AppendExceptionCore(
            sb,
            exception,
            depth: 0,
            maxDepth: Math.Max(0, maxDepth),
            maxAggregateChildren: Math.Max(1, maxAggregateChildren),
            maxDocumentChars: Math.Max(128, maxDocumentChars),
            visited);
    }

    public static string SanitizeInlineText(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        string singleLine = text.Replace("\r\n", "\\n", StringComparison.Ordinal)
            .Replace('\r', ' ')
            .Replace('\n', ' ');
        return SanitizeTerminalAndDisplayText(singleLine, preserveNewLines: false).Trim();
    }

    /// <summary>
    /// Neutralizes untrusted terminal control sequences (ANSI CSI/OSC/ESC), C0/C1 control
    /// characters, and Unicode bidirectional override/isolate format characters while preserving
    /// normal UTF-8 and CJK text. Intended strictly for human-readable display, log, and plain-text
    /// manifest sinks—never for mutating raw forensic database records or structured JSON output.
    /// </summary>
    public static string SanitizeTerminalAndDisplayText(string? text, bool preserveNewLines = false)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        bool needsSanitization = false;
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (IsUnsafeDisplayChar(c, preserveNewLines))
            {
                needsSanitization = true;
                break;
            }
        }

        if (!needsSanitization)
        {
            return text;
        }

        var sb = new StringBuilder(text.Length);
        int index = 0;
        while (index < text.Length)
        {
            char c = text[index];
            if (c == '\x1B')
            {
                index = SkipAnsiEscapeSequence(text, index);
                continue;
            }

            if (c is '\r' or '\n')
            {
                if (preserveNewLines)
                {
                    sb.Append(c);
                }
                else
                {
                    sb.Append(' ');
                }

                index++;
                continue;
            }

            if (c == '\t')
            {
                sb.Append(' ');
                index++;
                continue;
            }

            if (IsUnsafeDisplayChar(c, preserveNewLines: false))
            {
                index++;
                continue;
            }

            sb.Append(c);
            index++;
        }

        return sb.ToString();
    }

    private static bool IsUnsafeDisplayChar(char c, bool preserveNewLines)
    {
        if (c == '\x1B' || c == '\x7F')
        {
            return true;
        }

        if (c < 0x20)
        {
            if (preserveNewLines && (c is '\r' or '\n'))
            {
                return false;
            }

            return true;
        }

        if (c is >= '\u0080' and <= '\u009F')
        {
            return true;
        }

        // Unicode bidirectional override / isolate / directional mark controls.
        return c is '\u061C'
            or '\u200E'
            or '\u200F'
            or (>= '\u202A' and <= '\u202E')
            or (>= '\u2066' and <= '\u2069');
    }

    private static int SkipAnsiEscapeSequence(string text, int escIndex)
    {
        int i = escIndex + 1;
        if (i >= text.Length)
        {
            return i;
        }

        char next = text[i];
        if (next == '[')
        {
            // CSI sequence: ESC [ <parameter/intermediate bytes 0x20..0x3F>* <final byte 0x40..0x7E>
            i++;
            while (i < text.Length && text[i] is >= '\u0020' and <= '\u003F')
            {
                i++;
            }

            if (i < text.Length && text[i] is >= '\u0040' and <= '\u007E')
            {
                i++;
            }

            return i;
        }

        if (next == ']')
        {
            // OSC sequence: ESC ] ... (BEL 0x07 or ST ESC \)
            i++;
            int maxScan = Math.Min(text.Length, i + 4096);
            while (i < maxScan)
            {
                if (text[i] == '\u0007')
                {
                    return i + 1;
                }

                if (text[i] == '\x1B' && i + 1 < text.Length && text[i + 1] == '\\')
                {
                    return i + 2;
                }

                i++;
            }

            return i;
        }

        // 2-byte escape sequence (e.g., ESC c, ESC 7, ESC =).
        if (next is >= '\u0020' and <= '\u007E')
        {
            return i + 1;
        }

        return i;
    }

    public static string TruncateSingleLine(string text, int maxChars)
    {
        if (string.IsNullOrEmpty(text) || maxChars <= 0)
        {
            return string.Empty;
        }

        string singleLine = SanitizeInlineText(text);
        if (singleLine.Length <= maxChars)
        {
            return singleLine;
        }

        int keep = Math.Max(0, maxChars - 24);
        return string.Create(
            CultureInfo.InvariantCulture,
            $"{singleLine[..keep]}...[truncated {singleLine.Length - keep} chars]");
    }

    private static void AppendExceptionCore(
        StringBuilder sb,
        Exception exception,
        int depth,
        int maxDepth,
        int maxAggregateChildren,
        int maxDocumentChars,
        HashSet<Exception> visited)
    {
        if (!visited.Add(exception))
        {
            sb.Append("[cyclic exception reference: ");
            sb.Append(exception.GetType().FullName);
            sb.Append(']');
            return;
        }

        string sanitizedMessage = SanitizeInlineText(exception.Message);
        sb.Append(exception.GetType().FullName);
        sb.Append(": ");
        sb.Append(sanitizedMessage);
        sb.Append(" (HResult=0x");
        sb.Append(unchecked((uint)exception.HResult).ToString("X8", CultureInfo.InvariantCulture));

        if (exception is Win32Exception win32)
        {
            sb.Append(", Win32=");
            sb.Append(win32.NativeErrorCode.ToString(CultureInfo.InvariantCulture));
        }

        if (exception is SocketException socketEx)
        {
            sb.Append(", SocketError=");
            sb.Append(socketEx.SocketErrorCode);
            sb.Append('(');
            sb.Append(socketEx.ErrorCode.ToString(CultureInfo.InvariantCulture));
            sb.Append(')');
        }

        sb.Append(')');

        if (exception is HcsOperationException hcsEx
            && !string.IsNullOrWhiteSpace(hcsEx.ResultDocument)
            && !sanitizedMessage.Contains(SanitizeInlineText(hcsEx.ResultDocument), StringComparison.Ordinal))
        {
            sb.Append(" [HcsResult=");
            sb.Append(TruncateSingleLine(hcsEx.ResultDocument, maxDocumentChars));
            sb.Append(']');
        }
        else if (exception is HcnOperationException hcnEx
            && !string.IsNullOrWhiteSpace(hcnEx.ErrorRecord)
            && !sanitizedMessage.Contains(SanitizeInlineText(hcnEx.ErrorRecord), StringComparison.Ordinal))
        {
            sb.Append(" [HcnError=");
            sb.Append(TruncateSingleLine(hcnEx.ErrorRecord, maxDocumentChars));
            sb.Append(']');
        }

        if (!string.IsNullOrWhiteSpace(exception.StackTrace))
        {
            sb.AppendLine();
            sb.Append(exception.StackTrace);
        }

        if (depth >= maxDepth)
        {
            if (exception.InnerException is not null
                || (exception is AggregateException aggLimit && aggLimit.InnerExceptions.Count > 0))
            {
                sb.AppendLine();
                sb.Append("  ---> [inner exception chain truncated at depth ");
                sb.Append(maxDepth.ToString(CultureInfo.InvariantCulture));
                sb.Append(']');
            }

            return;
        }

        if (exception is AggregateException aggregate && aggregate.InnerExceptions.Count > 0)
        {
            int count = Math.Min(aggregate.InnerExceptions.Count, maxAggregateChildren);
            for (int i = 0; i < count; i++)
            {
                sb.AppendLine();
                sb.Append("  ---> [Aggregate ");
                sb.Append((i + 1).ToString(CultureInfo.InvariantCulture));
                sb.Append('/');
                sb.Append(aggregate.InnerExceptions.Count.ToString(CultureInfo.InvariantCulture));
                sb.Append("] ");
                AppendExceptionCore(
                    sb,
                    aggregate.InnerExceptions[i],
                    depth + 1,
                    maxDepth,
                    maxAggregateChildren,
                    maxDocumentChars,
                    visited);
            }

            if (aggregate.InnerExceptions.Count > count)
            {
                sb.AppendLine();
                sb.Append("  ---> [+");
                sb.Append((aggregate.InnerExceptions.Count - count).ToString(CultureInfo.InvariantCulture));
                sb.Append(" additional aggregate inner exception(s) omitted]");
            }
        }
        else if (exception.InnerException is not null)
        {
            sb.AppendLine();
            sb.Append("  ---> [Inner #");
            sb.Append((depth + 1).ToString(CultureInfo.InvariantCulture));
            sb.Append("] ");
            AppendExceptionCore(
                sb,
                exception.InnerException,
                depth + 1,
                maxDepth,
                maxAggregateChildren,
                maxDocumentChars,
                visited);
        }
    }
}
