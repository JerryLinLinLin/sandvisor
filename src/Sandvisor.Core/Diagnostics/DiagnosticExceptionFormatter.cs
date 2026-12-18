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

        return text.Replace("\r\n", "\\n", StringComparison.Ordinal)
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Trim();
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
