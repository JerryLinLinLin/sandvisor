using System.Globalization;
using System.Text;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Cli.Infrastructure;

internal static class CliTextFormatter
{
    public static string FormatBytes(long? bytes)
    {
        if (!bytes.HasValue || bytes.Value < 0)
        {
            return "-";
        }

        double value = bytes.Value;
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        int unitIndex = 0;
        while (value >= 1024.0 && unitIndex < units.Length - 1)
        {
            value /= 1024.0;
            unitIndex++;
        }

        return unitIndex == 0
            ? string.Create(CultureInfo.InvariantCulture, $"{bytes.Value} B")
            : string.Create(CultureInfo.InvariantCulture, $"{value:F1} {units[unitIndex]}");
    }

    public static string FormatTimestamp(DateTimeOffset? utc) =>
        utc.HasValue
            ? utc.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture)
            : "-";

    public static string SanitizeDisplay(string? value) =>
        DiagnosticExceptionFormatter.SanitizeTerminalAndDisplayText(value, preserveNewLines: false);

    public static string Truncate(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "-";
        }

        string clean = SanitizeDisplay(value);
        if (clean.Length == 0)
        {
            return "-";
        }

        if (clean.Length <= maxLength || maxLength < 4)
        {
            return clean;
        }

        return string.Concat(clean.AsSpan(0, maxLength - 3), "...");
    }

    public static void WriteTable(
        TextWriter writer,
        IReadOnlyList<string> headers,
        IReadOnlyList<string[]> rows)
    {
        int colCount = headers.Count;
        string[] cleanHeaders = new string[colCount];
        int[] widths = new int[colCount];
        for (int c = 0; c < colCount; c++)
        {
            cleanHeaders[c] = SanitizeDisplay(headers[c]);
            widths[c] = cleanHeaders[c].Length;
        }

        string[][] cleanRows = new string[rows.Count][];
        for (int r = 0; r < rows.Count; r++)
        {
            string[] row = rows[r];
            string[] cleanRow = new string[colCount];
            for (int c = 0; c < colCount; c++)
            {
                string cell = c < row.Length ? SanitizeDisplay(row[c]) : string.Empty;
                cleanRow[c] = cell;
                if (cell.Length > widths[c])
                {
                    widths[c] = cell.Length;
                }
            }

            cleanRows[r] = cleanRow;
        }

        var line = new StringBuilder(128);
        AppendRow(line, cleanHeaders, widths);
        writer.WriteLine(line.ToString());

        line.Clear();
        for (int c = 0; c < colCount; c++)
        {
            if (c > 0)
            {
                line.Append("  ");
            }

            line.Append('-', widths[c]);
        }

        writer.WriteLine(line.ToString());

        for (int r = 0; r < cleanRows.Length; r++)
        {
            line.Clear();
            AppendRow(line, cleanRows[r], widths);
            writer.WriteLine(line.ToString());
        }
    }

    public static void WriteKeyValues(
        TextWriter writer,
        IReadOnlyList<(string Key, string Value)> pairs)
    {
        int maxKeyLen = 0;
        for (int i = 0; i < pairs.Count; i++)
        {
            if (pairs[i].Key.Length > maxKeyLen)
            {
                maxKeyLen = pairs[i].Key.Length;
            }
        }

        for (int i = 0; i < pairs.Count; i++)
        {
            (string key, string value) = pairs[i];
            writer.Write(SanitizeDisplay(key));
            writer.Write(':');
            writer.Write(new string(' ', maxKeyLen - key.Length + 1));
            writer.WriteLine(SanitizeDisplay(value));
        }
    }

    private static void AppendRow(StringBuilder sb, string[] cells, int[] widths)
    {
        for (int c = 0; c < widths.Length; c++)
        {
            if (c > 0)
            {
                sb.Append("  ");
            }

            string cell = c < cells.Length ? (cells[c] ?? string.Empty) : string.Empty;
            sb.Append(cell);
            if (c < widths.Length - 1 && cell.Length < widths[c])
            {
                sb.Append(' ', widths[c] - cell.Length);
            }
        }
    }
}
