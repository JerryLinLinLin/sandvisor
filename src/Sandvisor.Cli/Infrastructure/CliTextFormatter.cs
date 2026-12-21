using System.Globalization;
using System.Text;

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

    public static string Truncate(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "-";
        }

        if (value.Length <= maxLength || maxLength < 4)
        {
            return value;
        }

        return string.Concat(value.AsSpan(0, maxLength - 3), "...");
    }

    public static void WriteTable(
        TextWriter writer,
        IReadOnlyList<string> headers,
        IReadOnlyList<string[]> rows)
    {
        int colCount = headers.Count;
        int[] widths = new int[colCount];
        for (int c = 0; c < colCount; c++)
        {
            widths[c] = headers[c].Length;
        }

        for (int r = 0; r < rows.Count; r++)
        {
            string[] row = rows[r];
            for (int c = 0; c < colCount && c < row.Length; c++)
            {
                string cell = row[c] ?? string.Empty;
                if (cell.Length > widths[c])
                {
                    widths[c] = cell.Length;
                }
            }
        }

        var line = new StringBuilder(128);
        AppendRow(line, headers, widths);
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

        for (int r = 0; r < rows.Count; r++)
        {
            line.Clear();
            AppendRow(line, rows[r], widths);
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
            writer.Write(key);
            writer.Write(':');
            writer.Write(new string(' ', maxKeyLen - key.Length + 1));
            writer.WriteLine(value);
        }
    }

    private static void AppendRow(StringBuilder sb, IReadOnlyList<string> cells, int[] widths)
    {
        for (int c = 0; c < widths.Length; c++)
        {
            if (c > 0)
            {
                sb.Append("  ");
            }

            string cell = c < cells.Count ? (cells[c] ?? string.Empty) : string.Empty;
            sb.Append(cell);
            if (c < widths.Length - 1 && cell.Length < widths[c])
            {
                sb.Append(' ', widths[c] - cell.Length);
            }
        }
    }
}
