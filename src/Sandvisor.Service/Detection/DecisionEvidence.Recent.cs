using System.Globalization;
using System.Text;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    private readonly record struct RecentRow(string Text, int Batch, bool Interleaved);

    // Compare the complete redacted rows, including actor aliases, outcomes and counts.
    // Interleaved summaries already span other events and cannot form an ordered block.
    private static void AppendRecent(StringBuilder output, ReadOnlySpan<RecentRow> rows)
    {
        while (!rows.IsEmpty)
        {
            int blockChars = 0;
            int bestSaving = 0;
            int bestWidth = 1;
            int consumed = 1;
            string? marker = null;
            for (int width = 1; width <= 5 && 3 * width <= rows.Length; width++)
            {
                RecentRow row = rows[width - 1];
                if (row.Interleaved || row.Batch != rows[0].Batch)
                {
                    break;
                }

                blockChars += row.Text.Length;
                if (width < 2)
                {
                    continue;
                }

                ReadOnlySpan<RecentRow> block = rows[..width];
                int copies = 1;
                while (rows[(copies * width)..].StartsWith(block))
                {
                    copies++;
                }

                if (copies < 3)
                {
                    continue;
                }

                string heading = string.Create(CultureInfo.InvariantCulture,
                    $"Additional repetitions of previous {width} rows in order = {copies - 2}\n");
                int saving = (copies - 2) * blockChars - heading.Length;
                // Keep the original on a tie at zero, or the narrower block on a positive tie.
                if (saving > bestSaving)
                {
                    bestSaving = saving;
                    bestWidth = width;
                    consumed = copies * width;
                    marker = heading;
                }
            }

            foreach (RecentRow row in rows[..bestWidth])
            {
                output.Append(row.Text);
            }

            if (marker is not null)
            {
                output.Append(marker);
                foreach (RecentRow row in rows[(consumed - bestWidth)..consumed])
                {
                    output.Append(row.Text);
                }
            }

            rows = rows[consumed..];
        }
    }
}
