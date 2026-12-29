using System.Globalization;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class StartupNoiseIntegrationTests
{
    [Fact]
    public void TwoSyntheticStartupProfilesKeepForegroundEffectsAndSeparateUnknownReaders()
    {
        string[] developer = Inspect(BuildStartupBatch(office: false), "read program-files");
        string[] office = Inspect(BuildStartupBatch(office: true), "read user-data");
        Assert.Equal(developer, office);
    }

    internal static GuestTelemetryBatch BuildStartupBatch(bool office)
    {
        DateTimeOffset start = DateTimeOffset.UnixEpoch.AddDays(21000);
        TelemetryProcessRecord[] processes =
        [
            new(100, 0, "editor.exe", null, null, start, IsTrackedRoot: true, ProcessStartKey: 101),
            new(200, 0, office ? "index.exe" : "build.exe", null, null, start.AddMinutes(-4), ProcessStartKey: 201),
            new(300, 0, "cache.exe", null, null, start.AddMinutes(-1), ProcessStartKey: 301),
            new(400, 0, "preview.exe", null, null, start.AddMilliseconds(50), ProcessStartKey: 401),
        ];
        const string Document = @"C:\Users\Example\Documents\draft.txt";
        string folder = office ? @"C:\Users\Example\Documents\Index" : @"C:\Program Files\Tools\BuildCache";
        int count = office ? 24 : 40;
        var files = new List<TelemetryFileEvent>();
        void Append(string action, string path, int pid, ulong key)
        {
            int sequence = files.Count + 1;
            files.Add(new(sequence, start.AddMilliseconds(100 + sequence * 10), action, path, null, pid,
                ProcessStartKey: key));
        }

        Append("Created", Document, 100, 101);
        for (int i = 0; i < count; i++)
        {
            Append("Read", string.Create(CultureInfo.InvariantCulture, $@"{folder}\entry{i}.dat"), 200, 201);
        }

        Append("Read", @"C:\Windows\Fonts\example.ttf", 400, 401);
        Append("Read", @"C:\Windows\Fonts\fallback.ttf", 300, 0);
        for (int i = 0; i < count; i++)
        {
            Append("Read", @"C:\Users\Example\AppData\Local\cache.idx", 300, 301);
        }

        Append("Modified", Document, 100, 101);
        return new(files.Count, processes, files, [], []);
    }

    private static string[] Inspect(GuestTelemetryBatch page, string expectedBackground)
    {
        var evidence = new DecisionEvidence();
        evidence.Observe(page);
        string text = evidence.Render();
        int reads = page.Files.Count - 2;
        Assert.Contains(string.Create(CultureInfo.InvariantCulture, $"rows={page.Processes.Count + page.Files.Count} "),
            text, StringComparison.Ordinal);
        Assert.Contains(string.Create(CultureInfo.InvariantCulture, $"reads={reads} creates=1"), text, StringComparison.Ordinal);
        Assert.Contains("unknown=3", text, StringComparison.Ordinal);
        Assert.Contains(expectedBackground + " unknown scope=background", text, StringComparison.Ordinal);
        Assert.Contains("p4 read windows unknown x1", text, StringComparison.Ordinal);
        Assert.Contains("p? read windows unknown x1", text, StringComparison.Ordinal);
        Assert.Contains("create user-data new scope=direct", text, StringComparison.Ordinal);
        Assert.Contains("write user-data new scope=direct", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Example", text, StringComparison.Ordinal);
        return [.. text.Split('\n').Where(static line => line.Contains("scope=direct", StringComparison.Ordinal))];
    }
}
