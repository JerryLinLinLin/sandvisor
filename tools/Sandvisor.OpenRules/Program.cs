using System.Text.Json;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.OpenRules;

internal static class Program
{
    private const int MaxReplayBytes = 16 * 1024 * 1024;
    private const string Usage = """
        Sandvisor.OpenRules validate <rules.json> [more.json ...]
        Sandvisor.OpenRules import|export <rules.json> <new.json>
        Sandvisor.OpenRules import|export <rules.json> [more.json ...] --to <new-directory>
        Sandvisor.OpenRules replay <rules.json> [more.json ...] <events.jsonl>

        Import and export write validated local copies. Neither installs rules.
        Replay prints matching records as JSON lines. Diagnostics go to stderr.
        Exit codes: 0 complete, 1 failed, 2 usage, 3 partial replay.
        """;

    private static async Task<int> Main(string[] args)
    {
        if (args is ["--help" or "-h"])
        {
            Console.WriteLine(Usage);
            return 0;
        }

        int count = args switch
        {
            ["validate", ..] => args.Length - 1,
            ["replay", ..] => args.Length - 2,
            ["import" or "export", .., "--to", _] => args.Length - 3,
            ["import" or "export", _, _] => 1,
            _ => 0,
        };
        if (count < 1 || count > OpenRuleSet.MaxSources)
        {
            Console.Error.WriteLine(FormattableString.Invariant($"Select between 1 and {OpenRuleSet.MaxSources} packs."));
            Console.Error.WriteLine(Usage);
            return 2;
        }

        try
        {
            var packs = new OpenRuleSet[count];
            for (int i = 0; i < count; i++)
            {
                byte[] input = await ReadAsync(args[i + 1], OpenRuleSet.MaxBytes).ConfigureAwait(false);
                packs[i] = OpenRuleSet.Parse(input);
            }
            OpenRuleSet.ValidateSelection(packs);
            for (int i = 0; i < count; i++)
            {
                OpenRuleSet pack = packs[i];
                Console.Error.WriteLine(FormattableString.Invariant(
                    $"Source {i + 1}: {pack.Count} enabled of {pack.TotalCount}, {pack.ConditionalInputCount} conditional. SHA-256 {pack.Sha256}"));
            }
            switch (args[0])
            {
                case "import":
                case "export":
                    if (args.Length == 3)
                    {
                        await SaveAsync(args[2], packs[0]).ConfigureAwait(false);
                    }
                    else
                    {
                        await SaveFolderAsync(args[^1], args[1..^2], packs).ConfigureAwait(false);
                    }
                    break;
                case "replay":
                    byte[] events = await ReadAsync(args[^1], MaxReplayBytes).ConfigureAwait(false);
                    return await Replay.RunAsync(packs, events).ConfigureAwait(false);
            }
            return 0;
        }
        catch (InvalidDataException ex)
        {
            string message = ex.Message;
            Console.Error.WriteLine($"Invalid input. {JsonEncodedText.Encode(message.AsSpan(0, Math.Min(256, message.Length)))}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("File operation failed. Check access, source files and disk space. Use a new output name.");
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            Console.Error.WriteLine("Invalid file path or unsupported input.");
        }
        return 1;
    }

    private static string LocalPath(string path)
    {
        string full = Path.GetFullPath(path);
        if (full.Length <= 3 || !char.IsAsciiLetter(full[0]) || full[1] != ':'
            || full.AsSpan(2).Contains(':') || new DriveInfo(full[..3]).DriveType == DriveType.Network)
        {
            throw new InvalidDataException("Use local files on a drive letter.");
        }
        return full;
    }

    private static async Task<byte[]> ReadAsync(string path, int limit)
    {
        string full = LocalPath(path);
        CheckDirectory(Path.GetDirectoryName(full)!);
        if ((File.GetAttributes(full) & (FileAttributes.Directory | FileAttributes.Device | FileAttributes.ReparsePoint)) != 0)
        {
            throw new InvalidDataException("Use a regular input file.");
        }
        await using var file = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read, 4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        long length = file.Length;
        if (length <= 0 || length > limit)
        {
            throw new InvalidDataException(FormattableString.Invariant($"Expected 1 to {limit} bytes."));
        }
        byte[] bytes = new byte[(int)length];
        await file.ReadExactlyAsync(bytes).ConfigureAwait(false);
        return bytes;
    }

    private static void CheckDirectory(string directory)
    {
        for (DirectoryInfo? current = new(directory); current is not null; current = current.Parent)
        {
            const FileAttributes Check = FileAttributes.Directory | FileAttributes.ReparsePoint;
            if ((File.GetAttributes(current.FullName) & Check) != FileAttributes.Directory)
            {
                throw new InvalidDataException("Choose a path without links or junctions.");
            }
        }
    }

    private static async Task SaveAsync(string path, OpenRuleSet pack)
    {
        string full = LocalPath(path);
        if (!OpenRuleFileName.IsValid(Path.GetFileName(path)))
        {
            throw new InvalidDataException("Choose an allowed .json pack name. The service profile name is reserved.");
        }
        CheckDirectory(Path.GetDirectoryName(full)!);
        await using var output = new FileStream(full, FileMode.CreateNew, FileAccess.Write,
            FileShare.None, 4096, FileOptions.Asynchronous);
        await output.WriteAsync(pack.Export()).ConfigureAwait(false);
    }

    // Publish the selection only after every copy succeeds. A sibling rename
    // keeps writes on one volume and refuses to overwrite an existing folder.
    private static async Task SaveFolderAsync(string target, string[] paths, OpenRuleSet[] packs)
    {
        string destination = Path.TrimEndingDirectorySeparator(LocalPath(target));
        string? parent = Path.GetDirectoryName(destination);
        if (parent is null || !Directory.Exists(parent) || Path.Exists(destination))
        {
            throw new InvalidDataException("Choose a new destination inside an existing local directory.");
        }
        CheckDirectory(parent);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < paths.Length; i++)
        {
            string name = Path.GetFileName(paths[i]);
            if (!OpenRuleFileName.IsValid(name) || !names.Add(name))
            {
                throw new InvalidDataException("Choose distinct, allowed .json pack names. The service profile name is reserved.");
            }
            paths[i] = name;
        }

        string staging = Path.Combine(parent, $".sandvisor-{Guid.NewGuid():N}");
        Directory.CreateDirectory(staging);
        bool published = false;
        try
        {
            for (int i = 0; i < packs.Length; i++)
            {
                await SaveAsync(Path.Combine(staging, paths[i]), packs[i]).ConfigureAwait(false);
            }
            CheckDirectory(staging);
            Directory.Move(staging, destination);
            published = true;
        }
        finally
        {
            if (!published)
            {
                CheckDirectory(staging);
                foreach (string name in paths)
                {
                    File.Delete(Path.Combine(staging, name));
                }
                Directory.Delete(staging);
            }
        }
    }
}
