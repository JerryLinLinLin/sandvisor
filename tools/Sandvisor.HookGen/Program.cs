using System.Text;

namespace Sandvisor.HookGen;

internal static class Program
{
    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static int Main(string[] args)
    {
        bool generate = false;
        bool check = false;
        string? explicitRoot = null;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--generate", StringComparison.Ordinal))
            {
                generate = true;
            }
            else if (string.Equals(arg, "--check", StringComparison.Ordinal))
            {
                check = true;
            }
            else if (string.Equals(arg, "--root", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                explicitRoot = args[++i];
            }
            else
            {
                Console.Error.WriteLine($"Unknown or incomplete argument: '{arg}'.");
                PrintUsage();
                return 2;
            }
        }

        if (generate == check)
        {
            Console.Error.WriteLine("Specify exactly one of --generate or --check.");
            PrintUsage();
            return 2;
        }

        try
        {
            string repoRoot = LocateRepoRoot(explicitRoot);
            string specsDir = Path.Combine(repoRoot, "specs", "hooks");

            LoadedHookSpecs specs = SpecLoader.LoadAndValidate(specsDir);

            (string RelativePath, string Content)[] outputs =
            [
                (Path.Combine("src", "Sandvisor.Hook", "include", "sv_hook_ids_gen.h"), CodeEmitters.EmitCHeader(specs)),
                (Path.Combine("src", "Sandvisor.GuestAgent", "Hooks", "HookMetadata.Generated.cs"), CodeEmitters.EmitGuestAgentMetadataCs(specs)),
                (Path.Combine("tests", "Sandvisor.Tests", "Integration", "HookCoverageManifest.Generated.cs"), CodeEmitters.EmitCoverageManifestCs(specs)),
            ];

            if (check)
            {
                int drifted = 0;
                var strictUtf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
                foreach ((string relPath, string expected) in outputs)
                {
                    string fullPath = Path.Combine(repoRoot, relPath);
                    if (!File.Exists(fullPath))
                    {
                        Console.Error.WriteLine($"[HookGen CHECK FAIL] Missing generated file: {relPath}");
                        drifted++;
                        continue;
                    }

                    byte[] actualBytes = File.ReadAllBytes(fullPath);
                    if (actualBytes.Length >= 3
                        && actualBytes[0] == 0xEF
                        && actualBytes[1] == 0xBB
                        && actualBytes[2] == 0xBF)
                    {
                        Console.Error.WriteLine($"[HookGen CHECK FAIL] Generated file must not contain UTF-8 BOM: {relPath}");
                        drifted++;
                        continue;
                    }

                    string actualText;
                    try
                    {
                        actualText = strictUtf8NoBom.GetString(actualBytes).Replace("\r\n", "\n", StringComparison.Ordinal);
                    }
                    catch (DecoderFallbackException)
                    {
                        Console.Error.WriteLine($"[HookGen CHECK FAIL] Invalid UTF-8 encoding in generated file: {relPath}");
                        drifted++;
                        continue;
                    }

                    string expectedNormalized = expected.Replace("\r\n", "\n", StringComparison.Ordinal);
                    if (!string.Equals(actualText, expectedNormalized, StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine($"[HookGen CHECK FAIL] Out-of-date generated file: {relPath}");
                        drifted++;
                    }
                }

                if (drifted > 0)
                {
                    Console.Error.WriteLine(
                        $"HookGen parity check failed ({drifted} file(s) out of date). Run: dotnet run --project tools/Sandvisor.HookGen -- --generate");
                    return 1;
                }

                Console.WriteLine(
                    $"HookGen CHECK PASS: categories={specs.Categories.Count}, apis={specs.Apis.Count}, signals={specs.Signals.Count}, enums={specs.Enums.Count}, abiHash=0x{specs.GeneratedAbiHash:X16}");
                return 0;
            }

            int updated = 0;
            foreach ((string relPath, string content) in outputs)
            {
                string fullPath = Path.Combine(repoRoot, relPath);
                byte[] expectedBytes = s_utf8NoBom.GetBytes(content);
                bool alreadyCurrent = File.Exists(fullPath)
                    && File.ReadAllBytes(fullPath).AsSpan().SequenceEqual(expectedBytes);
                if (!alreadyCurrent)
                {
                    string? parentDir = Path.GetDirectoryName(fullPath);
                    if (!string.IsNullOrEmpty(parentDir))
                    {
                        Directory.CreateDirectory(parentDir);
                    }

                    File.WriteAllBytes(fullPath, expectedBytes);
                    Console.WriteLine($"[HookGen] Wrote {relPath} ({expectedBytes.Length} bytes)");
                    updated++;
                }
            }

            Console.WriteLine(
                $"HookGen GENERATE OK: updated={updated}/{outputs.Length}, categories={specs.Categories.Count}, apis={specs.Apis.Count}, signals={specs.Signals.Count}, enums={specs.Enums.Count}, abiHash=0x{specs.GeneratedAbiHash:X16}");
            return 0;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or System.Text.Json.JsonException or DirectoryNotFoundException)
        {
            Console.Error.WriteLine($"[HookGen ERROR] {ex.Message}");
            return 1;
        }
    }

    private static string LocateRepoRoot(string? explicitRoot)
    {
        if (!string.IsNullOrWhiteSpace(explicitRoot))
        {
            string resolved = Path.GetFullPath(explicitRoot);
            if (!Directory.Exists(Path.Combine(resolved, "specs", "hooks")))
            {
                throw new DirectoryNotFoundException($"Provided --root '{resolved}' does not contain specs/hooks.");
            }

            return resolved;
        }

        string?[] startDirs = [Environment.CurrentDirectory, AppContext.BaseDirectory];
        foreach (string? start in startDirs)
        {
            string? dir = start;
            while (!string.IsNullOrEmpty(dir))
            {
                if (File.Exists(Path.Combine(dir, "Sandvisor.slnx"))
                    && Directory.Exists(Path.Combine(dir, "specs", "hooks")))
                {
                    return dir;
                }

                dir = Directory.GetParent(dir)?.FullName;
            }
        }

        throw new DirectoryNotFoundException("Could not locate repository root containing Sandvisor.slnx and specs/hooks.");
    }

    private static void PrintUsage()
    {
        Console.Error.WriteLine("Usage: Sandvisor.HookGen (--generate | --check) [--root <repo-root>]");
    }
}
