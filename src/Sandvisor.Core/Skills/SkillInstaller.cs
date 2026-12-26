using System.Text;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.Core.Skills;

public static class SkillInstaller
{
    public const string ManifestFileName = ".sandvisor-skill.json";
    private const int CurrentManifestSchemaVersion = 1;

    private static readonly char[] s_invalidSegmentChars = Path.GetInvalidFileNameChars();

    public static IReadOnlyList<HarnessSkillStatus> InspectAllTargets(
        SkillInstallScope scope,
        AgentSkillEnvironment env,
        string? projectRoot,
        EmbeddedSkillPackage skill)
    {
        IReadOnlyList<HarnessDefinition> all = HarnessRegistry.All;
        var pathToHarnesses = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        string[] targetDirs = new string[all.Count];

        for (int i = 0; i < all.Count; i++)
        {
            string dir = Path.TrimEndingDirectorySeparator(
                HarnessRegistry.GetSkillTargetDirectory(all[i], scope, env, projectRoot, skill.Name));
            targetDirs[i] = dir;

            if (!pathToHarnesses.TryGetValue(dir, out List<string>? list))
            {
                list = [];
                pathToHarnesses[dir] = list;
            }

            list.Add(all[i].Id);
        }

        var entries = new List<HarnessSkillStatus>(all.Count);
        for (int i = 0; i < all.Count; i++)
        {
            HarnessDefinition h = all[i];
            string dir = targetDirs[i];
            bool detected = HarnessRegistry.IsHarnessDetected(h, scope, env, projectRoot);
            (string status, string? installedVersion) = InspectTargetStatus(dir, skill);
            List<string> sharers = pathToHarnesses[dir];
            IReadOnlyList<string>? sharedWith = sharers.Count > 1
                ? [.. sharers.Where(id => !string.Equals(id, h.Id, StringComparison.OrdinalIgnoreCase))]
                : null;

            entries.Add(new HarnessSkillStatus(
                Harness: h,
                Scope: scope,
                TargetDirectory: dir,
                DisplayPath: HarnessRegistry.GetDisplayTargetPath(h, scope, skill.Name),
                HarnessDetected: detected,
                Status: status,
                InstalledVersion: installedVersion,
                CurrentVersion: skill.Version,
                SharedWithHarnesses: sharedWith));
        }

        return entries;
    }

    public static IReadOnlyList<SkillInstallTarget> DeduplicateTargets(
        IReadOnlyList<HarnessDefinition> harnesses,
        SkillInstallScope scope,
        AgentSkillEnvironment env,
        string? projectRoot,
        string skillName)
    {
        var byCanonicalPath = new Dictionary<string, (string BaseRoot, string Dir, List<string> HarnessIds)>(StringComparer.OrdinalIgnoreCase);
        var orderedKeys = new List<string>();

        for (int i = 0; i < harnesses.Count; i++)
        {
            HarnessDefinition h = harnesses[i];
            string dir = HarnessRegistry.GetSkillTargetDirectory(h, scope, env, projectRoot, skillName);
            string key = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dir));
            string creationRoot = HarnessRegistry.GetVerifiedCreationRoot(h, scope, env, projectRoot);

            if (!byCanonicalPath.TryGetValue(key, out (string BaseRoot, string Dir, List<string> HarnessIds) entry))
            {
                entry = (creationRoot, key, []);
                byCanonicalPath[key] = entry;
                orderedKeys.Add(key);
            }

            if (!entry.HarnessIds.Contains(h.Id, StringComparer.OrdinalIgnoreCase))
            {
                entry.HarnessIds.Add(h.Id);
            }
        }

        var results = new List<SkillInstallTarget>(orderedKeys.Count);
        for (int i = 0; i < orderedKeys.Count; i++)
        {
            (string baseRoot, string dir, List<string> ids) = byCanonicalPath[orderedKeys[i]];
            results.Add(new SkillInstallTarget(baseRoot, dir, scope, ids));
        }

        return results;
    }

    public static SkillInstallTarget BuildCustomDirectoryTarget(
        string rawParentOrSkillDir,
        string currentDirectory,
        string skillName)
    {
        string normalized = SkillPathSecurity.NormalizeLocalHostPath(rawParentOrSkillDir, currentDirectory, "--dir");
        string trimmed = Path.TrimEndingDirectorySeparator(normalized);
        SkillPathSecurity.EnsureNoReparsePointInPathChain(trimmed);

        string leaf = Path.GetFileName(trimmed);
        string targetDir;
        string baseRoot;
        if (string.Equals(leaf, skillName, StringComparison.OrdinalIgnoreCase))
        {
            targetDir = trimmed;
            baseRoot = Path.GetDirectoryName(trimmed) ?? trimmed;
        }
        else
        {
            baseRoot = trimmed;
            targetDir = Path.Combine(trimmed, skillName);
        }

        return new SkillInstallTarget(baseRoot, targetDir, SkillInstallScope.Project, ["custom"]);
    }

    public static (string Status, string? InstalledVersion) InspectTargetStatus(
        string targetDirectory,
        EmbeddedSkillPackage skill)
    {
        string normalizedTargetDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(targetDirectory));
        if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
            normalizedTargetDir,
            out bool exists,
            out bool isDirectory,
            out bool isReparsePoint,
            out string? targetFinalPath,
            out _))
        {
            return ("inaccessible", null);
        }

        if (!exists)
        {
            return ("not-installed", null);
        }

        if (isReparsePoint
            || !isDirectory
            || (!string.IsNullOrWhiteSpace(targetFinalPath)
                && !string.Equals(
                    Path.TrimEndingDirectorySeparator(targetFinalPath),
                    normalizedTargetDir,
                    StringComparison.OrdinalIgnoreCase)))
        {
            return ("unmanaged", null);
        }

        SkillInstallManifest? manifest = TryReadValidatedManifest(normalizedTargetDir, skill.Name);
        if (manifest is null)
        {
            return ("unmanaged", null);
        }

        // Verify tracked files haven't been modified by the user or redirected via intermediate junctions.
        foreach (KeyValuePair<string, string> kvp in manifest.Files)
        {
            string filePath = Path.GetFullPath(Path.Combine(normalizedTargetDir, kvp.Key.Replace('/', Path.DirectorySeparatorChar)));
            if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
                filePath,
                out bool fileExists,
                out bool fileIsDir,
                out bool fileIsReparse,
                out string? fileFinalPath,
                out _)
                || !fileExists
                || fileIsDir
                || fileIsReparse
                || (!string.IsNullOrWhiteSpace(fileFinalPath)
                    && !string.Equals(fileFinalPath, filePath, StringComparison.OrdinalIgnoreCase)))
            {
                return ("modified", manifest.CliVersion);
            }

            try
            {
                string actualHash = SkillCatalog.ComputeLfSha256HexFromFile(filePath);
                if (!string.Equals(actualHash, kvp.Value, StringComparison.OrdinalIgnoreCase))
                {
                    return ("modified", manifest.CliVersion);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return ("inaccessible", manifest.CliVersion);
            }
        }

        // Check whether current embedded skill matches manifest version & exact file set/hashes.
        IReadOnlyList<EmbeddedSkillFile> desiredFiles = skill.GetAllFiles();
        if (desiredFiles.Count != manifest.Files.Count
            || !string.Equals(manifest.CliVersion, skill.Version, StringComparison.OrdinalIgnoreCase))
        {
            return ("outdated", manifest.CliVersion);
        }

        for (int i = 0; i < desiredFiles.Count; i++)
        {
            EmbeddedSkillFile desired = desiredFiles[i];
            if (!manifest.Files.TryGetValue(desired.RelativePath, out string? recordedHash)
                || !string.Equals(recordedHash, SkillCatalog.ComputeLfSha256Hex(desired.Content), StringComparison.OrdinalIgnoreCase))
            {
                return ("outdated", manifest.CliVersion);
            }
        }

        return ("installed", manifest.CliVersion);
    }

    public static SkillOperationResult InstallToTarget(
        SkillInstallTarget target,
        EmbeddedSkillPackage skill,
        bool force,
        bool dryRun,
        bool writeManifest)
    {
        SkillPathSecurity.EnsureNoReparsePointInPathChain(target.TargetDirectory);

        (string currentStatus, _) = InspectTargetStatus(target.TargetDirectory, skill);
        SkillInstallManifest? existingManifest = TryReadValidatedManifest(target.TargetDirectory, skill.Name);

        if (currentStatus == "inaccessible")
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.AccessDenied,
                IpcErrorCodes.AccessDenied,
                $"Skill directory '{target.TargetDirectory}' or one of its files is inaccessible.");
        }

        if (currentStatus is "modified" or "unmanaged" && !force)
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.PreconditionFailed,
                IpcErrorCodes.Conflict,
                $"Skill directory '{target.TargetDirectory}' is {currentStatus} and will not be overwritten without --force.",
                hint: "Pass --force to overwrite existing files in this skill directory.");
        }

        if (writeManifest && currentStatus == "installed" && !force)
        {
            IReadOnlyList<string> unchanged = [.. skill.GetAllFiles().Select(static f => f.RelativePath)];
            return new SkillOperationResult(
                Action: "up-to-date",
                TargetDirectory: target.TargetDirectory,
                Harnesses: target.Harnesses,
                Scope: target.Scope,
                DryRun: dryRun,
                Files: unchanged);
        }

        string action = currentStatus == "not-installed"
            ? "installed"
            : currentStatus == "outdated"
                ? "updated"
                : "overwritten";

        IReadOnlyList<EmbeddedSkillFile> desiredFiles = skill.GetAllFiles();
        var writtenRelPaths = new List<string>(desiredFiles.Count + 1);
        var manifestHashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < desiredFiles.Count; i++)
        {
            writtenRelPaths.Add(desiredFiles[i].RelativePath);
            manifestHashes[desiredFiles[i].RelativePath] = SkillCatalog.ComputeLfSha256Hex(desiredFiles[i].Content);
        }

        if (writeManifest)
        {
            writtenRelPaths.Add(ManifestFileName);
        }

        if (dryRun)
        {
            return new SkillOperationResult(
                Action: action,
                TargetDirectory: target.TargetDirectory,
                Harnesses: target.Harnesses,
                Scope: target.Scope,
                DryRun: true,
                Files: writtenRelPaths);
        }

        string verifiedSkillRoot = SkillPathSecurity.EnsureDirectorySegmentBySegmentNoReparse(
            target.BaseRoot,
            target.TargetDirectory);

        // Write skill files atomically (temp file in same directory -> replace), verifying zero reparse points.
        for (int i = 0; i < desiredFiles.Count; i++)
        {
            EmbeddedSkillFile file = desiredFiles[i];
            string relativeNormalized = ValidateRelativeManifestPath(file.RelativePath, verifiedSkillRoot);
            string destFullPath = Path.Combine(verifiedSkillRoot, relativeNormalized);
            string destParentDir = Path.GetDirectoryName(destFullPath) ?? verifiedSkillRoot;

            _ = SkillPathSecurity.EnsureDirectorySegmentBySegmentNoReparse(verifiedSkillRoot, destParentDir);
            SkillPathSecurity.VerifyLeafFileNotReparseUnderRoot(verifiedSkillRoot, destFullPath, mustExist: false);

            byte[] bytes = SkillCatalog.EncodeLfUtf8(file.Content);
            WriteFileAtomicallyNoReparse(verifiedSkillRoot, destFullPath, bytes);
        }

        // Remove stale files from previous managed manifest that are no longer in the updated skill.
        if (existingManifest is not null)
        {
            var desiredSet = new HashSet<string>(
                desiredFiles.Select(static f => f.RelativePath.Replace('\\', '/')),
                StringComparer.OrdinalIgnoreCase);
            foreach (string oldRel in existingManifest.Files.Keys)
            {
                string canonicalOldRel = oldRel.Replace('\\', '/');
                if (!desiredSet.Contains(canonicalOldRel))
                {
                    TryDeleteManagedLeafFile(verifiedSkillRoot, canonicalOldRel);
                }
            }
        }

        // Write manifest LAST so partial failure never records an incomplete install as valid.
        if (writeManifest)
        {
            var manifest = new SkillInstallManifest(
                SchemaVersion: CurrentManifestSchemaVersion,
                SkillName: skill.Name,
                CliVersion: skill.Version,
                InstalledAtUtc: DateTimeOffset.UtcNow,
                Files: manifestHashes);
            string manifestJson = SkillCatalog.NormalizeToLf(
                JsonSerializer.Serialize(manifest, SkillManifestJsonContext.Default.SkillInstallManifest)) + "\n";
            string manifestPath = Path.Combine(verifiedSkillRoot, ManifestFileName);
            SkillPathSecurity.VerifyLeafFileNotReparseUnderRoot(verifiedSkillRoot, manifestPath, mustExist: false);
            WriteFileAtomicallyNoReparse(verifiedSkillRoot, manifestPath, Encoding.UTF8.GetBytes(manifestJson));
        }

        return new SkillOperationResult(
            Action: action,
            TargetDirectory: verifiedSkillRoot,
            Harnesses: target.Harnesses,
            Scope: target.Scope,
            DryRun: false,
            Files: writtenRelPaths);
    }

    public static SkillOperationResult UninstallFromTarget(
        SkillInstallTarget target,
        EmbeddedSkillPackage skill,
        bool force,
        bool dryRun)
    {
        SkillPathSecurity.EnsureNoReparsePointInPathChain(target.TargetDirectory);

        if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
            target.TargetDirectory,
            out bool exists,
            out bool isDirectory,
            out bool isReparsePoint,
            out _,
            out int win32Error))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.AccessDenied,
                IpcErrorCodes.AccessDenied,
                $"Unable to inspect '{target.TargetDirectory}' (Win32 error {win32Error}).");
        }

        if (!exists)
        {
            return new SkillOperationResult(
                Action: "not-installed",
                TargetDirectory: target.TargetDirectory,
                Harnesses: target.Harnesses,
                Scope: target.Scope,
                DryRun: dryRun,
                Files: []);
        }

        if (isReparsePoint || !isDirectory)
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.PreconditionFailed,
                IpcErrorCodes.SensitivePathBlocked,
                $"Refusing to uninstall non-directory or reparse-point target '{target.TargetDirectory}'.");
        }

        SkillInstallManifest? manifest = TryReadValidatedManifest(target.TargetDirectory, skill.Name);
        List<string> trackedFiles;
        if (manifest is not null)
        {
            trackedFiles = [.. manifest.Files.Keys];
            trackedFiles.Add(ManifestFileName);
        }
        else if (force)
        {
            // Even with --force, only remove known skill filenames to avoid deleting unrelated user files.
            trackedFiles = [.. skill.GetAllFiles().Select(static f => f.RelativePath)];
            if (File.Exists(Path.Combine(target.TargetDirectory, ManifestFileName)))
            {
                trackedFiles.Add(ManifestFileName);
            }
        }
        else
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.PreconditionFailed,
                IpcErrorCodes.Conflict,
                $"Skill directory '{target.TargetDirectory}' does not contain a valid {ManifestFileName} manifest.",
                hint: "Pass --force to remove known Sandvisor skill files from an unmanaged directory.");
        }

        // Validate EVERY relative path strictly before deleting anything.
        var validatedRelPaths = new List<string>(trackedFiles.Count);
        for (int i = 0; i < trackedFiles.Count; i++)
        {
            string validatedRel = ValidateRelativeManifestPath(trackedFiles[i], target.TargetDirectory);
            validatedRelPaths.Add(validatedRel.Replace(Path.DirectorySeparatorChar, '/'));
        }

        if (dryRun)
        {
            return new SkillOperationResult(
                Action: "removed",
                TargetDirectory: target.TargetDirectory,
                Harnesses: target.Harnesses,
                Scope: target.Scope,
                DryRun: true,
                Files: validatedRelPaths);
        }

        var deleted = new List<string>(validatedRelPaths.Count);
        for (int i = 0; i < validatedRelPaths.Count; i++)
        {
            if (TryDeleteManagedLeafFile(target.TargetDirectory, validatedRelPaths[i]))
            {
                deleted.Add(validatedRelPaths[i]);
            }
        }

        // Remove empty references/ and skill folder only if completely empty (never touch unrelated user files).
        TryDeleteDirectoryIfEmptyNoReparse(Path.Combine(target.TargetDirectory, "references"));
        TryDeleteDirectoryIfEmptyNoReparse(target.TargetDirectory);

        return new SkillOperationResult(
            Action: "removed",
            TargetDirectory: target.TargetDirectory,
            Harnesses: target.Harnesses,
            Scope: target.Scope,
            DryRun: false,
            Files: deleted);
    }

    public static SkillInstallManifest? TryReadValidatedManifest(string skillRoot, string? expectedSkillName = null)
    {
        string manifestPath = Path.Combine(skillRoot, ManifestFileName);
        if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
            manifestPath,
            out bool exists,
            out bool isDirectory,
            out bool isReparsePoint,
            out string? canonicalFinalPath,
            out _)
            || !exists
            || isDirectory
            || isReparsePoint)
        {
            return null;
        }

        string expectedManifestPath = Path.GetFullPath(manifestPath);
        if (!string.IsNullOrWhiteSpace(canonicalFinalPath)
            && !string.Equals(canonicalFinalPath, expectedManifestPath, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        try
        {
            string json = File.ReadAllText(manifestPath, Encoding.UTF8);
            SkillInstallManifest? parsed = JsonSerializer.Deserialize(
                json,
                SkillManifestJsonContext.Default.SkillInstallManifest);
            if (parsed is null
                || parsed.SchemaVersion != CurrentManifestSchemaVersion
                || string.IsNullOrWhiteSpace(parsed.SkillName)
                || parsed.Files is null)
            {
                return null;
            }

            if (!string.IsNullOrWhiteSpace(expectedSkillName)
                && !string.Equals(parsed.SkillName, expectedSkillName, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            // Reject manifests containing any path-traversal, backslash, trailing-dot/space, rooted, or colon-bearing entry.
            foreach (string relPath in parsed.Files.Keys)
            {
                if (!IsSafeRelativeManifestPath(relPath, skillRoot))
                {
                    return null;
                }
            }

            return parsed;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    private static bool IsSafeRelativeManifestPath(string relPath, string skillRoot)
    {
        if (string.IsNullOrWhiteSpace(relPath)
            || relPath.Contains('\0', StringComparison.Ordinal)
            || relPath.Contains(':', StringComparison.Ordinal)
            || relPath.Contains('\\', StringComparison.Ordinal)
            || Path.IsPathRooted(relPath))
        {
            return false;
        }

        string[] segments = relPath.Split('/', StringSplitOptions.None);
        if (segments.Length == 0)
        {
            return false;
        }

        for (int i = 0; i < segments.Length; i++)
        {
            string seg = segments[i];
            if (string.IsNullOrWhiteSpace(seg)
                || seg is "." or ".."
                || seg.EndsWith('.')
                || seg.EndsWith(' ')
                || seg.StartsWith(' ')
                || seg.IndexOfAny(s_invalidSegmentChars) >= 0)
            {
                return false;
            }
        }

        string normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(skillRoot));
        string combined = Path.GetFullPath(Path.Combine(normalizedRoot, relPath.Replace('/', Path.DirectorySeparatorChar)));
        return HostPathMappingPolicy.IsSameOrDescendant(combined, normalizedRoot)
            && !string.Equals(combined, normalizedRoot, StringComparison.OrdinalIgnoreCase);
    }

    private static string ValidateRelativeManifestPath(string relPath, string skillRoot)
    {
        if (!IsSafeRelativeManifestPath(relPath, skillRoot))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.PreconditionFailed,
                IpcErrorCodes.SensitivePathBlocked,
                $"Refusing unsafe manifest path '{relPath}' outside skill directory '{skillRoot}'.");
        }

        return relPath.Replace('/', Path.DirectorySeparatorChar);
    }

    private static void WriteFileAtomicallyNoReparse(
        string verifiedSkillRoot,
        string destFullPath,
        byte[] contentBytes)
    {
        string parentDir = Path.GetDirectoryName(destFullPath) ?? verifiedSkillRoot;
        string tempPath = Path.Combine(parentDir, $".tmp-{Guid.NewGuid():N}");

        try
        {
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(contentBytes, 0, contentBytes.Length);
                stream.Flush(flushToDisk: false);
            }

            // Re-verify destination is not a reparse point immediately before atomic replace.
            SkillPathSecurity.VerifyLeafFileNotReparseUnderRoot(verifiedSkillRoot, destFullPath, mustExist: false);
            File.Move(tempPath, destFullPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    private static bool TryDeleteManagedLeafFile(string skillRoot, string relativePath)
    {
        string rel = ValidateRelativeManifestPath(relativePath, skillRoot);
        string fullPath = Path.Combine(skillRoot, rel);

        string? parentDir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            SkillPathSecurity.EnsureNoReparsePointInPathChain(parentDir);
        }

        SkillPathSecurity.VerifyLeafFileNotReparseUnderRoot(skillRoot, fullPath, mustExist: false);
        if (!File.Exists(fullPath))
        {
            return false;
        }

        File.Delete(fullPath);
        return true;
    }

    private static void TryDeleteDirectoryIfEmptyNoReparse(string directoryPath)
    {
        if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
            directoryPath,
            out bool exists,
            out bool isDirectory,
            out bool isReparsePoint,
            out _,
            out _)
            || !exists
            || !isDirectory
            || isReparsePoint)
        {
            return;
        }

        try
        {
            if (!Directory.EnumerateFileSystemEntries(directoryPath).Any())
            {
                Directory.Delete(directoryPath, recursive: false);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}
