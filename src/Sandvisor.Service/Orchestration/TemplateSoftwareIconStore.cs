using System.Text.Json;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Software;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Manages host-side persistence of native PE icons extracted from guest template VMs under
/// <c>C:\ProgramData\Sandvisor\cache\template-icons\&lt;templateId&gt;\</c> (Admin-Only ACL).
/// Standard desktop clients retrieve icons strictly via read-only IPC <c>GetTemplateSoftwareIcons</c>.
/// </summary>
internal sealed class TemplateSoftwareIconStore
{
    public const string IconsRootFolderName = "template-icons";
    private const int MaxIconsPerTemplate = 64;
    private const int MaxSingleIconPngBytes = 32 * 1024;
    private const int MaxSingleIconDimension = 128;
    private const string IndexFileName = "icons.json";

    private readonly string _iconsRootDirectory;
    private readonly ILogger? _logger;
    private readonly Lock _ioLock = new();

    public TemplateSoftwareIconStore(string cacheDirectory, ILogger? logger = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cacheDirectory);
        _iconsRootDirectory = Path.Combine(Path.GetFullPath(cacheDirectory), IconsRootFolderName);
        _logger = logger;
    }

    public string GetTemplateDirectory(string templateId)
    {
        if (!ResourceIdValidator.IsValidId(templateId))
        {
            throw new ArgumentException($"Invalid template ID '{templateId}'.", nameof(templateId));
        }

        return Path.Combine(_iconsRootDirectory, templateId.Trim());
    }

    public void SaveExtractedIcons(string templateId, IReadOnlyList<TemplateSoftwareIconEntry>? icons)
    {
        if (!ResourceIdValidator.IsValidId(templateId))
        {
            return;
        }

        lock (_ioLock)
        {
            string templateDir = GetTemplateDirectory(templateId);
            if (icons is null || icons.Count == 0)
            {
                return;
            }

            Directory.CreateDirectory(templateDir);
            Dictionary<string, TemplateSoftwareIconEntry> merged = LoadMapUnlocked(templateDir);
            var activeKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int i = 0; i < icons.Count && activeKeys.Count < MaxIconsPerTemplate; i++)
            {
                TemplateSoftwareIconEntry entry = icons[i];
                string safeKey = WingetIdValidator.SanitizeIconKey(entry.IconKey);
                if (string.IsNullOrEmpty(safeKey) || string.IsNullOrWhiteSpace(entry.PngBase64))
                {
                    continue;
                }

                if (!PngHeaderValidator.TryValidateAndDecodeBase64(
                        entry.PngBase64,
                        out byte[] pngBytes,
                        maxBytes: MaxSingleIconPngBytes,
                        maxDimension: MaxSingleIconDimension))
                {
                    continue;
                }

                string pngPath = Path.Combine(templateDir, $"{safeKey}.png");
                string tempPng = pngPath + $".{Guid.NewGuid():N}.tmp";
                try
                {
                    File.WriteAllBytes(tempPng, pngBytes);
                    File.Move(tempPng, pngPath, overwrite: true);
                    merged[safeKey] = new TemplateSoftwareIconEntry(safeKey, entry.PngBase64, entry.NeedsLightBackdrop);
                    activeKeys.Add(safeKey);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    if (_logger is not null && _logger.IsEnabled(LogLevel.Debug))
                    {
                        _logger.LogDebug(ex, "Skipped saving template icon '{IconKey}' for '{TemplateId}'.", safeKey, templateId);
                    }
                }
                finally
                {
                    TryDeleteFileBestEffort(tempPng);
                }
            }

            // Prune stale icons when the cache exceeds MaxIconsPerTemplate so new/updated icons are never starved.
            if (merged.Count > MaxIconsPerTemplate)
            {
                List<string> staleKeys = [];
                foreach (string existingKey in merged.Keys)
                {
                    if (!activeKeys.Contains(existingKey))
                    {
                        staleKeys.Add(existingKey);
                    }
                }

                for (int i = 0; i < staleKeys.Count && merged.Count > MaxIconsPerTemplate; i++)
                {
                    string stale = staleKeys[i];
                    merged.Remove(stale);
                    TryDeleteFileBestEffort(Path.Combine(templateDir, $"{stale}.png"));
                }
            }

            WriteIndexMetaUnlocked(templateDir, merged);
        }
    }

    public TemplateSoftwareIconsResponse LoadIcons(string templateId)
    {
        if (!ResourceIdValidator.IsValidId(templateId))
        {
            return new TemplateSoftwareIconsResponse(templateId ?? string.Empty, []);
        }

        lock (_ioLock)
        {
            string templateDir = GetTemplateDirectory(templateId);
            if (!Directory.Exists(templateDir))
            {
                return new TemplateSoftwareIconsResponse(templateId, []);
            }

            Dictionary<string, TemplateSoftwareIconEntry> map = LoadMapUnlocked(templateDir);
            var list = new List<TemplateSoftwareIconEntry>(map.Count);
            foreach (TemplateSoftwareIconEntry entry in map.Values)
            {
                list.Add(entry);
            }

            return new TemplateSoftwareIconsResponse(templateId, list);
        }
    }

    public void CopyTemplateIcons(string sourceTemplateId, string destinationTemplateId)
    {
        if (!ResourceIdValidator.IsValidId(sourceTemplateId) || !ResourceIdValidator.IsValidId(destinationTemplateId))
        {
            return;
        }

        lock (_ioLock)
        {
            string srcDir = GetTemplateDirectory(sourceTemplateId);
            if (!Directory.Exists(srcDir))
            {
                return;
            }

            string dstDir = GetTemplateDirectory(destinationTemplateId);
            try
            {
                Directory.CreateDirectory(dstDir);
                foreach (string srcFile in Directory.EnumerateFiles(srcDir))
                {
                    string fileName = Path.GetFileName(srcFile);
                    if (string.IsNullOrWhiteSpace(fileName))
                    {
                        continue;
                    }

                    File.Copy(srcFile, Path.Combine(dstDir, fileName), overwrite: true);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (_logger is not null && _logger.IsEnabled(LogLevel.Warning))
                {
                    _logger.LogWarning(
                        ex,
                        "Failed to copy extracted template icons from '{SourceId}' to '{DestId}'.",
                        sourceTemplateId,
                        destinationTemplateId);
                }
            }
        }
    }

    public void TryDeleteTemplateIconCache(string templateId)
    {
        if (!ResourceIdValidator.IsValidId(templateId))
        {
            return;
        }

        lock (_ioLock)
        {
            string templateDir = GetTemplateDirectory(templateId);
            HostEnvironmentService.TryDeleteDirectoryBestEffort(templateDir, _logger);
        }
    }

    private static Dictionary<string, TemplateSoftwareIconEntry> LoadMapUnlocked(string templateDir)
    {
        var map = new Dictionary<string, TemplateSoftwareIconEntry>(StringComparer.OrdinalIgnoreCase);
        if (!Directory.Exists(templateDir))
        {
            return map;
        }

        Dictionary<string, bool> lightBackdropFlags = new(StringComparer.OrdinalIgnoreCase);
        string indexPath = Path.Combine(templateDir, IndexFileName);
        if (File.Exists(indexPath))
        {
            try
            {
                byte[] jsonBytes = File.ReadAllBytes(indexPath);
                IReadOnlyList<TemplateSoftwareIconEntry>? meta = JsonSerializer.Deserialize(
                    jsonBytes,
                    SandvisorCatalogJsonContext.Default.IReadOnlyListTemplateSoftwareIconEntry);
                if (meta is not null)
                {
                    for (int i = 0; i < meta.Count; i++)
                    {
                        if (!string.IsNullOrWhiteSpace(meta[i].IconKey))
                        {
                            lightBackdropFlags[meta[i].IconKey] = meta[i].NeedsLightBackdrop;
                        }
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
            }
        }

        try
        {
            foreach (string pngFile in Directory.EnumerateFiles(templateDir, "*.png"))
            {
                if (map.Count >= MaxIconsPerTemplate)
                {
                    break;
                }

                string key = WingetIdValidator.SanitizeIconKey(Path.GetFileNameWithoutExtension(pngFile));
                if (string.IsNullOrEmpty(key))
                {
                    continue;
                }

                FileInfo info = new(pngFile);
                if (info.Length is < 8 or > MaxSingleIconPngBytes)
                {
                    continue;
                }

                byte[] bytes = File.ReadAllBytes(pngFile);
                if (!PngHeaderValidator.IsValidPng(bytes, maxBytes: MaxSingleIconPngBytes, maxDimension: MaxSingleIconDimension))
                {
                    continue;
                }

                bool needsLight = lightBackdropFlags.TryGetValue(key, out bool flag) && flag;
                map[key] = new TemplateSoftwareIconEntry(key, Convert.ToBase64String(bytes), needsLight);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return map;
    }

    private static void WriteIndexMetaUnlocked(
        string templateDir,
        Dictionary<string, TemplateSoftwareIconEntry> merged)
    {
        var metadataOnly = new List<TemplateSoftwareIconEntry>(merged.Count);
        foreach (TemplateSoftwareIconEntry entry in merged.Values)
        {
            metadataOnly.Add(new TemplateSoftwareIconEntry(entry.IconKey, string.Empty, entry.NeedsLightBackdrop));
        }

        string indexPath = Path.Combine(templateDir, IndexFileName);
        string tempIndex = indexPath + $".{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes<IReadOnlyList<TemplateSoftwareIconEntry>>(
                metadataOnly,
                SandvisorCatalogJsonContext.Default.IReadOnlyListTemplateSoftwareIconEntry);
            File.WriteAllBytes(tempIndex, bytes);
            File.Move(tempIndex, indexPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
        finally
        {
            TryDeleteFileBestEffort(tempIndex);
        }
    }

    private static void TryDeleteFileBestEffort(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
