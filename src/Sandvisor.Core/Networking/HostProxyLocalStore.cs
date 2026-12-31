using System.Text.Json;
using System.Text.Json.Serialization;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Networking;

public sealed record HostProxySettingsSnapshot(
    HostProxyMode Mode = HostProxyMode.System,
    string? CustomProxyUrl = null)
{
    public static HostProxySettingsSnapshot SystemDefault { get; } = new(HostProxyMode.System, null);
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(HostProxySettingsSnapshot))]
[JsonSerializable(typeof(HostProxyMode))]
internal sealed partial class HostProxyJsonContext : JsonSerializerContext;

/// <summary>
/// Reparse-point-hardened, per-user local mirror of the user's Sandvisor host proxy preference at
/// <c>%LocalAppData%\Sandvisor\network-proxy.json</c>. Enables offline desktop components
/// (<c>TrayDaemonHost</c> updater, <c>Sandvisor.Cli</c>, and <c>--ui</c> before service handshake)
/// to read the user's latest proxy setting without requiring admin access to <c>state.json</c>.
/// </summary>
public static class HostProxyLocalStore
{
    public const string FileName = "network-proxy.json";
    private const int MaxFileBytes = 16 * 1024;
    private const int MaxReadAttempts = 3;
    private const int ReadRetryDelayMs = 10;

    public static string GetDefaultFilePath()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }

        return Path.Combine(localAppData, "Sandvisor", FileName);
    }

    public static HostProxySettingsSnapshot ReadCurrent() => ReadFromPath(GetDefaultFilePath());

    public static HostProxySettingsSnapshot ReadFromPath(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return HostProxySettingsSnapshot.SystemDefault;
        }

        try
        {
            string fullPath = Path.GetFullPath(filePath);
            string? directory = Path.GetDirectoryName(fullPath);
            if (string.IsNullOrWhiteSpace(directory)
                || IsReparsePoint(directory)
                || !File.Exists(fullPath)
                || IsReparsePoint(fullPath))
            {
                return HostProxySettingsSnapshot.SystemDefault;
            }

            byte[]? bytes = ReadFileBytesWithRetry(fullPath);
            if (bytes is null || bytes.Length == 0)
            {
                return HostProxySettingsSnapshot.SystemDefault;
            }

            HostProxySettingsSnapshot? parsed = JsonSerializer.Deserialize(
                bytes,
                HostProxyJsonContext.Default.HostProxySettingsSnapshot);

            return NormalizeSnapshot(parsed);
        }
        catch (Exception ex) when (ex is IOException
            or UnauthorizedAccessException
            or ArgumentException
            or NotSupportedException
            or PathTooLongException
            or JsonException)
        {
            return HostProxySettingsSnapshot.SystemDefault;
        }
    }

    public static void WriteCurrent(HostProxySettingsSnapshot snapshot) =>
        _ = TryWriteCurrent(snapshot);

    public static bool TryWriteCurrent(HostProxySettingsSnapshot snapshot) =>
        TryWriteToPath(GetDefaultFilePath(), snapshot);

    public static void WriteToPath(string filePath, HostProxySettingsSnapshot snapshot) =>
        _ = TryWriteToPath(filePath, snapshot);

    public static bool TryWriteToPath(string filePath, HostProxySettingsSnapshot snapshot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        ArgumentNullException.ThrowIfNull(snapshot);

        HostProxySettingsSnapshot normalized = NormalizeSnapshot(snapshot);
        string? tempPath = null;
        try
        {
            string fullPath = Path.GetFullPath(filePath);
            string? directory = Path.GetDirectoryName(fullPath);
            if (string.IsNullOrWhiteSpace(directory))
            {
                return false;
            }

            if (Directory.Exists(directory) && IsReparsePoint(directory))
            {
                return false;
            }

            Directory.CreateDirectory(directory);
            if (IsReparsePoint(directory) || (File.Exists(fullPath) && IsReparsePoint(fullPath)))
            {
                return false;
            }

            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(
                normalized,
                HostProxyJsonContext.Default.HostProxySettingsSnapshot);

            if (File.Exists(fullPath)
                && !IsReparsePoint(fullPath)
                && ReadFileBytesWithRetry(fullPath) is { } existingBytes
                && existingBytes.AsSpan().SequenceEqual(bytes))
            {
                return true;
            }

            tempPath = fullPath + $".{Guid.NewGuid():N}.tmp";
            File.WriteAllBytes(tempPath, bytes);
            if (IsReparsePoint(directory) || (File.Exists(fullPath) && IsReparsePoint(fullPath)))
            {
                return false;
            }

            File.Move(tempPath, fullPath, overwrite: true);
            tempPath = null;
            return true;
        }
        catch (Exception ex) when (ex is IOException
            or UnauthorizedAccessException
            or ArgumentException
            or NotSupportedException
            or PathTooLongException)
        {
            // Best-effort local mirror sync; authoritative state lives in state.json.
            return false;
        }
        finally
        {
            if (tempPath is not null)
            {
                try
                {
                    if (File.Exists(tempPath))
                    {
                        File.Delete(tempPath);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
    }

    internal static HostProxySettingsSnapshot NormalizeSnapshot(HostProxySettingsSnapshot? snapshot)
    {
        if (snapshot is null)
        {
            return HostProxySettingsSnapshot.SystemDefault;
        }

        HostProxyMode mode = Enum.IsDefined(snapshot.Mode)
            ? snapshot.Mode
            : HostProxyMode.System;

        string? normalizedUrl = null;
        if (!string.IsNullOrWhiteSpace(snapshot.CustomProxyUrl)
            && HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                snapshot.CustomProxyUrl,
                allowPrivateLanProxy: true,
                out Uri? parsed,
                out _,
                out _)
            && parsed is not null)
        {
            normalizedUrl = HostProxyPolicy.NormalizeForStorage(parsed);
        }

        if (mode == HostProxyMode.Custom && normalizedUrl is null)
        {
            mode = HostProxyMode.System;
        }

        return new HostProxySettingsSnapshot(mode, normalizedUrl);
    }

    private static byte[]? ReadFileBytesWithRetry(string fullPath)
    {
        for (int attempt = 0; attempt < MaxReadAttempts; attempt++)
        {
            try
            {
                using var stream = new FileStream(
                    fullPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                if (stream.Length <= 0 || stream.Length > MaxFileBytes)
                {
                    return null;
                }

                byte[] buffer = new byte[(int)stream.Length];
                int offset = 0;
                while (offset < buffer.Length)
                {
                    int read = stream.Read(buffer, offset, buffer.Length - offset);
                    if (read == 0)
                    {
                        break;
                    }

                    offset += read;
                }

                return offset == buffer.Length ? buffer : buffer[..offset];
            }
            catch (FileNotFoundException)
            {
                return null;
            }
            catch (DirectoryNotFoundException)
            {
                return null;
            }
            catch (IOException) when (attempt + 1 < MaxReadAttempts)
            {
                Thread.Sleep(ReadRetryDelayMs);
            }
        }

        return null;
    }

    private static bool IsReparsePoint(string path)
    {
        try
        {
            if (!File.Exists(path) && !Directory.Exists(path))
            {
                return false;
            }

            FileAttributes attrs = File.GetAttributes(path);
            return (attrs & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return true;
        }
    }
}
