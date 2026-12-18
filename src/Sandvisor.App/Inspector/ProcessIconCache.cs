using System.Collections.Concurrent;
using Avalonia.Media.Imaging;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Services;

/// <summary>
/// Bounded thread-safe cache decoding Base64 PNG process icons into shared Avalonia <see cref="Bitmap"/>
/// instances keyed by normalized guest image path, preventing redundant decoding across table refreshes.
/// </summary>
public sealed class ProcessIconCache : IDisposable
{
    private const int MaxEntries = 512;

    private readonly Lock _disposeGate = new();
    private readonly ConcurrentDictionary<string, Bitmap?> _bitmapsByPath = new(StringComparer.OrdinalIgnoreCase);
    private bool _disposed;

    public void IngestIcons(IReadOnlyDictionary<string, string>? iconsBase64)
    {
        if (Volatile.Read(ref _disposed) || iconsBase64 is null || iconsBase64.Count == 0)
        {
            return;
        }

        foreach (KeyValuePair<string, string> pair in iconsBase64)
        {
            if (Volatile.Read(ref _disposed) || _bitmapsByPath.Count >= MaxEntries)
            {
                return;
            }

            if (string.IsNullOrWhiteSpace(pair.Key) || string.IsNullOrWhiteSpace(pair.Value))
            {
                continue;
            }

            string normalized = NormalizePath(pair.Key);
            if (_bitmapsByPath.ContainsKey(normalized))
            {
                continue;
            }

            Bitmap? decoded = TryDecodeBitmap(pair.Value);
            if (decoded is null)
            {
                continue;
            }

            bool added;
            lock (_disposeGate)
            {
                added = !_disposed
                    && _bitmapsByPath.Count < MaxEntries
                    && _bitmapsByPath.TryAdd(normalized, decoded);
            }

            if (!added)
            {
                decoded.Dispose();
            }
        }
    }

    public Bitmap? TryGet(string? imagePath)
    {
        if (Volatile.Read(ref _disposed) || string.IsNullOrWhiteSpace(imagePath))
        {
            return null;
        }

        return _bitmapsByPath.TryGetValue(NormalizePath(imagePath), out Bitmap? bmp)
            ? bmp
            : null;
    }

    public int Count => _bitmapsByPath.Count;

    public void Clear()
    {
        List<Bitmap> toDispose = [];
        lock (_disposeGate)
        {
            if (_disposed || _bitmapsByPath.IsEmpty)
            {
                return;
            }

            foreach (KeyValuePair<string, Bitmap?> pair in _bitmapsByPath)
            {
                if (_bitmapsByPath.TryRemove(pair.Key, out Bitmap? bmp) && bmp is not null)
                {
                    toDispose.Add(bmp);
                }
            }
        }

        for (int i = 0; i < toDispose.Count; i++)
        {
            toDispose[i].Dispose();
        }
    }

    public void Dispose()
    {
        List<Bitmap> toDispose = [];
        lock (_disposeGate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (KeyValuePair<string, Bitmap?> pair in _bitmapsByPath)
            {
                if (_bitmapsByPath.TryRemove(pair.Key, out Bitmap? bmp) && bmp is not null)
                {
                    toDispose.Add(bmp);
                }
            }
        }

        for (int i = 0; i < toDispose.Count; i++)
        {
            toDispose[i].Dispose();
        }
    }

    private static string NormalizePath(string path)
    {
        return path.Trim().Trim('"').Replace('/', '\\');
    }

    private static Bitmap? TryDecodeBitmap(string base64)
    {
        try
        {
            if (!PngHeaderValidator.TryValidateAndDecodeBase64(base64, out byte[] bytes))
            {
                return null;
            }

            using var stream = new MemoryStream(bytes, writable: false);
            return new Bitmap(stream);
        }
        catch (FormatException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }
}
