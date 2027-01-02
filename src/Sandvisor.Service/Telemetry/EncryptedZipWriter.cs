using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace Sandvisor.Service.Orchestration;

/// <summary>One file to add to an encrypted ZIP archive.</summary>
/// <param name="Name">Entry name with forward slashes.</param>
/// <param name="SizeHint">Expected size, or 0 when it is not known yet. The real size may differ.</param>
/// <param name="LastWriteUtc">Time stored for the entry.</param>
/// <param name="Open">
/// Opens the content when its turn comes, or returns <see langword="null"/> to leave the entry out. Entries are
/// opened and read one after another on the thread that runs <see cref="EncryptedZipWriter.Write"/>.
/// </param>
internal sealed record EncryptedZipEntry(
    string Name,
    long SizeHint,
    DateTimeOffset LastWriteUtc,
    Func<Stream?> Open);

/// <summary>
/// Streams files into a password-protected ZIP through the bundled 7-Zip library, so their content never
/// reaches the disk unencrypted. .NET cannot write encrypted ZIP archives.
/// </summary>
internal static unsafe partial class EncryptedZipWriter
{
    internal const string LibraryFileName = "7z.dll";

    private const int SOk = 0;
    private const int SFalse = 1;
    private const int EFail = unchecked((int)0x80004005);

    private static readonly Guid s_zipHandlerClassId = new("23170F69-40C1-278A-1000-000110010000");

    private static readonly Lock s_libraryLock = new();

    private static nint s_library;

    /// <summary>The library is loaded only from the service's own administrator-protected folder.</summary>
    private static string LibraryPath => Path.Combine(AppContext.BaseDirectory, LibraryFileName);

    public static bool IsAvailable => File.Exists(LibraryPath);

    /// <summary>
    /// Writes the archive to <paramref name="output"/>, which must be seekable. Blocks until the archive is
    /// complete, because 7-Zip pulls the data through synchronous callbacks.
    /// </summary>
    /// <param name="onWriting">Called with the byte count before each write; an exception stops the archive.</param>
    public static void Write(
        Stream output,
        string password,
        IReadOnlyList<EncryptedZipEntry> entries,
        Action<int> onWriting,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentException.ThrowIfNullOrEmpty(password);
        ArgumentNullException.ThrowIfNull(entries);

        ISevenZipOutArchive archive = CreateZipArchive();
        var failure = new FailureHolder();
        var callback = new UpdateCallback(entries, password, failure, cancellationToken);
        int result;
        try
        {
            SetCompressionOptions(archive);
            result = archive.UpdateItems(new OutputStream(output, onWriting, failure), (uint)entries.Count, callback);
        }
        finally
        {
            callback.CloseCurrentStream();
            ((ComObject)(object)archive).FinalRelease();
        }

        failure.ThrowIfSet();
        ThrowIfNotOk(result, "write the archive");
    }

    private static ISevenZipOutArchive CreateZipArchive()
    {
        var createObject = (delegate* unmanaged[Stdcall]<Guid*, Guid*, void**, int>)NativeLibrary.GetExport(
            GetLibrary(),
            "CreateObject");
        Guid classId = s_zipHandlerClassId;
        Guid interfaceId = typeof(ISevenZipOutArchive).GUID;
        void* instance = null;
        ThrowIfNotOk(createObject(&classId, &interfaceId, &instance), "create the ZIP writer");

        try
        {
            return (ISevenZipOutArchive)new StrategyBasedComWrappers().GetOrCreateObjectForComInstance(
                (nint)instance,
                CreateObjectFlags.UniqueInstance);
        }
        finally
        {
            _ = Marshal.Release((nint)instance);
        }
    }

    private static nint GetLibrary()
    {
        lock (s_libraryLock)
        {
            if (s_library == 0)
            {
                s_library = NativeLibrary.Load(LibraryPath);
            }

            return s_library;
        }
    }

    private static void SetCompressionOptions(ISevenZipOutArchive archive)
    {
        const int OptionCount = 4;
        fixed (char* level = "x", threads = "mt", encryption = "em", utf8Names = "cu")
        {
            char** names = stackalloc char*[OptionCount] { level, threads, encryption, utf8Names };
            SevenZipPropVariant* values = stackalloc SevenZipPropVariant[OptionCount]
            {
                SevenZipPropVariant.FromUInt32(1),
                // One thread keeps 7-Zip pulling the entries in order on the calling thread.
                SevenZipPropVariant.FromUInt32(1),
                // Windows Explorer can only open ZipCrypto archives. The password is public anyway: it stops
                // scanners and accidental launches, it does not keep the content secret.
                SevenZipPropVariant.FromString("ZipCrypto"),
                SevenZipPropVariant.FromBoolean(true),
            };
            try
            {
                ThrowIfNotOk(
                    ((ISevenZipSetProperties)archive).SetProperties(names, values, OptionCount),
                    "set the ZIP options");
            }
            finally
            {
                for (int i = 0; i < OptionCount; i++)
                {
                    values[i].FreeString();
                }
            }
        }
    }

    private static void ThrowIfNotOk(int result, string action)
    {
        if (result != SOk)
        {
            throw new IOException($"7-Zip could not {action} (0x{result:X8}).", result);
        }
    }

    /// <summary>Keeps the first exception of a callback until the native call has returned.</summary>
    private sealed class FailureHolder
    {
        private ExceptionDispatchInfo? _first;

        public int Capture(Exception exception)
        {
            _first ??= ExceptionDispatchInfo.Capture(exception);
            return EFail;
        }

        public void ThrowIfSet() => _first?.Throw();
    }

    [GeneratedComClass]
    private sealed partial class OutputStream(
        Stream stream,
        Action<int> onWriting,
        FailureHolder failure) : ISevenZipOutStream
    {
        public int Write(byte* data, uint size, uint* processedSize)
        {
            try
            {
                int count = (int)Math.Min(size, int.MaxValue);
                onWriting(count);
                stream.Write(new ReadOnlySpan<byte>(data, count));
                if (processedSize is not null)
                {
                    *processedSize = (uint)count;
                }

                return SOk;
            }
            catch (Exception ex)
            {
                return failure.Capture(ex);
            }
        }

        public int Seek(long offset, uint seekOrigin, ulong* newPosition)
        {
            try
            {
                long position = stream.Seek(offset, (SeekOrigin)seekOrigin);
                if (newPosition is not null)
                {
                    *newPosition = (ulong)position;
                }

                return SOk;
            }
            catch (Exception ex)
            {
                return failure.Capture(ex);
            }
        }

        public int SetSize(ulong newSize)
        {
            try
            {
                stream.SetLength(checked((long)newSize));
                return SOk;
            }
            catch (Exception ex)
            {
                return failure.Capture(ex);
            }
        }
    }

    // Must not implement IInStream: 7-Zip would then read each file twice (CRC first, then the data), which
    // breaks hashes that are computed while it reads.
    [GeneratedComClass]
    private sealed partial class InputStream(
        Stream stream,
        FailureHolder failure,
        CancellationToken cancellationToken) : ISevenZipSequentialInStream
    {
        public int Read(byte* data, uint size, uint* processedSize)
        {
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                int read = stream.Read(new Span<byte>(data, (int)Math.Min(size, int.MaxValue)));
                if (processedSize is not null)
                {
                    *processedSize = (uint)read;
                }

                return SOk;
            }
            catch (Exception ex)
            {
                return failure.Capture(ex);
            }
        }
    }

    [GeneratedComClass]
    private sealed partial class UpdateCallback(
        IReadOnlyList<EncryptedZipEntry> entries,
        string password,
        FailureHolder failure,
        CancellationToken cancellationToken) : ISevenZipUpdateCallback, ISevenZipPasswordProvider
    {
        private const uint NewItemIndex = uint.MaxValue;

        private Stream? _currentStream;

        public void CloseCurrentStream()
        {
            Stream? stream = _currentStream;
            _currentStream = null;
            stream?.Dispose();
        }

        public int SetTotal(ulong total) => SOk;

        public int SetCompleted(ulong* completed) => SOk;

        public int GetUpdateItemInfo(uint index, int* newData, int* newProperties, uint* indexInArchive)
        {
            if (newData is not null)
            {
                *newData = 1;
            }

            if (newProperties is not null)
            {
                *newProperties = 1;
            }

            if (indexInArchive is not null)
            {
                *indexInArchive = NewItemIndex;
            }

            return SOk;
        }

        public int GetProperty(uint index, uint propertyId, SevenZipPropVariant* value)
        {
            try
            {
                EncryptedZipEntry entry = entries[(int)index];
                *value = (SevenZipPropertyId)propertyId switch
                {
                    SevenZipPropertyId.Path => SevenZipPropVariant.FromString(entry.Name),
                    SevenZipPropertyId.IsDirectory => SevenZipPropVariant.FromBoolean(false),
                    SevenZipPropertyId.Size => SevenZipPropVariant.FromUInt64((ulong)Math.Max(0, entry.SizeHint)),
                    SevenZipPropertyId.LastWriteTime => SevenZipPropVariant.FromFileTime(entry.LastWriteUtc),
                    _ => default,
                };
                return SOk;
            }
            catch (Exception ex)
            {
                return failure.Capture(ex);
            }
        }

        public int GetStream(uint index, out ISevenZipSequentialInStream? stream)
        {
            stream = null;
            try
            {
                CloseCurrentStream();
                cancellationToken.ThrowIfCancellationRequested();
                _currentStream = entries[(int)index].Open();
                if (_currentStream is null)
                {
                    return SFalse;
                }

                stream = new InputStream(_currentStream, failure, cancellationToken);
                return SOk;
            }
            catch (Exception ex)
            {
                return failure.Capture(ex);
            }
        }

        public int SetOperationResult(int operationResult)
        {
            try
            {
                CloseCurrentStream();
                return SOk;
            }
            catch (Exception ex)
            {
                return failure.Capture(ex);
            }
        }

        public int CryptoGetTextPassword2(int* passwordIsDefined, nint* passwordText)
        {
            try
            {
                *passwordIsDefined = 1;
                *passwordText = Marshal.StringToBSTR(password);
                return SOk;
            }
            catch (Exception ex)
            {
                return failure.Capture(ex);
            }
        }
    }
}
