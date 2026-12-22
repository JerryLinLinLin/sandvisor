using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Storage;

internal readonly record struct DismInspectedImage(
    int ImageIndex,
    string ImageName,
    long ImageSizeBytes,
    string? EditionId,
    string Architecture,
    string Language);

internal static unsafe partial class DismImageInspector
{
    private const uint DismLogErrors = 0u;
    private const int HResultAlreadyInitialized = unchecked((int)0x800704DF);
    private const uint ProcessorArchitectureIntel = 0u;
    private const uint ProcessorArchitectureAmd64 = 9u;
    private const uint ProcessorArchitectureArm64 = 12u;

    private static readonly Lock s_dismLock = new();
    private static bool s_initialized;

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct DismLanguage
    {
        public nint Value;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct DismImageInfo
    {
        public int ImageType;
        public uint ImageIndex;
        public nint ImageName;
        public nint ImageDescription;
        public ulong ImageSize;
        public uint Architecture;
        public nint ProductName;
        public nint EditionId;
        public nint InstallationType;
        public nint Hal;
        public nint ProductType;
        public nint ProductSuite;
        public uint MajorVersion;
        public uint MinorVersion;
        public uint Build;
        public uint SpBuild;
        public uint SpLevel;
        public int Bootable;
        public nint SystemRoot;
        public nint Languages;
        public uint LanguageCount;
        public uint DefaultLanguageIndex;
        public nint CustomizedInfo;
    }

    static DismImageInspector()
    {
        int expectedSize = sizeof(nint) == 8 ? 140 : 96;
        if (sizeof(DismImageInfo) != expectedSize)
        {
            throw new InvalidOperationException(
                $"DismImageInfo native struct size mismatch: {sizeof(DismImageInfo)} != {expectedSize}.");
        }
    }

    internal static int NativeImageInfoSize => sizeof(DismImageInfo);

    internal static IReadOnlyList<DismInspectedImage> InspectImages(
        string imageFilePath,
        string defaultLanguage)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(imageFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(defaultLanguage);

        lock (s_dismLock)
        {
            EnsureInitializedLocked();

            int hr = DismGetImageInfo(imageFilePath, out nint imageInfoPtr, out uint count);
            if (hr < 0)
            {
                throw new InvalidOperationException(
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"DismGetImageInfo failed for '{imageFilePath}' (HRESULT 0x{unchecked((uint)hr):X8})."));
            }

            try
            {
                if (imageInfoPtr == nint.Zero || count == 0)
                {
                    return [];
                }

                var results = new List<DismInspectedImage>(checked((int)count));
                nuint stride = (nuint)sizeof(DismImageInfo);
                byte* basePtr = (byte*)imageInfoPtr;

                for (uint i = 0; i < count; i++)
                {
                    DismImageInfo info = Unsafe.ReadUnaligned<DismImageInfo>(basePtr + ((nuint)i * stride));

                    int index = checked((int)info.ImageIndex);
                    string? rawName = ReadTrimmedUnicodeString(info.ImageName);
                    string? rawDescription = ReadTrimmedUnicodeString(info.ImageDescription);
                    string imageName = !string.IsNullOrWhiteSpace(rawName)
                        ? rawName
                        : !string.IsNullOrWhiteSpace(rawDescription)
                            ? rawDescription
                            : string.Create(CultureInfo.InvariantCulture, $"Image {index}");

                    string? editionId = ReadTrimmedUnicodeString(info.EditionId);
                    long sizeBytes = info.ImageSize > long.MaxValue ? long.MaxValue : unchecked((long)info.ImageSize);
                    string architecture = MapArchitecture(info.Architecture);
                    string language = ResolveLanguage(info, defaultLanguage);

                    results.Add(new DismInspectedImage(
                        ImageIndex: index,
                        ImageName: imageName,
                        ImageSizeBytes: sizeBytes,
                        EditionId: editionId,
                        Architecture: architecture,
                        Language: language));
                }

                return results;
            }
            finally
            {
                if (imageInfoPtr != nint.Zero)
                {
                    _ = DismDelete(imageInfoPtr);
                }
            }
        }
    }

    private static void EnsureInitializedLocked()
    {
        if (s_initialized)
        {
            return;
        }

        string? createdLogDir = null;
        string? logPath = null;
        try
        {
            createdLogDir = DirectoryAclHelper.CreateSecureAdminTempDirectory("sandvisor-dism");
            logPath = Path.Combine(createdLogDir, "dism-inspect.log");
        }
        catch (IOException)
        {
            // Fall back to default DISM log path if secure temp directory cannot be created.
        }
        catch (UnauthorizedAccessException)
        {
            // Fall back to default DISM log path if secure temp directory is inaccessible.
        }

        int hr = DismInitialize(DismLogErrors, logPath, scratchDirectory: null);
        if (hr >= 0)
        {
            s_initialized = true;
            return;
        }

        TryDeleteTempDirectoryBestEffort(createdLogDir);

        if (hr == HResultAlreadyInitialized)
        {
            s_initialized = true;
            return;
        }

        throw new InvalidOperationException(
            string.Create(
                CultureInfo.InvariantCulture,
                $"DismInitialize failed (HRESULT 0x{unchecked((uint)hr):X8})."));
    }

    private static void TryDeleteTempDirectoryBestEffort(string? directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return;
        }

        try
        {
            if (Directory.Exists(directoryPath))
            {
                Directory.Delete(directoryPath, recursive: true);
            }
        }
        catch (IOException)
        {
            // Best-effort temp directory cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort temp directory cleanup.
        }
    }

    private static string MapArchitecture(uint architecture) =>
        architecture switch
        {
            ProcessorArchitectureArm64 => "arm64",
            ProcessorArchitectureIntel => "x86",
            ProcessorArchitectureAmd64 => "amd64",
            _ => "amd64",
        };

    private static string ResolveLanguage(in DismImageInfo info, string defaultLanguage)
    {
        if (info.Languages == nint.Zero || info.LanguageCount == 0)
        {
            return defaultLanguage;
        }

        nuint langStride = (nuint)sizeof(DismLanguage);
        byte* languagesBase = (byte*)info.Languages;

        if (info.DefaultLanguageIndex < info.LanguageCount)
        {
            DismLanguage preferred = Unsafe.ReadUnaligned<DismLanguage>(
                languagesBase + ((nuint)info.DefaultLanguageIndex * langStride));
            string? preferredTag = ReadTrimmedUnicodeString(preferred.Value);
            if (!string.IsNullOrWhiteSpace(preferredTag))
            {
                return preferredTag;
            }
        }

        for (uint i = 0; i < info.LanguageCount; i++)
        {
            DismLanguage candidate = Unsafe.ReadUnaligned<DismLanguage>(
                languagesBase + ((nuint)i * langStride));
            string? tag = ReadTrimmedUnicodeString(candidate.Value);
            if (!string.IsNullOrWhiteSpace(tag))
            {
                return tag;
            }
        }

        return defaultLanguage;
    }

    private static string? ReadTrimmedUnicodeString(nint pointer)
    {
        if (pointer == nint.Zero)
        {
            return null;
        }

        string? value = Marshal.PtrToStringUni(pointer);
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        return value.Trim();
    }

    [LibraryImport("dismapi.dll", EntryPoint = "DismInitialize", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DismInitialize(
        uint logLevel,
        string? logFilePath,
        string? scratchDirectory);

    [LibraryImport("dismapi.dll", EntryPoint = "DismGetImageInfo", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DismGetImageInfo(
        string imageFilePath,
        out nint imageInfo,
        out uint count);

    [LibraryImport("dismapi.dll", EntryPoint = "DismDelete")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DismDelete(nint dismStructure);
}
