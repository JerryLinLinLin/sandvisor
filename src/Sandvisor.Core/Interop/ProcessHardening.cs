using System.Runtime.InteropServices;

namespace Sandvisor.Core.Interop;

public static partial class ProcessHardening
{
    private const string Kernel32Dll = "kernel32.dll";
    private const uint LoadLibrarySearchUserDirs = 0x00000400u;
    private const uint LoadLibrarySearchSystem32 = 0x00000800u;
    private const uint LoadLibrarySearchDefaultDirs = 0x00001000u;

    public static void HardenDllSearchOrder(bool excludeApplicationDirectory = false)
    {
        try
        {
            uint flags = excludeApplicationDirectory
                ? (LoadLibrarySearchSystem32 | LoadLibrarySearchUserDirs)
                : LoadLibrarySearchDefaultDirs;
            _ = SetDefaultDllDirectories(flags);
        }
        catch (EntryPointNotFoundException)
        {
            // Best-effort hardening on systems without KB2533623 support.
        }
        catch (DllNotFoundException)
        {
            // Best-effort hardening.
        }
    }

    public static nint TryAddDllDirectory(string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return nint.Zero;
        }

        try
        {
            string fullPath = Path.GetFullPath(directoryPath);
            return AddDllDirectory(fullPath);
        }
        catch (ArgumentException)
        {
            return nint.Zero;
        }
        catch (NotSupportedException)
        {
            return nint.Zero;
        }
        catch (PathTooLongException)
        {
            return nint.Zero;
        }
        catch (EntryPointNotFoundException)
        {
            return nint.Zero;
        }
        catch (DllNotFoundException)
        {
            return nint.Zero;
        }
    }

    [LibraryImport(Kernel32Dll, EntryPoint = "SetDefaultDllDirectories", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetDefaultDllDirectories(uint directoryFlags);

    [LibraryImport(Kernel32Dll, EntryPoint = "AddDllDirectory", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint AddDllDirectory(string newDirectory);
}
