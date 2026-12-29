using System.Runtime.InteropServices;

namespace Sandvisor.Setup.Interop;

internal static partial class Shell32
{
    public static readonly Guid FolderIdDesktop = new("B4BFCC3A-DB2C-424C-B029-7FE99A87C641");
    public static readonly Guid FolderIdProfile = new("5E6C858F-0E22-4760-9AFE-EA3317B67173");

    [LibraryImport("shell32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SHGetKnownFolderPath(
        in Guid rfid,
        uint dwFlags,
        nint hToken,
        out nint ppszPath);

    /// <summary>
    /// Queries a Windows Known Folder path for the provided user access token (or the current
    /// user when <paramref name="hToken"/> is <see cref="nint.Zero"/>).
    /// </summary>
    public static string? TryGetKnownFolderPath(in Guid folderId, nint hToken)
    {
        nint rawPath = nint.Zero;
        try
        {
            int hr = SHGetKnownFolderPath(in folderId, 0, hToken, out rawPath);
            if (hr != 0 || rawPath == nint.Zero)
            {
                return null;
            }

            return Marshal.PtrToStringUni(rawPath);
        }
        finally
        {
            if (rawPath != nint.Zero)
            {
                Marshal.FreeCoTaskMem(rawPath);
            }
        }
    }
}
