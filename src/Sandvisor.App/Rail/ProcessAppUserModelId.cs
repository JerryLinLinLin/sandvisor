using System.Runtime.InteropServices;
using System.Text;
using Sandvisor.Core.Shell;

namespace Sandvisor.App.Rail;

/// <summary>
/// Assigns explicit Windows Shell AppUserModelIDs so the main Sandvisor dashboard
/// and each out-of-process RAIL worker keep separate taskbar identities and icons.
/// </summary>
public static partial class ProcessAppUserModelId
{
    public const string DesktopAppId = WindowsToastIdentity.DesktopAppUserModelId;
    public const string RailWorkerIdPrefix = "Sandvisor.RailWorker.";

    private const int MaxAppUserModelIdLength = 128;
    private const int ErrorInsufficientBuffer = 122;
    private const int AppModelErrorNoPackage = 15700;

    public static string? TryGetCurrentPackageFullName()
    {
        uint length = 0;
        int probeResult = GetCurrentPackageFullName(ref length, 0);
        if (probeResult == AppModelErrorNoPackage || length == 0)
        {
            return null;
        }

        if (probeResult != ErrorInsufficientBuffer)
        {
            return null;
        }

        char[] buffer = new char[length];
        unsafe
        {
            fixed (char* bufferPtr = buffer)
            {
                int readResult = GetCurrentPackageFullName(ref length, (nint)bufferPtr);
                if (readResult != 0 || length == 0)
                {
                    return null;
                }
            }
        }

        int stringLength = (int)Math.Min(length, (uint)buffer.Length);
        if (stringLength > 0 && buffer[stringLength - 1] == '\0')
        {
            stringLength--;
        }

        return stringLength > 0 ? new string(buffer, 0, stringLength) : null;
    }

    public static string BuildWorkerAppUserModelId(string? sandboxId)
    {
        int maxSuffixLength = MaxAppUserModelIdLength - RailWorkerIdPrefix.Length;
        var builder = new StringBuilder(RailWorkerIdPrefix, MaxAppUserModelIdLength);

        if (!string.IsNullOrWhiteSpace(sandboxId))
        {
            string trimmed = sandboxId.Trim();
            for (int i = 0; i < trimmed.Length && builder.Length < MaxAppUserModelIdLength; i++)
            {
                char ch = trimmed[i];
                bool isValid = char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_';
                builder.Append(isValid ? ch : '_');
            }
        }

        if (builder.Length == RailWorkerIdPrefix.Length)
        {
            builder.Append("default");
        }

        if (builder.Length > RailWorkerIdPrefix.Length + maxSuffixLength)
        {
            builder.Length = MaxAppUserModelIdLength;
        }

        return builder.ToString();
    }

    public static bool TrySet(string appUserModelId)
    {
        if (string.IsNullOrWhiteSpace(appUserModelId))
        {
            return false;
        }

        return SetCurrentProcessExplicitAppUserModelID(appUserModelId) == 0;
    }

    [LibraryImport("shell32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SetCurrentProcessExplicitAppUserModelID(string appId);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetCurrentPackageFullName(ref uint packageFullNameLength, nint packageFullName);
}
