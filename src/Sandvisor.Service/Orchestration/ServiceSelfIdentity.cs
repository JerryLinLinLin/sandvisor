using Sandvisor.Core.Interop;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Caches the running <c>Sandvisor.Service</c> process Authenticode verification state once per process
/// (eliminating redundant startup <c>WinVerifyTrust</c> calls across IPC, lease, guest-control, runtime,
/// and update-staging components) and centralizes trusted sibling/dev-build <c>Sandvisor.App.exe</c> lookup.
/// </summary>
internal sealed class ServiceSelfIdentity
{
    private const string AppExecutableName = "Sandvisor.App.exe";

    private static readonly Lazy<ServiceSelfIdentity> s_current = new(ProbeCurrentProcess);

    private ServiceSelfIdentity(
        string? serviceImagePath,
        BinarySignatureState signatureState,
        string? signerThumbprint)
    {
        ServiceImagePath = serviceImagePath;
        SignatureState = signatureState;
        SignerThumbprint = signerThumbprint;
    }

    public static ServiceSelfIdentity Current => s_current.Value;

    public string? ServiceImagePath { get; }

    public BinarySignatureState SignatureState { get; }

    public string? SignerThumbprint { get; }

    public bool VerificationFailed => SignatureState == BinarySignatureState.VerificationError;

    public bool IsConfirmedUnsigned =>
        string.IsNullOrWhiteSpace(ServiceImagePath)
        || SignatureState == BinarySignatureState.ConfirmedUnsigned;

    public static (string? SignerThumbprint, bool VerificationFailed) ResolveServiceSigner(
        string? serviceImagePath,
        Func<string, string?>? signerResolver = null)
    {
        if (string.IsNullOrWhiteSpace(serviceImagePath)
            || !AdminSessionLeaseManager.IsSandvisorServiceBinary(serviceImagePath))
        {
            return (null, false);
        }

        if (signerResolver is not null)
        {
            return (signerResolver(serviceImagePath), false);
        }

        if (IsCurrentProcessImagePath(serviceImagePath))
        {
            ServiceSelfIdentity current = Current;
            return (current.SignerThumbprint, current.VerificationFailed);
        }

        BinarySignatureState state = AuthenticodeVerifier.GetBinarySignatureState(
            serviceImagePath,
            out string? thumbprint);
        return state switch
        {
            BinarySignatureState.VerifiedSigned => (thumbprint, false),
            BinarySignatureState.VerificationError => (null, true),
            _ => (null, false),
        };
    }

    public static BinarySignatureState GetBinarySignatureStateCachedForSelf(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return BinarySignatureState.ConfirmedUnsigned;
        }

        if (IsCurrentProcessImagePath(executablePath))
        {
            return Current.SignatureState;
        }

        return AuthenticodeVerifier.GetBinarySignatureState(executablePath);
    }

    public static string? TryResolveTrustedAppExecutable(
        string? serviceImagePath,
        string? serviceSignerThumbprint,
        IReadOnlySet<string> allowedExecutables)
    {
        if (string.IsNullOrWhiteSpace(serviceImagePath))
        {
            return null;
        }

        string fullServicePath;
        try
        {
            fullServicePath = Path.GetFullPath(serviceImagePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }

        string? serviceDir = Path.GetDirectoryName(fullServicePath);
        if (string.IsNullOrEmpty(serviceDir))
        {
            return null;
        }

        string siblingAppPath = Path.Combine(serviceDir, AppExecutableName);
        if (!string.IsNullOrEmpty(serviceSignerThumbprint))
        {
            if (!File.Exists(siblingAppPath))
            {
                return null;
            }

            (bool allowed, _) = AuthenticodeVerifier.EvaluateClientAccess(
                siblingAppPath,
                fullServicePath,
                serviceSignerThumbprint,
                allowedExecutables,
                selfSignatureVerificationFailed: false);
            return allowed ? siblingAppPath : null;
        }

        // Unsigned local development build: prefer exact sibling, then exact matching
        // src\Sandvisor.App\bin\<relSubpath>\Sandvisor.App.exe (never cross-launch Debug from Release).
        if (File.Exists(siblingAppPath))
        {
            return siblingAppPath;
        }

        if (TryExtractDevBuildLayout(serviceDir, "Sandvisor.Service", out string repoRoot, out string relativeSubpath)
            && !string.IsNullOrWhiteSpace(relativeSubpath))
        {
            string devAppCandidate = Path.Combine(
                repoRoot,
                "src",
                "Sandvisor.App",
                "bin",
                relativeSubpath,
                AppExecutableName);
            if (File.Exists(devAppCandidate))
            {
                return Path.GetFullPath(devAppCandidate);
            }
        }

        return null;
    }

    public static bool TryExtractDevBuildRepoRoot(
        string directoryPath,
        string projectFolderName,
        out string repoRoot) =>
        TryExtractDevBuildLayout(directoryPath, projectFolderName, out repoRoot, out _);

    private static bool TryExtractDevBuildLayout(
        string directoryPath,
        string projectFolderName,
        out string repoRoot,
        out string relativeSubpath)
    {
        string normalized = Path.GetFullPath(directoryPath).TrimEnd('\\', '/');
        string marker = $@"\src\{projectFolderName}\bin\";
        int index = normalized.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (index <= 0)
        {
            repoRoot = string.Empty;
            relativeSubpath = string.Empty;
            return false;
        }

        repoRoot = normalized[..index];
        relativeSubpath = normalized[(index + marker.Length)..];
        return true;
    }

    private static bool IsCurrentProcessImagePath(string candidatePath)
    {
        string? processPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return false;
        }

        try
        {
            return string.Equals(
                Path.GetFullPath(candidatePath),
                Path.GetFullPath(processPath),
                StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static ServiceSelfIdentity ProbeCurrentProcess()
    {
        string? processPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return new ServiceSelfIdentity(null, BinarySignatureState.ConfirmedUnsigned, null);
        }

        BinarySignatureState state = AuthenticodeVerifier.GetBinarySignatureState(
            processPath,
            out string? thumbprint);
        return new ServiceSelfIdentity(
            processPath,
            state,
            state == BinarySignatureState.VerifiedSigned ? thumbprint : null);
    }
}
