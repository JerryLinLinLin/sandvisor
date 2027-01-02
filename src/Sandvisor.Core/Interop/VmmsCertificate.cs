using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

namespace Sandvisor.Core.Interop;

public sealed record VmmsCertificateResult(
    string Thumbprint,
    string Subject,
    DateTimeOffset NotAfterUtc,
    bool WasCreated,
    bool KeyAccessGranted);

public static class VmmsCertificate
{
    public const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    public const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    public const string VirtualMachinesGroupSid = "S-1-5-83-0";
    public const string CertificateFriendlyName = "Microsoft Virtual Machine Management Service";

    private const int RsaKeySizeBits = 2048;
    private const int DefaultValidityYears = 10;
    private const int ComputerNameBufferLength = 512;
    private static readonly TimeSpan s_defaultMinimumRemainingValidity = TimeSpan.FromDays(30);

    public static VmmsCertificateResult? FindExistingCertificate(
        string? machineName = null,
        TimeSpan? minimumRemainingValidity = null)
    {
        string targetMachineName = ResolveMachineName(machineName);
        TimeSpan minValidity = minimumRemainingValidity ?? s_defaultMinimumRemainingValidity;

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);

        X509Certificate2Collection certificates = store.Certificates;
        DateTimeOffset utcNow = DateTimeOffset.UtcNow;

        try
        {
            foreach (X509Certificate2 certificate in certificates)
            {
                if (IsValidVmmsCertificate(certificate, targetMachineName, utcNow, minValidity))
                {
                    return new VmmsCertificateResult(
                        certificate.Thumbprint,
                        certificate.Subject,
                        new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero),
                        WasCreated: false,
                        KeyAccessGranted: false);
                }
            }

            return null;
        }
        finally
        {
            DisposeCertificateCollection(certificates);
        }
    }

    public static VmmsCertificateResult EnsureCertificateExists(
        string? machineName = null,
        TimeSpan? minimumRemainingValidity = null)
    {
        string targetMachineName = ResolveMachineName(machineName);
        TimeSpan minValidity = minimumRemainingValidity ?? s_defaultMinimumRemainingValidity;

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);

        X509Certificate2Collection certificates = store.Certificates;
        DateTimeOffset utcNow = DateTimeOffset.UtcNow;

        try
        {
            foreach (X509Certificate2 existingCertificate in certificates)
            {
                if (IsValidVmmsCertificate(existingCertificate, targetMachineName, utcNow, minValidity))
                {
                    bool granted = TryGrantVirtualMachinesKeyReadAccess(existingCertificate);
                    return new VmmsCertificateResult(
                        existingCertificate.Thumbprint,
                        existingCertificate.Subject,
                        new DateTimeOffset(existingCertificate.NotAfter.ToUniversalTime(), TimeSpan.Zero),
                        WasCreated: false,
                        KeyAccessGranted: granted);
                }
            }
        }
        finally
        {
            DisposeCertificateCollection(certificates);
        }

        using X509Certificate2 createdCertificate = CreatePersistedMachineCertificate(targetMachineName, utcNow);
        store.Add(createdCertificate);
        bool keyAccessGranted = TryGrantVirtualMachinesKeyReadAccess(createdCertificate);

        return new VmmsCertificateResult(
            createdCertificate.Thumbprint,
            createdCertificate.Subject,
            new DateTimeOffset(createdCertificate.NotAfter.ToUniversalTime(), TimeSpan.Zero),
            WasCreated: true,
            KeyAccessGranted: keyAccessGranted);
    }

    private static string ResolveMachineName(string? machineName)
    {
        return string.IsNullOrWhiteSpace(machineName)
            ? GetFullComputerName()
            : machineName.Trim();
    }

    /// <summary>
    /// Gets the name that Windows compares with the certificate when it starts a virtual machine.
    /// <see cref="Environment.MachineName"/> does not work here: it is cut to 15 bytes and has no DNS suffix.
    /// </summary>
    internal static unsafe string GetFullComputerName()
    {
        char* buffer = stackalloc char[ComputerNameBufferLength];
        uint length = ComputerNameBufferLength;
        if (!Kernel32.GetComputerNameExW(Kernel32.ComputerNameDnsFullyQualified, buffer, ref length))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        return new string(buffer, 0, (int)length);
    }

    internal static bool IsValidVmmsCertificate(
        X509Certificate2 certificate,
        string targetMachineName,
        DateTimeOffset utcNow,
        TimeSpan minimumRemainingValidity)
    {
        if (!certificate.HasPrivateKey)
        {
            return false;
        }

        // Virtual machines get read access to the private key of the certificate that is used, so never pick one
        // that Sandvisor did not create, such as a certificate that a company issued for this computer.
        if (!string.Equals(certificate.FriendlyName, CertificateFriendlyName, StringComparison.Ordinal))
        {
            return false;
        }

        DateTimeOffset notBeforeUtc = new(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        DateTimeOffset notAfterUtc = new(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);

        if (notBeforeUtc > utcNow || notAfterUtc < utcNow + minimumRemainingValidity)
        {
            return false;
        }

        // Windows skips the certificate when this name differs from the name of the computer.
        string certificateName = certificate.GetNameInfo(X509NameType.DnsName, forIssuer: false);
        if (!string.Equals(certificateName, targetMachineName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return HasRequiredEnhancedKeyUsages(certificate);
    }

    private static bool HasRequiredEnhancedKeyUsages(X509Certificate2 certificate)
    {
        bool hasServerAuth = false;
        bool hasClientAuth = false;

        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension is not X509EnhancedKeyUsageExtension ekuExtension)
            {
                continue;
            }

            foreach (Oid oid in ekuExtension.EnhancedKeyUsages)
            {
                if (string.Equals(oid.Value, ServerAuthOid, StringComparison.Ordinal))
                {
                    hasServerAuth = true;
                }
                else if (string.Equals(oid.Value, ClientAuthOid, StringComparison.Ordinal))
                {
                    hasClientAuth = true;
                }
            }
        }

        return hasServerAuth && hasClientAuth;
    }

    /// <summary>
    /// Creates the certificate in memory only. It has no subject alternative name on purpose: Windows would read the
    /// computer name from there, and a name with characters such as Chinese ones is stored there in encoded form.
    /// </summary>
    internal static X509Certificate2 CreateSelfSignedCertificate(
        string machineName,
        DateTimeOffset utcNow)
    {
        using RSA rsa = RSA.Create(RsaKeySizeBits);

        var subjectName = new X500DistinguishedName($"CN={machineName}");
        var request = new CertificateRequest(
            subjectName,
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority: false,
                hasPathLengthConstraint: false,
                pathLengthConstraint: 0,
                critical: false));

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
                critical: false));

        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(
                new OidCollection
                {
                    new(ServerAuthOid),
                    new(ClientAuthOid),
                },
                critical: false));

        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        DateTimeOffset notBefore = utcNow.AddDays(-1);
        DateTimeOffset notAfter = utcNow.AddYears(DefaultValidityYears);

        return request.CreateSelfSigned(notBefore, notAfter);
    }

    private static X509Certificate2 CreatePersistedMachineCertificate(
        string machineName,
        DateTimeOffset utcNow)
    {
        using X509Certificate2 ephemeralCertificate = CreateSelfSignedCertificate(machineName, utcNow);

        Span<byte> passwordEntropy = stackalloc byte[24];
        RandomNumberGenerator.Fill(passwordEntropy);
        string transientPassword = Convert.ToBase64String(passwordEntropy);

        byte[] pfxBytes = ephemeralCertificate.ExportPkcs12(
            Pkcs12ExportPbeParameters.Pbes2Aes256Sha256,
            transientPassword);

        try
        {
            X509Certificate2 persistedCertificate = X509CertificateLoader.LoadPkcs12(
                pfxBytes,
                transientPassword,
                X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);

            persistedCertificate.FriendlyName = CertificateFriendlyName;
            return persistedCertificate;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pfxBytes);
        }
    }

    private static bool TryGrantVirtualMachinesKeyReadAccess(X509Certificate2 certificate)
    {
        try
        {
            string? keyFilePath = ResolveMachineKeyFilePath(certificate);
            if (string.IsNullOrEmpty(keyFilePath) || !File.Exists(keyFilePath))
            {
                return false;
            }

            var virtualMachinesSid = new SecurityIdentifier(VirtualMachinesGroupSid);
            var keyFile = new FileInfo(keyFilePath);
            FileSecurity fileSecurity = keyFile.GetAccessControl();
            fileSecurity.AddAccessRule(
                new FileSystemAccessRule(
                    virtualMachinesSid,
                    FileSystemRights.Read,
                    AccessControlType.Allow));
            keyFile.SetAccessControl(fileSecurity);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (IdentityNotMappedException)
        {
            return false;
        }
    }

    private static void DisposeCertificateCollection(X509Certificate2Collection certificates)
    {
        foreach (X509Certificate2 certificate in certificates)
        {
            certificate.Dispose();
        }
    }

    private static string? ResolveMachineKeyFilePath(X509Certificate2 certificate)
    {
        using RSA? rsa = certificate.GetRSAPrivateKey();
        if (rsa is null)
        {
            return null;
        }

        string commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(commonAppData))
        {
            return null;
        }

        if (rsa is RSACng rsaCng)
        {
            string? uniqueName = rsaCng.Key.UniqueName;
            if (string.IsNullOrWhiteSpace(uniqueName))
            {
                return null;
            }

            string cngKeyPath = Path.Combine(commonAppData, "Microsoft", "Crypto", "Keys", uniqueName);
            if (File.Exists(cngKeyPath))
            {
                return cngKeyPath;
            }

            string capiKeyPath = Path.Combine(commonAppData, "Microsoft", "Crypto", "RSA", "MachineKeys", uniqueName);
            return File.Exists(capiKeyPath) ? capiKeyPath : null;
        }

        if (rsa is RSACryptoServiceProvider rsaCsp)
        {
            string? containerName = rsaCsp.CspKeyContainerInfo.UniqueKeyContainerName;
            if (string.IsNullOrWhiteSpace(containerName))
            {
                return null;
            }

            string capiKeyPath = Path.Combine(commonAppData, "Microsoft", "Crypto", "RSA", "MachineKeys", containerName);
            return File.Exists(capiKeyPath) ? capiKeyPath : null;
        }

        return null;
    }
}
