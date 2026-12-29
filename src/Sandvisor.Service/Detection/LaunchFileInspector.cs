using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;

namespace Sandvisor.Service.Detection;

/// <summary>Uses only the pinned source handle and hash computed during the existing copy.
/// A setup-like name is an unverified hint. The caller never inherits a publisher exemption.</summary>
internal static class LaunchFileInspector
{
    public static LaunchFileEvidence? Inspect(SafeFileHandle file, string path, long length, string sha256)
    {
        try
        {
            const int HeaderSize = 64;
            Span<byte> header = stackalloc byte[HeaderSize];
            if (length <= 0 || RandomAccess.GetLength(file) != length)
            {
                return null;
            }

            Span<byte> dos = header[..(int)Math.Min(length, HeaderSize)];
            if (RandomAccess.Read(file, dos, 0) != dos.Length)
            {
                return null;
            }

            LaunchSuffixHint suffix = LaunchHeaderInspection.SuffixFor(path);
            if (!dos.StartsWith("MZ"u8))
            {
                LaunchStaticEvidence metadata = LaunchHeaderInspection.Identify(suffix, dos);
                if (metadata.Header == LaunchHeaderKind.Unknown && suffix == LaunchSuffixHint.Unknown)
                {
                    return null;
                }

                bool script = metadata.Header == LaunchHeaderKind.TextPrefix;
                if (script && suffix == LaunchSuffixHint.PowerShell)
                {
                    metadata = InspectPowerShell(file, length, metadata);
                }

                return new LaunchFileEvidence(script ? LaunchImageKind.ScriptNameHint : LaunchImageKind.Unknown,
                    LaunchSignature.Unknown, length, sha256, false, StaticEvidence: metadata);
            }

            if (dos.Length < HeaderSize)
            {
                return DosOnly(LaunchInspectionStatus.Incomplete);
            }

            uint offset = BinaryPrimitives.ReadUInt32LittleEndian(dos[60..]);
            Span<byte> coff = stackalloc byte[24];
            if (offset < dos.Length || offset > length - coff.Length
                || RandomAccess.Read(file, coff, offset) != coff.Length || !coff.StartsWith("PE\0\0"u8))
            {
                return DosOnly(LaunchInspectionStatus.Unsupported);
            }

            LaunchImageKind kind = BinaryPrimitives.ReadUInt16LittleEndian(coff[4..]) switch
            {
                0x014c => LaunchImageKind.PeX86,
                0x8664 => LaunchImageKind.PeX64,
                0xaa64 => LaunchImageKind.PeArm64,
                _ => LaunchImageKind.PeOther,
            };

            LaunchSignature signature = LaunchSignature.Unknown;
            if (OperatingSystem.IsWindows() && length <= 256L * 1024 * 1024)
            {
                signature = AuthenticodeVerifier.InspectOfflineSignature(file, path) switch
                {
                    BinarySignatureState.VerifiedSigned => LaunchSignature.VerifiedOffline,
                    BinarySignatureState.ConfirmedUnsigned => LaunchSignature.ConfirmedUnsigned,
                    _ => LaunchSignature.Unverified,
                };
            }

            string leaf = Path.GetFileNameWithoutExtension(path);
            bool hint = leaf.Contains("setup", StringComparison.OrdinalIgnoreCase)
                || leaf.Contains("install", StringComparison.OrdinalIgnoreCase);
            LaunchStaticEvidence layout = LaunchPeInspection.Inspect(file, length, offset, coff, suffix);
            return new LaunchFileEvidence(kind, signature, length, sha256, hint, StaticEvidence: layout);

            LaunchFileEvidence DosOnly(LaunchInspectionStatus status) =>
                new(LaunchImageKind.Unknown, LaunchSignature.Unknown, length, sha256, false,
                    StaticEvidence: new(suffix, LaunchHeaderKind.Dos, status));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException
            or ArgumentException or NotSupportedException or InvalidOperationException)
        {
            return null;
        }
    }

    private static LaunchStaticEvidence InspectPowerShell(
        SafeFileHandle file, long length, LaunchStaticEvidence metadata)
    {
        if (length > ScriptArtifact.MaxBytes)
        {
            return metadata with { Status = LaunchInspectionStatus.LimitExceeded };
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent((int)length);
        try
        {
            Span<byte> content = buffer.AsSpan(0, (int)length);
            if (RandomAccess.Read(file, content, 0) != content.Length)
            {
                return metadata with { Status = LaunchInspectionStatus.Unavailable };
            }

            ScriptArtifact.ContentStatus status = ScriptArtifact.InspectTerms(content, out ScriptArtifact.Capabilities terms);
            if (status != ScriptArtifact.ContentStatus.Lexical)
            {
                return metadata with
                {
                    Status = status switch
                    {
                        ScriptArtifact.ContentStatus.Limit => LaunchInspectionStatus.LimitExceeded,
                        ScriptArtifact.ContentStatus.Incomplete => LaunchInspectionStatus.Incomplete,
                        _ => LaunchInspectionStatus.Unsupported,
                    },
                };
            }

            return metadata with
            {
                Status = LaunchInspectionStatus.Lexical,
                Script = new(
                    terms.HasFlag(ScriptArtifact.Capabilities.Read),
                    terms.HasFlag(ScriptArtifact.Capabilities.Write),
                    terms.HasFlag(ScriptArtifact.Capabilities.Network),
                    terms.HasFlag(ScriptArtifact.Capabilities.Process),
                    terms.HasFlag(ScriptArtifact.Capabilities.Archive)),
            };
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }
}
