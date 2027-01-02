using System.Buffers.Binary;
using System.Diagnostics;
using System.Formats.Asn1;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class AuthenticodeAndSignatureTrustIntegrationTests : IAsyncDisposable
{
    private const string SpcIndirectDataContentOid = "1.3.6.1.4.1.311.2.1.4";
    private const string SpcPeImageDataObjId = "1.3.6.1.4.1.311.2.1.15";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";
    private const string CodeSigningEkuOid = "1.3.6.1.5.5.7.3.3";

    private readonly string _tempRoot;

    public AuthenticodeAndSignatureTrustIntegrationTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorAuthTrustTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public ValueTask DisposeAsync()
    {
        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (Exception)
        {
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public void RealSignedWindowsBinaryVerifiesCleanlyWithParityAuthentihashAndZeroPaddingAnomaly()
    {
        string signedBinary = ResolveRealEmbeddedSignedWindowsBinary();

        PeStaticInspectionResult staticResult = PeTestHelper.InspectFile(signedBinary);
        Assert.True(staticResult.IsPe);
        Assert.True(staticResult.HasEmbeddedSignature);
        Assert.False(staticResult.IsUnsigned);
        Assert.False(staticResult.HasCertPaddingAnomaly);
        Assert.False(staticResult.HasUnverifiedTrailingOverlay);
        Assert.False(staticResult.HasMalformedEmbeddedCertTable);
        Assert.False(string.IsNullOrWhiteSpace(staticResult.AuthentihashSha256Hex));
        Assert.Equal(64, staticResult.AuthentihashSha256Hex!.Length);
        Assert.NotNull(staticResult.EmbeddedPkcs7Der);
        Assert.True(staticResult.EmbeddedPkcs7Der!.Length > 128);

        // Verify exact bit-for-bit Authentihash parity with Windows wintrust.dll!CryptCATAdminCalcHashFromFileHandle2.
        string? windowsAuthentihash = AuthenticodeVerifier.TryComputeAuthenticodeSha256Hex(signedBinary);
        Assert.False(string.IsNullOrWhiteSpace(windowsAuthentihash));
        Assert.Equal(windowsAuthentihash, staticResult.AuthentihashSha256Hex, StringComparer.OrdinalIgnoreCase);

        var verifier = new HostAuthenticodeVerifier();
        HostAuthenticodeVerificationResult verified = verifier.VerifyStaticInspection(staticResult);

        Assert.True(verified.SignatureValid, $"Expected valid Windows binary '{signedBinary}', anomalies={verified.Anomalies}");
        Assert.True(
            verified.TrustTier is ImageSignatureTrustTier.MicrosoftOs or ImageSignatureTrustTier.MicrosoftApp,
            $"Unexpected TrustTier={verified.TrustTier} for '{signedBinary}'.");
        Assert.Equal(HostAuthenticodeAnomalies.None, verified.Anomalies);
        Assert.False(string.IsNullOrWhiteSpace(verified.VerifiedPublisherOrg));
        Assert.Contains("Microsoft", verified.VerifiedPublisherOrg, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, verifier.CachedL2EntryCount);

        // Second lookup with deduplicated null DER MUST still hit the L2 cache cleanly!
        var dedupedEvent = new GuestProcessImageSignatureEvent(
            ProcessId: 4000,
            ProcessStartKey: 123456ul,
            ImagePath: signedBinary,
            FileSizeBytes: staticResult.FileSizeBytes,
            TimeDateStamp: staticResult.HeaderIdentity.TimeDateStamp,
            SizeOfImage: staticResult.HeaderIdentity.SizeOfImage,
            CheckSum: staticResult.HeaderIdentity.CheckSum,
            LiveHeaderState: GuestImageHeaderMatchState.LiveHeaderMatched,
            StaticFlags: staticResult.Flags,
            Marker: staticResult.VersionProfile.Marker,
            AuthentihashSha256Hex: staticResult.AuthentihashSha256Hex,
            CertBlobSha256Hex: staticResult.CertBlobSha256Hex,
            EmbeddedPkcs7Der: null,
            CompanyName: staticResult.VersionProfile.CompanyName,
            ProductName: staticResult.VersionProfile.ProductName,
            OriginalFileName: staticResult.VersionProfile.OriginalFileName,
            ObservedAtUtc: DateTimeOffset.UtcNow);
        HostAuthenticodeVerificationResult cachedVerified = verifier.VerifyGuestEvent(dedupedEvent);
        Assert.True(cachedVerified.SignatureValid);
        Assert.Equal(verified.TrustTier, cachedVerified.TrustTier);
        Assert.Equal(HostAuthenticodeAnomalies.None, cachedVerified.Anomalies);

        // Zero false-positive T1553.002 anomaly descriptors on valid Win11 OS binaries!
        IReadOnlyList<SignatureAnomalyDescriptor> anomalies = ProcessTrustTable.SynthesizeSignatureAnomalyDescriptors(
            processId: 4000,
            processStartKey: 123456ul,
            imagePath: signedBinary,
            verification: verified,
            liveHeaderState: GuestImageHeaderMatchState.LiveHeaderMatched);
        Assert.Empty(anomalies);
    }

    [Fact]
    public void UnsignedLargePeHits4KbStep0FastPathWithZeroBytesHashed()
    {
        // Build a 4 MiB unsigned PE32+ image (representing large unsigned binaries like Argus/Magpie).
        byte[] unsignedLargePe = BuildMinimalPe32PlusImage(textPayloadBytes: 4 * 1024 * 1024);
        using var inner = new MemoryStream(unsignedLargePe, writable: false);
        using var countingStream = new CountingReadStream(inner);

        long sandboxBudget = PeStaticInspector.DefaultSandboxHashBudgetBytes;
        PeStaticInspectionResult inspected = PeStaticInspector.InspectStream(
            countingStream,
            ref sandboxBudget,
            cancellationToken: TestContext.Current.CancellationToken);

        Assert.True(inspected.IsPe);
        Assert.True(inspected.IsUnsigned);
        Assert.False(inspected.HasEmbeddedSignature);
        Assert.Equal(0L, inspected.BytesHashed);
        Assert.Null(inspected.AuthentihashSha256Hex);
        Assert.Null(inspected.EmbeddedPkcs7Der);
        Assert.Equal(PeStaticInspector.DefaultSandboxHashBudgetBytes, sandboxBudget);
        Assert.True(
            countingStream.TotalBytesRead <= PeStaticInspector.FastPathHeaderReadBytes,
            $"Step 0 fast path read {countingStream.TotalBytesRead} bytes (> 4096).");

        var verifier = new HostAuthenticodeVerifier();
        HostAuthenticodeVerificationResult verified = verifier.VerifyStaticInspection(inspected);
        Assert.Equal(ImageSignatureTrustTier.Unsigned, verified.TrustTier);
        Assert.False(verified.SignatureValid);
        Assert.Null(verified.VerifiedPublisherOrg);
        Assert.Equal(HostAuthenticodeAnomalies.None, verified.Anomalies);
    }

    [Fact]
    public void SyntheticSignedPeValidatesUntrustedRootTamperRevokedPaddingOmahaAndTrailingOverlay()
    {
        byte[] basePe = BuildMinimalPe32PlusImage(textPayloadBytes: 4096);

        // 1. Self-signed certificate -> UntrustedRoot against production Host trust store (NEVER trusted!).
        using RSA selfKey = RSA.Create(2048);
        using X509Certificate2 selfCert = CreateSelfSignedCodeSigningCert(selfKey, "CN=SelfSigned Test, O=Untrusted Org");
        byte[] selfSignedPe = EmbedAuthenticodeSignature(basePe, selfCert, selfKey);

        PeStaticInspectionResult selfInspected = InspectBytes(selfSignedPe);
        Assert.True(selfInspected.IsPe);
        Assert.True(selfInspected.HasEmbeddedSignature);
        Assert.False(selfInspected.HasCertPaddingAnomaly);
        Assert.False(selfInspected.HasUnverifiedTrailingOverlay);

        var prodVerifier = new HostAuthenticodeVerifier();
        HostAuthenticodeVerificationResult selfResult = prodVerifier.VerifyStaticInspection(selfInspected);
        Assert.False(selfResult.SignatureValid);
        Assert.Equal(ImageSignatureTrustTier.UntrustedRoot, selfResult.TrustTier);
        Assert.Null(selfResult.VerifiedPublisherOrg);
        Assert.True(selfResult.Anomalies.HasFlag(HostAuthenticodeAnomalies.UntrustedChain));

        // 2. Ephemeral in-memory Root CA + leaf code-signing certs (zero host store mutation).
        using RSA rootKey = RSA.Create(2048);
        using X509Certificate2 rootCa = CreateTestRootCa(rootKey, "CN=Sandvisor Ephemeral Test Root CA");
        using RSA vendorKey = RSA.Create(2048);
        using X509Certificate2 vendorCert = CreateIssuedCodeSigningCert(
            vendorKey,
            "CN=Contoso Signing, O=Contoso Corp",
            rootCa,
            rootKey);

        byte[] vendorSignedPe = EmbedAuthenticodeSignature(basePe, vendorCert, vendorKey, extraCerts: [rootCa]);
        var testCaVerifier = new HostAuthenticodeVerifier(
            disallowedThumbprintsOverride: static () => new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            testCustomTrustRootsDer: [rootCa.RawData]);

        PeStaticInspectionResult vendorInspected = InspectBytes(vendorSignedPe);
        HostAuthenticodeVerificationResult vendorVerified = testCaVerifier.VerifyStaticInspection(vendorInspected);
        Assert.True(vendorVerified.SignatureValid, $"Anomalies={vendorVerified.Anomalies}");
        Assert.Equal(ImageSignatureTrustTier.TrustedVendor, vendorVerified.TrustTier);
        Assert.Equal("Contoso Corp", vendorVerified.VerifiedPublisherOrg);
        Assert.Equal(HostAuthenticodeAnomalies.None, vendorVerified.Anomalies);

        // 3. Revoked certificate check (via Host Disallowed store provider).
        string leafSha256 = vendorCert.GetCertHashString(HashAlgorithmName.SHA256);
        var revokedVerifier = new HostAuthenticodeVerifier(
            disallowedThumbprintsOverride: () => new HashSet<string>([leafSha256], StringComparer.OrdinalIgnoreCase),
            testCustomTrustRootsDer: [rootCa.RawData]);
        HostAuthenticodeVerificationResult revokedResult = revokedVerifier.VerifyStaticInspection(vendorInspected);
        Assert.False(revokedResult.SignatureValid);
        Assert.Equal(ImageSignatureTrustTier.Revoked, revokedResult.TrustTier);
        Assert.Null(revokedResult.VerifiedPublisherOrg);
        Assert.True(revokedResult.Anomalies.HasFlag(HostAuthenticodeAnomalies.RevokedCert));
        IReadOnlyList<SignatureAnomalyDescriptor> revokedAnomalies =
            ProcessTrustTable.SynthesizeSignatureAnomalyDescriptors(100, 1ul, @"C:\test.exe", revokedResult);
        Assert.Contains(revokedAnomalies, static a => a.AnomalyKind == HostAuthenticodeAnomalies.RevokedCert && a.AttckId == "T1553.002");

        // 4. Tampered Authentihash (1-byte flip in .text section after signing) -> SignatureHashMismatch.
        byte[] tamperedPe = (byte[])vendorSignedPe.Clone();
        tamperedPe[0x210] ^= 0xFF;
        PeStaticInspectionResult tamperedInspected = InspectBytes(tamperedPe);
        HostAuthenticodeVerificationResult tamperedResult = testCaVerifier.VerifyStaticInspection(tamperedInspected);
        Assert.False(tamperedResult.SignatureValid);
        Assert.Equal(ImageSignatureTrustTier.Tampered, tamperedResult.TrustTier);
        Assert.Null(tamperedResult.VerifiedPublisherOrg);
        Assert.True(tamperedResult.Anomalies.HasFlag(HostAuthenticodeAnomalies.SignatureHashMismatch));
        IReadOnlyList<SignatureAnomalyDescriptor> tamperedAnomalies =
            ProcessTrustTable.SynthesizeSignatureAnomalyDescriptors(101, 2ul, @"C:\tampered.exe", tamperedResult);
        Assert.Contains(tamperedAnomalies, static a => a.AnomalyKind == HostAuthenticodeAnomalies.SignatureHashMismatch && a.AttckId == "T1553.002");

        // 5. CVE-2013-3900 padding tampering: EVEN 1 single non-zero byte after DER end -> CertPaddingAnomaly!
        byte[] singleBytePadPe = EmbedAuthenticodeSignature(
            basePe,
            vendorCert,
            vendorKey,
            extraCerts: [rootCa],
            intraEntryTrailingBytes: [0x41]);
        PeStaticInspectionResult singleBytePadInspected = InspectBytes(singleBytePadPe);
        Assert.True(singleBytePadInspected.HasCertPaddingAnomaly);
        Assert.False(singleBytePadInspected.HasValidOmahaTag);
        HostAuthenticodeVerificationResult singleBytePadVerified = testCaVerifier.VerifyStaticInspection(singleBytePadInspected);
        Assert.False(singleBytePadVerified.SignatureValid);
        Assert.Equal(ImageSignatureTrustTier.Tampered, singleBytePadVerified.TrustTier);
        Assert.True(singleBytePadVerified.Anomalies.HasFlag(HostAuthenticodeAnomalies.CertPaddingAnomaly));

        // 6. Spoofed Gact2.0Omaha + trailing shellcode bytes -> CertPaddingAnomaly caught!
        byte[] validOmahaPayload = BuildOmahaTlv("appguid={8A69D345-D564-463C-AFF1-A69D9E530F96}&lang=en");
        byte[] spoofedOmahaWithShellcode = [.. validOmahaPayload, 0x90, 0x90, 0xCC, 0xCC];
        byte[] spoofedOmahaPe = EmbedAuthenticodeSignature(
            basePe,
            vendorCert,
            vendorKey,
            extraCerts: [rootCa],
            intraEntryTrailingBytes: spoofedOmahaWithShellcode);
        PeStaticInspectionResult spoofedInspected = InspectBytes(spoofedOmahaPe);
        Assert.True(spoofedInspected.HasCertPaddingAnomaly);
        Assert.False(spoofedInspected.HasValidOmahaTag);

        // 7. Strict Omaha TLV on NON-Google/Microsoft vendor cert -> NOT exempted on Host!
        byte[] vendorOmahaPe = EmbedAuthenticodeSignature(
            basePe,
            vendorCert,
            vendorKey,
            extraCerts: [rootCa],
            intraEntryTrailingBytes: validOmahaPayload);
        PeStaticInspectionResult vendorOmahaInspected = InspectBytes(vendorOmahaPe);
        Assert.True(vendorOmahaInspected.HasValidOmahaTag);
        Assert.False(vendorOmahaInspected.HasCertPaddingAnomaly);
        HostAuthenticodeVerificationResult vendorOmahaResult = testCaVerifier.VerifyStaticInspection(vendorOmahaInspected);
        Assert.False(vendorOmahaResult.OmahaTagExempted);
        Assert.False(vendorOmahaResult.SignatureValid);
        Assert.Equal(ImageSignatureTrustTier.Tampered, vendorOmahaResult.TrustTier);
        Assert.True(vendorOmahaResult.Anomalies.HasFlag(HostAuthenticodeAnomalies.CertPaddingAnomaly));

        // 8. Strict Omaha TLV on verified Google LLC cert -> cleanly exempted with ZERO anomalies!
        using RSA googleKey = RSA.Create(2048);
        using X509Certificate2 googleCert = CreateIssuedCodeSigningCert(
            googleKey,
            "CN=Google LLC, O=Google LLC",
            rootCa,
            rootKey);
        byte[] googleOmahaPe = EmbedAuthenticodeSignature(
            basePe,
            googleCert,
            googleKey,
            extraCerts: [rootCa],
            intraEntryTrailingBytes: validOmahaPayload);
        PeStaticInspectionResult googleOmahaInspected = InspectBytes(googleOmahaPe);
        Assert.True(googleOmahaInspected.HasValidOmahaTag);
        Assert.False(googleOmahaInspected.HasCertPaddingAnomaly);
        HostAuthenticodeVerificationResult googleOmahaResult = testCaVerifier.VerifyStaticInspection(googleOmahaInspected);
        Assert.True(googleOmahaResult.SignatureValid, $"Anomalies={googleOmahaResult.Anomalies}");
        Assert.True(googleOmahaResult.OmahaTagExempted);
        Assert.Equal(ImageSignatureTrustTier.TrustedVendor, googleOmahaResult.TrustTier);
        Assert.Equal("Google LLC", googleOmahaResult.VerifiedPublisherOrg);
        Assert.Equal(HostAuthenticodeAnomalies.None, googleOmahaResult.Anomalies);

        // 9. Unverified trailing overlay appended after CertTable EOF -> UnverifiedTrailingOverlay!
        byte[] overlayPe = [.. vendorSignedPe, 0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44];
        PeStaticInspectionResult overlayInspected = InspectBytes(overlayPe);
        Assert.True(overlayInspected.HasUnverifiedTrailingOverlay);
        HostAuthenticodeVerificationResult overlayResult = testCaVerifier.VerifyStaticInspection(overlayInspected);
        Assert.False(overlayResult.SignatureValid);
        Assert.Equal(ImageSignatureTrustTier.Tampered, overlayResult.TrustTier);
        Assert.True(overlayResult.Anomalies.HasFlag(HostAuthenticodeAnomalies.UnverifiedTrailingOverlay));

        // 10. Malformed DataDirectory[4] (out-of-bounds CertTable size) -> MalformedEmbeddedCertTable!
        byte[] malformedPe = (byte[])vendorSignedPe.Clone();
        BinaryPrimitives.WriteUInt32LittleEndian(malformedPe.AsSpan(0x80 + 24 + 144 + 4, 4), 0x7FFF_0000u);
        PeStaticInspectionResult malformedInspected = InspectBytes(malformedPe);
        Assert.True(malformedInspected.HasMalformedEmbeddedCertTable);
        HostAuthenticodeVerificationResult malformedResult = testCaVerifier.VerifyStaticInspection(malformedInspected);
        Assert.False(malformedResult.SignatureValid);
        Assert.Equal(ImageSignatureTrustTier.Tampered, malformedResult.TrustTier);
        Assert.True(malformedResult.Anomalies.HasFlag(HostAuthenticodeAnomalies.MalformedEmbeddedCertTable));

        // 11. VerifiedPublisherOrg sanitization strips control chars, newlines, and delimiters and caps at <= 64 chars.
        string? sanitizedOrg = HostAuthenticodeVerifier.SanitizeVerifiedPublisherText(
            "ACME\r\n|Corp; <script> \"Ltd\" " + new string('X', 80));
        Assert.NotNull(sanitizedOrg);
        Assert.True(sanitizedOrg!.Length <= HostAuthenticodeVerifier.MaxPublisherNameChars);
        Assert.DoesNotContain('\r', sanitizedOrg);
        Assert.DoesNotContain('\n', sanitizedOrg);
        Assert.DoesNotContain('|', sanitizedOrg);
        Assert.DoesNotContain(';', sanitizedOrg);
        Assert.DoesNotContain('<', sanitizedOrg);
    }

    [Fact]
    public async Task Sve2Tag7RoundtripsOver64KbCertBlobJsonIgnoresOldHostSkipsAndExcludesDyingGasp()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. > 64 KiB PKCS#7 blob (80 KiB) MUST roundtrip cleanly without hitting MaxStringUtf8Bytes (64 KiB).
        byte[] largeCertBlob = new byte[80 * 1024];
        RandomNumberGenerator.Fill(largeCertBlob);
        string certHash = Convert.ToHexStringLower(SHA256.HashData(largeCertBlob));
        string authHash = Convert.ToHexStringLower(SHA256.HashData("fake-pe-image"u8));
        DateTimeOffset observedUtc = new(2026, 12, 29, 22, 0, 0, TimeSpan.Zero);

        var sig1 = new GuestProcessImageSignatureEvent(
            ProcessId: 1234,
            ProcessStartKey: 0x0011223344556677ul,
            ImagePath: @"C:\Users\admin\Desktop\signed-installer.exe",
            FileSizeBytes: 2_048_000,
            TimeDateStamp: 0x67001122u,
            SizeOfImage: 0x00080000u,
            CheckSum: 0x00123456u,
            LiveHeaderState: GuestImageHeaderMatchState.LiveHeaderMatched,
            StaticFlags: PeStaticAnomalies.HasValidOmahaTag,
            Marker: PeInstallerRuntimeMarker.Wix,
            AuthentihashSha256Hex: authHash,
            CertBlobSha256Hex: certHash,
            EmbeddedPkcs7Der: largeCertBlob,
            CompanyName: "Example Corp",
            ProductName: "Example Installer",
            OriginalFileName: "setup.exe",
            ObservedAtUtc: observedUtc);

        // Second process sharing identical cert blob proves in-batch deduplication.
        GuestProcessImageSignatureEvent sig2 = sig1 with { ProcessId = 1235, ProcessStartKey = 0x0011223344556678ul };

        var batch = new GuestTelemetryBatch(
            LastSequence: 42,
            Processes: [],
            Files: [],
            Registry: [],
            Network: [],
            ProcessImageSignatures: [sig1, sig2]);

        // 2. [JsonIgnore] guarantees legacy JSON polling NEVER serializes ProcessImageSignatures.
        string json = JsonSerializer.Serialize(batch, SandvisorIpcJsonContext.Default.GuestTelemetryBatch);
        Assert.DoesNotContain("processImageSignatures", json, StringComparison.OrdinalIgnoreCase);

        // 3. SVE2 binary roundtrip preserves the 80 KiB PKCS#7 blob and all fields identically.
        var frame = new TelemetryStreamFrame(TelemetryStreamFrameKind.Batch, TelemetryStreamBatchFlags.None, Batch: batch);
        byte[] wirePayload = TelemetryStreamProtocol.EncodePayload(frame);
        TelemetryStreamFrame decoded = TelemetryStreamProtocol.DecodePayload(TelemetryStreamFrameKind.Batch, wirePayload);

        Assert.NotNull(decoded.Batch);
        Assert.NotNull(decoded.Batch!.ProcessImageSignatures);
        Assert.Equal(2, decoded.Batch.ProcessImageSignatures!.Count);
        Assert.Equal(largeCertBlob, decoded.Batch.ProcessImageSignatures[0].EmbeddedPkcs7Der);
        Assert.Equal(largeCertBlob, decoded.Batch.ProcessImageSignatures[1].EmbeddedPkcs7Der);
        Assert.Equal(GuestImageHeaderMatchState.LiveHeaderMatched, decoded.Batch.ProcessImageSignatures[0].LiveHeaderState);
        Assert.Equal(PeInstallerRuntimeMarker.Wix, decoded.Batch.ProcessImageSignatures[0].Marker);
        Assert.Equal("Example Corp", decoded.Batch.ProcessImageSignatures[0].CompanyName);

        // 4. Old-host forward-skip safety: changing sub-block kind 7 -> 250 (unknown) skips cleanly without throwing.
        byte[] smallUncompressedBatchPayload = BuildUncompressedUnknownSubBlockBatch(batch);
        TelemetryStreamFrame oldHostDecoded = TelemetryStreamProtocol.DecodePayload(
            TelemetryStreamFrameKind.Batch,
            smallUncompressedBatchPayload);
        Assert.NotNull(oldHostDecoded.Batch);
        Assert.Equal(42, oldHostDecoded.Batch!.LastSequence);
        Assert.Null(oldHostDecoded.Batch.ProcessImageSignatures);

        // 5. Guest DyingGasp exclusion (BOTH criticalOnly and !criticalOnly) + wakeup on normal flush.
        string tempUnsignedPePath = Path.Combine(_tempRoot, "worker-target.exe");
        await File.WriteAllBytesAsync(tempUnsignedPePath, BuildMinimalPe32PlusImage(2048), ct);

        using var collector = new KernelTelemetryCollector(enableEtwSession: false);
        collector.EnqueueImageSignatureInspectionForTesting(
            processId: 999_999_999, // Non-existent PID -> PostExitOrPplSkipped, never false ToctouMismatch.
            processStartKey: 777ul,
            imagePath: tempUnsignedPePath,
            startedAtUtc: DateTimeOffset.UtcNow);

        // Wait up to 3s for background BelowNormal worker to complete and wake stream.
        DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(3);
        while (!collector.HasPendingImageSignatures && DateTimeOffset.UtcNow < deadline)
        {
            await collector.WaitForStreamDataAsync(TimeSpan.FromMilliseconds(50), criticalOnly: false, ct);
        }

        Assert.True(collector.HasPendingImageSignatures);

        // Record a Critical signal so !criticalOnly batch is a DyingGasp frame -> Tag 7 MUST be excluded!
        collector.RecordSecuritySignal(
            new TelemetrySecuritySignal(
                Sequence: 0,
                TimestampUtc: DateTimeOffset.UtcNow,
                SignalCode: "TestCriticalDyingGasp",
                Category: "AgentTamper",
                Severity: TelemetrySignalSeverity.Critical,
                TrustLevel: TelemetryTrustLevel.GuestReported,
                Score: 100,
                Summary: "Critical test signal"),
            isUrgent: true);

        bool builtDyingGasp = collector.TryBuildStreamBatch(
            afterEventSequence: 0,
            afterSignalSequence: 0,
            afterProcessRevision: null,
            criticalOnly: false,
            agentInstanceId: "agent-1",
            maxEventsPerFrame: 256,
            out GuestTelemetryBatch? dyingBatch,
            out TelemetryStreamBatchFlags dyingFlags,
            out long nextSeq,
            out long nextSigSeq,
            out long? nextProcRev,
            out _);

        Assert.True(builtDyingGasp);
        Assert.NotNull(dyingBatch);
        Assert.True(dyingFlags.HasFlag(TelemetryStreamBatchFlags.DyingGasp));
        Assert.Null(dyingBatch!.ProcessImageSignatures);
        Assert.True(collector.HasPendingImageSignatures);

        // Next non-DyingGasp batch MUST flush the queued Tag 7 signature cleanly!
        bool builtNormal = collector.TryBuildStreamBatch(
            afterEventSequence: nextSeq,
            afterSignalSequence: nextSigSeq,
            afterProcessRevision: nextProcRev,
            criticalOnly: false,
            agentInstanceId: "agent-1",
            maxEventsPerFrame: 256,
            out GuestTelemetryBatch? normalBatch,
            out TelemetryStreamBatchFlags normalFlags,
            out _,
            out _,
            out _,
            out _);

        Assert.True(builtNormal);
        Assert.False(normalFlags.HasFlag(TelemetryStreamBatchFlags.DyingGasp));
        Assert.NotNull(normalBatch?.ProcessImageSignatures);
        Assert.Single(normalBatch!.ProcessImageSignatures!);
        Assert.Equal(GuestImageHeaderMatchState.PostExitOrPplSkipped, normalBatch.ProcessImageSignatures![0].LiveHeaderState);
        Assert.False(collector.HasPendingImageSignatures);

        // 6. Live 3-state anti-TOCTOU check against the current running process.
        string? currentExe = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(currentExe) && File.Exists(currentExe))
        {
            PeStaticInspectionResult selfDisk = PeTestHelper.InspectFile(currentExe);
            ulong selfStartKey = ApiHookInjector.TryQueryCurrentProcessStartKey();
            DateTimeOffset selfStartUtc = GuestSystemNative.TryGetProcessCreationTimeUtc(Environment.ProcessId)
                ?? DateTimeOffset.UtcNow;

            GuestImageHeaderMatchState matched = GuestImageSignatureWorker.CheckLiveProcessPeHeader(
                Environment.ProcessId,
                selfStartKey,
                selfStartUtc,
                selfDisk.HeaderIdentity);
            Assert.Equal(GuestImageHeaderMatchState.LiveHeaderMatched, matched);

            PeHeaderIdentity fakeDiskHeader = selfDisk.HeaderIdentity with
            {
                TimeDateStamp = selfDisk.HeaderIdentity.TimeDateStamp ^ 0x12345678u,
            };
            GuestImageHeaderMatchState mismatched = GuestImageSignatureWorker.CheckLiveProcessPeHeader(
                Environment.ProcessId,
                selfStartKey,
                selfStartUtc,
                fakeDiskHeader);
            Assert.Equal(GuestImageHeaderMatchState.ToctouMismatch, mismatched);

            // Wrong ProcessStartKey simulates PID reuse -> neutral PostExitOrPplSkipped, NEVER ToctouMismatch!
            if (selfStartKey != 0ul)
            {
                GuestImageHeaderMatchState pidReused = GuestImageSignatureWorker.CheckLiveProcessPeHeader(
                    Environment.ProcessId,
                    selfStartKey + 1ul,
                    selfStartUtc,
                    fakeDiskHeader);
                Assert.Equal(GuestImageHeaderMatchState.PostExitOrPplSkipped, pidReused);
            }
        }
    }

    [Fact]
    public async Task ProcessTrustTableEnforcesLolBinDenyListRedlinesWritableInvalidationPlan9PreVerifyAndMixedTrustLineage()
    {
        var table = new ProcessTrustTable();

        // 1. Verify all 37+ LOLBins are denied damping even with valid MicrosoftOs signature!
        string[] requiredLolBins =
        [
            "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "mshta.exe", "regsvr32.exe",
            "wscript.exe", "cscript.exe", "msiexec.exe", "certutil.exe", "msbuild.exe", "svchost.exe",
            "dllhost.exe", "wmic.exe", "schtasks.exe", "sc.exe", "net.exe", "net1.exe", "reg.exe",
            "bitsadmin.exe", "mavinject.exe", "sdbinst.exe", "esentutl.exe", "odbcconf.exe",
            "installutil.exe", "forfiles.exe", "cmstp.exe", "hh.exe", "pcalua.exe", "conhost.exe",
            "regasm.exe", "regsvcs.exe", "csc.exe", "vbc.exe", "powershell_ise.exe", "curl.exe", "tar.exe",
        ];
        Assert.True(TrustDampingPolicy.LolBinDenyList.Count >= 37);

        HostAuthenticodeVerificationResult msOsVerified = new(
            TrustTier: ImageSignatureTrustTier.MicrosoftOs,
            SignatureValid: true,
            HasValidTimestamp: true,
            TimestampUtc: DateTimeOffset.UtcNow,
            VerifiedPublisherOrg: "Microsoft Corporation",
            VerifiedSignerCommonName: "Microsoft Windows",
            LeafThumbprintSha256: "AA",
            RootThumbprintSha256: "BB",
            AuthentihashSha256Hex: new string('a', 64),
            CertBlobSha256Hex: new string('b', 64),
            DigestAlgorithmOid: Sha256Oid,
            OmahaTagExempted: false,
            Anomalies: HostAuthenticodeAnomalies.None);

        for (int i = 0; i < requiredLolBins.Length; i++)
        {
            string exe = requiredLolBins[i];
            Assert.True(TrustDampingPolicy.IsLolBin(exe), $"Expected '{exe}' in LOLBin deny-list.");

            int pid = 1000 + i;
            ulong startKey = 10_000ul + (ulong)i;
            string path = $@"C:\Windows\System32\{exe}";
            table.RecordProcessLineage(pid, startKey, 500, 1ul, path);
            _ = table.RecordGuestImageSignature(
                BuildSyntheticGuestSigEvent(pid, startKey, path, msOsVerified.AuthentihashSha256Hex),
                msOsVerified);

            TrustDampingDecision decision = table.EvaluateDamping(new TrustDampingContext(
                ProcessId: pid,
                ProcessStartKey: startKey,
                ImagePath: path,
                RuleId: "Generic.Installer.TempDrop",
                GroupKey: "InstallerTempDrop",
                Layer: AstaRuleLayer.Generic,
                Severity: TelemetrySignalSeverity.Medium));
            Assert.False(decision.IsDamped, $"LOLBin '{exe}' must NEVER receive damping!");
            Assert.Equal(1.0, decision.WeightMultiplier);
            Assert.Equal("LolBinDenied", decision.Reason);
        }

        // 1b. Renamed Microsoft LOLBin (VersionOriginalFileName == "powershell.exe") stays
        //     IsLolBin == true across subsequent process-revision RecordProcessLineage updates!
        const int RenamedPid = 1999;
        const ulong RenamedStartKey = 19_999ul;
        const string RenamedPath = @"C:\Users\admin\Desktop\innocent_copy.exe";
        HostAuthenticodeVerificationResult renamedMsLolBin = msOsVerified with
        {
            VersionOriginalFileName = "powershell.exe",
        };
        table.RecordProcessLineage(RenamedPid, RenamedStartKey, 500, 1ul, RenamedPath);
        _ = table.RecordGuestImageSignature(
            BuildSyntheticGuestSigEvent(RenamedPid, RenamedStartKey, RenamedPath, renamedMsLolBin.AuthentihashSha256Hex),
            renamedMsLolBin);
        // Simulate next process revision batch re-submitting the same process path:
        ProcessTrustSnapshot afterRevisionSnap = table.RecordProcessLineage(RenamedPid, RenamedStartKey, 500, 1ul, RenamedPath);
        Assert.True(afterRevisionSnap.IsLolBin);
        TrustDampingDecision renamedDecision = table.EvaluateDamping(new TrustDampingContext(
            ProcessId: RenamedPid,
            ProcessStartKey: RenamedStartKey,
            ImagePath: RenamedPath,
            RuleId: "Generic.Installer.TempDrop",
            GroupKey: "InstallerTempDrop",
            Layer: AstaRuleLayer.Generic,
            Severity: TelemetrySignalSeverity.Medium));
        Assert.False(renamedDecision.IsDamped);
        Assert.Equal("LolBinDenied", renamedDecision.Reason);

        // 2. NO unsigned-installer carve-out!
        HostAuthenticodeVerificationResult unsignedNsis = new(
            TrustTier: ImageSignatureTrustTier.Unsigned,
            SignatureValid: false,
            HasValidTimestamp: false,
            TimestampUtc: null,
            VerifiedPublisherOrg: null,
            VerifiedSignerCommonName: null,
            LeafThumbprintSha256: null,
            RootThumbprintSha256: null,
            AuthentihashSha256Hex: null,
            CertBlobSha256Hex: null,
            DigestAlgorithmOid: null,
            OmahaTagExempted: false,
            Anomalies: HostAuthenticodeAnomalies.None,
            Marker: PeInstallerRuntimeMarker.Nsis);
        table.RecordProcessLineage(2000, 20_000ul, 500, 1ul, @"C:\Users\admin\Desktop\unsigned-nsis.exe");
        _ = table.RecordGuestImageSignature(
            BuildSyntheticGuestSigEvent(2000, 20_000ul, @"C:\Users\admin\Desktop\unsigned-nsis.exe", null, PeStaticAnomalies.Unsigned),
            unsignedNsis);
        TrustDampingDecision unsignedDecision = table.EvaluateDamping(new TrustDampingContext(
            ProcessId: 2000,
            ProcessStartKey: 20_000ul,
            ImagePath: @"C:\Users\admin\Desktop\unsigned-nsis.exe",
            RuleId: "Generic.Installer.TempDrop",
            GroupKey: "InstallerTempDrop",
            Layer: AstaRuleLayer.Generic,
            Severity: TelemetrySignalSeverity.Low));
        Assert.False(unsignedDecision.IsDamped);
        Assert.Equal(1.0, unsignedDecision.WeightMultiplier);

        // 3. Verified TrustedVendor receives scoped damping on low-confidence installer noise,
        //    but ZERO damping on all 6 security redlines!
        HostAuthenticodeVerificationResult trustedVendor = msOsVerified with
        {
            TrustTier = ImageSignatureTrustTier.TrustedVendor,
            VerifiedPublisherOrg = "Example Vendor Inc",
            VerifiedSignerCommonName = "Example Vendor Inc",
        };
        const string VendorInstallerPath = @"C:\Users\admin\Desktop\vendor-setup.exe";
        table.SeedHostVerifiedLaunchFile(new PreVerifiedLaunchFileSignature(
            GuestPath: VendorInstallerPath,
            ExpectedSizeBytes: 512_000,
            ExpectedAuthentihashSha256Hex: trustedVendor.AuthentihashSha256Hex,
            IsWritableCopy: true,
            VerificationResult: trustedVendor,
            VerifiedAtUtc: DateTimeOffset.UtcNow));

        // Pre-Slice-0 inheritance before Tag 7 arrives:
        ProcessTrustSnapshot preSeededSnap = table.RecordProcessLineage(3000, 30_000ul, 500, 1ul, VendorInstallerPath);
        Assert.True(preSeededSnap.IsHostPreVerified);
        Assert.Equal(ImageSignatureTrustTier.TrustedVendor, preSeededSnap.TrustTier);

        TrustDampingDecision benignNoise = table.EvaluateDamping(new TrustDampingContext(
            ProcessId: 3000,
            ProcessStartKey: 30_000ul,
            ImagePath: VendorInstallerPath,
            RuleId: "Generic.Installer.TempDrop",
            GroupKey: "InstallerTempDrop",
            Layer: AstaRuleLayer.Generic,
            Severity: TelemetrySignalSeverity.Medium));
        Assert.True(benignNoise.IsDamped);
        Assert.Equal(TrustDampingPolicy.TrustedVendorMultiplier, benignNoise.WeightMultiplier);

        // Zero-damping redlines: credential theft, injection, defense evasion, ransomware, lateral movement, unbacked exec.
        TrustDampingContext[] redlines =
        [
            new(3000, 30_000ul, VendorInstallerPath, "Generic.Cred.Lsass", "CredentialTheft", AstaRuleLayer.Generic, TelemetrySignalSeverity.High, ["T1003.001"], [DetectionRadarAxes.Stealer]),
            new(3000, 30_000ul, VendorInstallerPath, "ApiHook.Inject.RemoteThread", "ProcessInjection", AstaRuleLayer.ApiHook, TelemetrySignalSeverity.High, ["T1055.001"], [DetectionRadarAxes.Loader]),
            new(3000, 30_000ul, VendorInstallerPath, "ApiHook.Evasion.EtwPatch", "DefenseEvasion", AstaRuleLayer.ApiHook, TelemetrySignalSeverity.High, ["T1562.006"]),
            new(3000, 30_000ul, VendorInstallerPath, "Generic.Impact.VssDelete", "RansomwareVss", AstaRuleLayer.Generic, TelemetrySignalSeverity.High, ["T1490"], [DetectionRadarAxes.Ransomware]),
            new(3000, 30_000ul, VendorInstallerPath, "Generic.Lateral.SmbExec", "LateralMovement", AstaRuleLayer.Generic, TelemetrySignalSeverity.High, ["T1021.002"], [DetectionRadarAxes.Worm]),
            new(3000, 30_000ul, VendorInstallerPath, "Generic.Installer.TempDrop", "InstallerTempDrop", AstaRuleLayer.Generic, TelemetrySignalSeverity.Low, IsUnbackedMemoryExecution: true),
        ];
        for (int i = 0; i < redlines.Length; i++)
        {
            TrustDampingDecision redDecision = table.EvaluateDamping(redlines[i]);
            Assert.False(redDecision.IsDamped, $"Redline #{i} ({redlines[i].RuleId}) must NEVER be damped.");
            Assert.Equal(1.0, redDecision.WeightMultiplier);
        }

        // 4. Writable path invalidation revokes pre-seeded host trust immediately on guest write/create/rename!
        Assert.True(table.InvalidateWritablePath(VendorInstallerPath, "file.write"));
        Assert.False(table.TryGetActivePreSeededLaunchFile(VendorInstallerPath, out _));
        TrustDampingDecision afterInvalidate = table.EvaluateDamping(new TrustDampingContext(
            3000,
            30_000ul,
            VendorInstallerPath,
            "Generic.Installer.TempDrop",
            "InstallerTempDrop",
            AstaRuleLayer.Generic,
            TelemetrySignalSeverity.Medium));
        Assert.False(afterInvalidate.IsDamped);
        Assert.Equal(1.0, afterInvalidate.WeightMultiplier);

        // 5. Real VirtualReadOnlyPlan9Server.AddOrAppendFile pre-inspects pinned SafeFileHandle without closing it!
        string signedBinary = ResolveRealEmbeddedSignedWindowsBinary();
        await using var plan9Server = VirtualReadOnlyPlan9Server.CreateForTcpLoopback(
            sessionKeyProvider: static () => new byte[32]);
        SafeFileHandle pinnedHandle = File.OpenHandle(signedBinary, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        long binLen = RandomAccess.GetLength(pinnedHandle);
        plan9Server.AddOrAppendFile(
            shareAccessName: "vfile-test",
            entryId: "vmap-1",
            virtualFileName: Path.GetFileName(signedBinary),
            hostPath: signedBinary,
            pinnedHandle: pinnedHandle,
            initialLength: binLen,
            creationTimeUtc: DateTime.UtcNow,
            lastWriteTimeUtc: DateTime.UtcNow,
            lastAccessTimeUtc: DateTime.UtcNow);

        Assert.True(plan9Server.TryGetPreInspection("vfile-test", "vmap-1", out PeStaticInspectionResult? plan9Inspected, out long plan9Len));
        Assert.NotNull(plan9Inspected);
        Assert.True(plan9Inspected!.IsPe);
        Assert.True(plan9Inspected.HasEmbeddedSignature);
        Assert.Equal(binLen, plan9Len);
        Assert.False(pinnedHandle.IsClosed);

        // Seed read-only Plan 9 entry -> InvalidateWritablePath leaves read-only mount intact,
        // while a conflicting Tag 7 Authentihash invalidates it and synthesizes Critical T1553.002!
        string roGuestPath = Path.Combine(@"C:\Shared\Mapped\ab12", Path.GetFileName(signedBinary));
        table.SeedHostVerifiedLaunchFile(new PreVerifiedLaunchFileSignature(
            GuestPath: roGuestPath,
            ExpectedSizeBytes: plan9Len,
            ExpectedAuthentihashSha256Hex: plan9Inspected.AuthentihashSha256Hex,
            IsWritableCopy: false,
            VerificationResult: msOsVerified with { AuthentihashSha256Hex = plan9Inspected.AuthentihashSha256Hex },
            VerifiedAtUtc: DateTimeOffset.UtcNow));
        Assert.False(table.InvalidateWritablePath(roGuestPath));
        Assert.True(table.TryGetActivePreSeededLaunchFile(roGuestPath, out _));

        IReadOnlyList<SignatureAnomalyDescriptor> conflictAnomalies = table.RecordGuestImageSignature(
            BuildSyntheticGuestSigEvent(4100, 41_000ul, roGuestPath, new string('f', 64)),
            msOsVerified with { AuthentihashSha256Hex = new string('f', 64) });
        Assert.False(table.TryGetActivePreSeededLaunchFile(roGuestPath, out _));
        Assert.Contains(conflictAnomalies, static a => a.AnomalyKind == HostAuthenticodeAnomalies.SignatureHashMismatch && a.AttckId == "T1553.002");

        // 6. MixedTrustLineage: signed parent spawns unsigned child in %TEMP% with suspicious behavior -> revokes parent damping!
        const int ParentPid = 5000;
        const ulong ParentStartKey = 50_000ul;
        const int ChildPid = 5001;
        const ulong ChildStartKey = 50_001ul;
        const string ParentPath = @"C:\Program Files\Example\SignedLauncher.exe";
        const string ChildPath = @"C:\Users\admin\AppData\Local\Temp\stage2_payload.exe";

        table.RecordProcessLineage(ParentPid, ParentStartKey, 500, 1ul, ParentPath);
        _ = table.RecordGuestImageSignature(
            BuildSyntheticGuestSigEvent(ParentPid, ParentStartKey, ParentPath, trustedVendor.AuthentihashSha256Hex),
            trustedVendor);

        // Parent is damped before child goes rogue.
        TrustDampingDecision parentBefore = table.EvaluateDamping(new TrustDampingContext(
            ParentPid,
            ParentStartKey,
            ParentPath,
            "Generic.Installer.TempDrop",
            "InstallerTempDrop",
            AstaRuleLayer.Generic,
            TelemetrySignalSeverity.Low));
        Assert.True(parentBefore.IsDamped);

        // Child spawns unsigned in %TEMP% and performs suspicious behavior.
        table.RecordProcessLineage(ChildPid, ChildStartKey, ParentPid, ParentStartKey, ChildPath);
        _ = table.RecordGuestImageSignature(
            BuildSyntheticGuestSigEvent(ChildPid, ChildStartKey, ChildPath, null, PeStaticAnomalies.Unsigned),
            unsignedNsis with { Marker = PeInstallerRuntimeMarker.None });

        bool triggeredMixedTrust = table.RecordSuspiciousBehavior(
            ChildPid,
            ChildStartKey,
            TelemetrySignalSeverity.Medium,
            ruleId: "Generic.Exec.SuspiciousChild");
        Assert.True(triggeredMixedTrust);

        ProcessTrustSnapshot? parentSnapAfter = table.TryGetProcessTrust(ParentPid, ParentStartKey);
        Assert.NotNull(parentSnapAfter);
        Assert.True(parentSnapAfter!.IsMixedTrustLineage);
        Assert.True(parentSnapAfter.DampingRevoked);

        TrustDampingDecision parentAfter = table.EvaluateDamping(new TrustDampingContext(
            ParentPid,
            ParentStartKey,
            ParentPath,
            "Generic.Installer.TempDrop",
            "InstallerTempDrop",
            AstaRuleLayer.Generic,
            TelemetrySignalSeverity.Low));
        Assert.False(parentAfter.IsDamped);
        Assert.Equal(1.0, parentAfter.WeightMultiplier);
        Assert.Equal("MixedTrustLineageRevoked", parentAfter.Reason);

        // 7. Verified %LOCALAPPDATA% browser gets scoped damping ONLY when verified Google/Microsoft/Brave!
        const string LocalChromePath = @"C:\Users\admin\AppData\Local\Google\Chrome\Application\chrome.exe";
        HostAuthenticodeVerificationResult verifiedGoogle = msOsVerified with
        {
            TrustTier = ImageSignatureTrustTier.TrustedVendor,
            VerifiedPublisherOrg = "Google LLC",
            VerifiedSignerCommonName = "Google LLC",
        };
        table.RecordProcessLineage(6000, 60_000ul, 500, 1ul, LocalChromePath);
        _ = table.RecordGuestImageSignature(
            BuildSyntheticGuestSigEvent(6000, 60_000ul, LocalChromePath, verifiedGoogle.AuthentihashSha256Hex),
            verifiedGoogle);
        TrustDampingDecision verifiedChromeDecision = table.EvaluateDamping(new TrustDampingContext(
            6000,
            60_000ul,
            LocalChromePath,
            "Generic.Browser.ProfileNoise",
            "BrowserNoise",
            AstaRuleLayer.Generic,
            TelemetrySignalSeverity.Low));
        Assert.True(verifiedChromeDecision.IsDamped);
        Assert.Equal(TrustDampingPolicy.VerifiedLocalAppDataBrowserMultiplier, verifiedChromeDecision.WeightMultiplier);
        Assert.Equal("VerifiedLocalAppDataBrowser", verifiedChromeDecision.Reason);

        table.RecordProcessLineage(6001, 60_001ul, 500, 1ul, LocalChromePath);
        _ = table.RecordGuestImageSignature(
            BuildSyntheticGuestSigEvent(6001, 60_001ul, LocalChromePath, null, PeStaticAnomalies.Unsigned),
            unsignedNsis with { Marker = PeInstallerRuntimeMarker.None });
        TrustDampingDecision unsignedChromeDecision = table.EvaluateDamping(new TrustDampingContext(
            6001,
            60_001ul,
            LocalChromePath,
            "Generic.Browser.ProfileNoise",
            "BrowserNoise",
            AstaRuleLayer.Generic,
            TelemetrySignalSeverity.Low));
        Assert.False(unsignedChromeDecision.IsDamped);
        Assert.Equal(1.0, unsignedChromeDecision.WeightMultiplier);

        // 8. ResetForNewBoot() clears per-boot tracked processes and writable pre-seeds while
        //    preserving immutable read-only Plan 9 mount pre-seeds for in-place reboot.
        table.SeedHostVerifiedLaunchFile(new PreVerifiedLaunchFileSignature(
            GuestPath: @"C:\Users\admin\Desktop\writable_boot1.exe",
            ExpectedSizeBytes: 1024,
            ExpectedAuthentihashSha256Hex: trustedVendor.AuthentihashSha256Hex,
            IsWritableCopy: true,
            VerificationResult: trustedVendor,
            VerifiedAtUtc: DateTimeOffset.UtcNow));
        table.SeedHostVerifiedLaunchFile(new PreVerifiedLaunchFileSignature(
            GuestPath: @"Z:\readonly_plan9_tool.exe",
            ExpectedSizeBytes: 1024,
            ExpectedAuthentihashSha256Hex: trustedVendor.AuthentihashSha256Hex,
            IsWritableCopy: false,
            VerificationResult: trustedVendor,
            VerifiedAtUtc: DateTimeOffset.UtcNow));

        table.ResetForNewBoot();
        Assert.Null(table.TryGetProcessTrust(6000, 60_000ul));
        Assert.False(table.TryGetActivePreSeededLaunchFile(@"C:\Users\admin\Desktop\writable_boot1.exe", out _));
        Assert.True(table.TryGetActivePreSeededLaunchFile(@"Z:\readonly_plan9_tool.exe", out _));
    }

    [Fact]
    public async Task LargeSignedMainProgramIsVerifiedWithoutRaisingModuleOrHostCopyLimits()
    {
        using var rootKey = RSA.Create(2048);
        using X509Certificate2 rootCa = CreateTestRootCa(rootKey, "CN=Large Program Test Root");
        using var leafKey = RSA.Create(2048);
        using X509Certificate2 leaf = CreateIssuedCodeSigningCert(
            leafKey,
            "CN=Large Program Vendor, O=Large Program Vendor",
            rootCa,
            rootKey);

        byte[] signedPe = EmbedAuthenticodeSignature(BuildMinimalPe32PlusImage(LargeProgramPayloadBytes), leaf, leafKey, [rootCa]);
        Assert.True(signedPe.Length > PeStaticInspector.MaxFileHashBytes);
        string signedPath = Path.Combine(_tempRoot, "large-app.exe");
        await File.WriteAllBytesAsync(signedPath, signedPe, TestContext.Current.CancellationToken);
        signedPe[signedPe.Length / 2] ^= 0xFF;
        string patchedPath = Path.Combine(_tempRoot, "large-app-patched.exe");
        await File.WriteAllBytesAsync(patchedPath, signedPe, TestContext.Current.CancellationToken);

        // Host pre-verification while copying a file in keeps its present 64 MiB limit.
        PeStaticInspectionResult hostCopyInspection = PeTestHelper.InspectFile(signedPath);
        Assert.True(hostCopyInspection.IsOversizedDigestSkipped);

        using var completed = new SemaphoreSlim(0);
        using var worker = new GuestImageSignatureWorker(
            () => completed.Release(),
            static (_, _, _, _) => GuestImageHeaderMatchState.LiveHeaderMatched);
        GuestProcessImageSignatureEvent signedEvent = await InspectWithWorkerAsync(worker, completed, 7000, 70_000ul, signedPath);
        GuestProcessImageSignatureEvent patchedEvent = await InspectWithWorkerAsync(worker, completed, 7001, 70_001ul, patchedPath);
        Assert.Equal(PeStaticInspector.DefaultSandboxHashBudgetBytes, worker.RemainingHashBudgetBytes);
        Assert.InRange(
            worker.RemainingLargeProgramHashBudgetBytes,
            PeStaticInspector.DefaultLargeProgramHashBudgetBytes - (2L * signedPe.Length),
            PeStaticInspector.DefaultLargeProgramHashBudgetBytes - (2L * PeStaticInspector.MaxFileHashBytes));

        // A module of the same size stays over the module cap.
        GuestProcessImageSignatureEvent moduleEvent = await InspectWithWorkerAsync(
            worker,
            completed,
            7000,
            70_000ul,
            signedPath,
            GuestImageKind.LoadedModule);
        Assert.NotEqual(PeStaticAnomalies.None, moduleEvent.StaticFlags & PeStaticAnomalies.OversizedDigestSkipped);
        Assert.Equal(GuestImageSignatureWorker.DefaultModuleHashBudgetBytes, worker.RemainingModuleHashBudgetBytes);

        // The host already holds an "oversized" launch record for the copied-in file. The complete verdict replaces it.
        var verifier = new HostAuthenticodeVerifier(testCustomTrustRootsDer: [rootCa.RawData]);
        var table = new ProcessTrustTable();
        table.SeedHostVerifiedLaunchFile(new PreVerifiedLaunchFileSignature(
            GuestPath: signedPath,
            ExpectedSizeBytes: new FileInfo(signedPath).Length,
            ExpectedAuthentihashSha256Hex: hostCopyInspection.AuthentihashSha256Hex,
            IsWritableCopy: true,
            VerificationResult: verifier.VerifyStaticInspection(hostCopyInspection),
            VerifiedAtUtc: DateTimeOffset.UtcNow));
        ProcessTrustSnapshot beforeVerdict = table.RecordProcessLineage(7000, 70_000ul, 0, 0ul, signedPath);
        Assert.Equal(ImageSignatureTrustTier.Unknown, beforeVerdict.TrustTier);
        Assert.True(beforeVerdict.DampingRevoked);

        _ = table.RecordGuestImageSignature(signedEvent, verifier.VerifyGuestEvent(signedEvent));
        ProcessTrustSnapshot verified = table.TryGetProcessTrust(7000, 70_000ul)!;
        Assert.Equal(ImageSignatureTrustTier.TrustedVendor, verified.TrustTier);
        Assert.True(verified.SignatureValid);
        Assert.False(verified.DampingRevoked);
        Assert.True(EvaluateInstallerNoise(table, 7000, 70_000ul, signedPath).IsDamped);

        // Hostile twin: one changed byte in the middle of the large file is a hash mismatch, not "too large to tell".
        _ = table.RecordProcessLineage(7001, 70_001ul, 0, 0ul, patchedPath);
        IReadOnlyList<SignatureAnomalyDescriptor> anomalies =
            table.RecordGuestImageSignature(patchedEvent, verifier.VerifyGuestEvent(patchedEvent));
        Assert.Contains(anomalies, static a => a.AnomalyKind == HostAuthenticodeAnomalies.SignatureHashMismatch);
        Assert.Equal(ImageSignatureTrustTier.Tampered, table.TryGetProcessTrust(7001, 70_001ul)!.TrustTier);
        Assert.False(EvaluateInstallerNoise(table, 7001, 70_001ul, patchedPath).IsDamped);
    }

    [Fact]
    public async Task SpentLargeProgramBudgetNeverEarnsTrustAndLeavesOrdinaryProgramsUnaffected()
    {
        using var rootKey = RSA.Create(2048);
        using X509Certificate2 rootCa = CreateTestRootCa(rootKey, "CN=Budget Test Root");
        using var leafKey = RSA.Create(2048);
        using X509Certificate2 leaf = CreateIssuedCodeSigningCert(leafKey, "CN=Budget Vendor, O=Budget Vendor", rootCa, rootKey);

        byte[] largePe = EmbedAuthenticodeSignature(BuildMinimalPe32PlusImage(LargeProgramPayloadBytes), leaf, leafKey, [rootCa]);
        string firstLarge = Path.Combine(_tempRoot, "large-1.exe");
        string secondLarge = Path.Combine(_tempRoot, "large-2.exe");
        string ordinary = Path.Combine(_tempRoot, "ordinary.exe");
        await File.WriteAllBytesAsync(firstLarge, largePe, TestContext.Current.CancellationToken);
        await File.WriteAllBytesAsync(secondLarge, largePe, TestContext.Current.CancellationToken);
        await File.WriteAllBytesAsync(
            ordinary,
            EmbedAuthenticodeSignature(BuildMinimalPe32PlusImage(4096), leaf, leafKey, [rootCa]),
            TestContext.Current.CancellationToken);

        bool firstStillRunning = true;
        using var completed = new SemaphoreSlim(0);
        using var worker = new GuestImageSignatureWorker(
            () => completed.Release(),
            (pid, _, _, _) => pid != 7100 || Volatile.Read(ref firstStillRunning)
                ? GuestImageHeaderMatchState.LiveHeaderMatched
                : GuestImageHeaderMatchState.PostExitOrPplSkipped,
            largeProgramHashBudgetBytes: (LargeProgramPayloadBytes * 3L) / 2);

        var verifier = new HostAuthenticodeVerifier(testCustomTrustRootsDer: [rootCa.RawData]);
        var table = new ProcessTrustTable();

        GuestProcessImageSignatureEvent first = await InspectWithWorkerAsync(worker, completed, 7100, 71_000ul, firstLarge);
        long remainingAfterFirst = worker.RemainingLargeProgramHashBudgetBytes;
        Assert.True(verifier.VerifyGuestEvent(first).SignatureValid);

        // Further processes of the running program (helper and renderer processes) are answered without hashing again.
        GuestProcessImageSignatureEvent helper = await InspectWithWorkerAsync(worker, completed, 7101, 71_001ul, firstLarge);
        Assert.Equal(first.AuthentihashSha256Hex, helper.AuthentihashSha256Hex);
        Assert.Equal(remainingAfterFirst, worker.RemainingLargeProgramHashBudgetBytes);

        // A second large file no longer fits: no verdict, no trust, and nothing that a later step could read as clean.
        GuestProcessImageSignatureEvent second = await InspectWithWorkerAsync(worker, completed, 7102, 71_002ul, secondLarge);
        Assert.NotEqual(PeStaticAnomalies.None, second.StaticFlags & PeStaticAnomalies.OversizedDigestSkipped);
        _ = table.RecordProcessLineage(7102, 71_002ul, 0, 0ul, secondLarge);
        _ = table.RecordGuestImageSignature(second, verifier.VerifyGuestEvent(second));
        ProcessTrustSnapshot unverified = table.TryGetProcessTrust(7102, 71_002ul)!;
        Assert.Equal(ImageSignatureTrustTier.Unknown, unverified.TrustTier);
        Assert.True(unverified.DampingRevoked);
        Assert.Equal(HostAuthenticodeAnomalies.OversizedDigestSkipped, unverified.Anomalies);
        Assert.False(EvaluateInstallerNoise(table, 7102, 71_002ul, secondLarge).IsDamped);

        // Once the first process has exited, the file could have been replaced, so its result is not reused.
        Volatile.Write(ref firstStillRunning, false);
        GuestProcessImageSignatureEvent restarted = await InspectWithWorkerAsync(worker, completed, 7100, 71_500ul, firstLarge);
        Assert.NotEqual(PeStaticAnomalies.None, restarted.StaticFlags & PeStaticAnomalies.OversizedDigestSkipped);

        // Ordinary programs have their own budget.
        GuestProcessImageSignatureEvent small = await InspectWithWorkerAsync(worker, completed, 7103, 71_003ul, ordinary);
        Assert.True(verifier.VerifyGuestEvent(small).SignatureValid);
    }

    [Fact]
    public async Task HashingInterruptedByWritesTruncationOrCancellationYieldsNoDigestButStillCostsBudget()
    {
        using var key = RSA.Create(2048);
        using X509Certificate2 cert = CreateSelfSignedCodeSigningCert(key, "CN=Interrupted Hash Vendor");
        byte[] signedPe = EmbedAuthenticodeSignature(BuildMinimalPe32PlusImage(LargeProgramPayloadBytes), cert, key);

        // The file shrinks while it is being hashed.
        using (var truncated = new InterruptingReadStream(signedPe, interruptAtOffset: 8L * 1024 * 1024, onInterrupt: null))
        {
            long budget = PeStaticInspector.DefaultLargeProgramHashBudgetBytes;
            PeStaticInspectionResult result = PeStaticInspector.InspectStream(
                truncated,
                ref budget,
                maxFileHashBytes: PeStaticInspector.MaxMainProgramHashBytes,
                cancellationToken: TestContext.Current.CancellationToken);
            Assert.Null(result.AuthentihashSha256Hex);
            Assert.NotEqual(PeStaticAnomalies.None, result.Flags & PeStaticAnomalies.InspectionReadFailed);
            Assert.True(budget <= PeStaticInspector.DefaultLargeProgramHashBudgetBytes - (7L * 1024 * 1024));
        }

        // Shutdown or session reset cancels a long hash instead of waiting for it.
        using (var cancellation = new CancellationTokenSource())
        using (var cancelled = new InterruptingReadStream(signedPe, 8L * 1024 * 1024, cancellation.Cancel))
        {
            long budget = PeStaticInspector.DefaultLargeProgramHashBudgetBytes;
            _ = Assert.Throws<OperationCanceledException>(() => PeStaticInspector.InspectStream(
                cancelled,
                ref budget,
                maxFileHashBytes: PeStaticInspector.MaxMainProgramHashBytes,
                cancellationToken: cancellation.Token));
            Assert.InRange(
                budget,
                PeStaticInspector.DefaultLargeProgramHashBudgetBytes - (10L * 1024 * 1024),
                PeStaticInspector.DefaultLargeProgramHashBudgetBytes - (7L * 1024 * 1024));
        }

        // The file is written while the worker reads it.
        string path = Path.Combine(_tempRoot, "written-while-hashed.exe");
        await File.WriteAllBytesAsync(path, signedPe, TestContext.Current.CancellationToken);
        using var completed = new SemaphoreSlim(0);
        using var worker = new GuestImageSignatureWorker(
            () => completed.Release(),
            static (_, _, _, _) => GuestImageHeaderMatchState.LiveHeaderMatched);
        using var stopWriting = new CancellationTokenSource();
        Task writer = Task.Run(
            () =>
            {
                while (!stopWriting.IsCancellationRequested)
                {
                    using var append = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                    append.WriteByte(0);
                }
            },
            TestContext.Current.CancellationToken);
        GuestProcessImageSignatureEvent written = await InspectWithWorkerAsync(worker, completed, 7200, 72_000ul, path);
        await stopWriting.CancelAsync();
        await writer;
        Assert.Null(written.AuthentihashSha256Hex);
        Assert.NotEqual(PeStaticAnomalies.None, written.StaticFlags & PeStaticAnomalies.InspectionReadFailed);
        Assert.False(new HostAuthenticodeVerifier().VerifyGuestEvent(written).SignatureValid);
    }

    [Fact]
    public void WindowsProgramWithoutEmbeddedSignatureIsNeutralOnlyWhileItIsTheShippedCopy()
    {
        using TrustSession session = CreateTrustSession();
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);

        string[] shippedPrograms =
        [
            @"C:\Windows\System32\shippedtool.exe",
            @"C:\Windows\SysWOW64\shippedtool.exe",
            @"C:\Windows\System32\wbem\shippedtool.exe",
            @"C:\Windows\shippedtool.exe",
        ];

        // A copy on a file server says nothing about the local one.
        TrustActor backup = session.StartSigned(7999, @"C:\Program Files\Vendor\backup.exe");
        session.WriteFile(backup, @"\\fileserver\public\Windows\System32\shippedtool.exe");
        for (int i = 0; i < shippedPrograms.Length; i++)
        {
            TrustActor shipped = session.Start(8000 + i, shippedPrograms[i]);
            Assert.True(session.Trust(shipped).IsVerdictPending);

            session.ReportImage(shipped, unsignedPe);
            ProcessTrustSnapshot trust = session.Trust(shipped);
            Assert.Equal(ImageSignatureTrustTier.Unknown, trust.TrustTier);
            Assert.True(trust.IsSystemPathUnverified);
            Assert.False(trust.IsVerdictPending);
            Assert.False(trust.DampingRevoked);
            Assert.False(session.IsDamped(shipped));
        }

        // Folders below the Windows folder that ordinary users or services can write to are not covered.
        string[] writablePlaces =
        [
            @"C:\Windows\Temp\tool.exe",
            @"C:\Windows\Tasks\tool.exe",
            @"C:\Windows\System32\Tasks\tool.exe",
            @"C:\Windows\System32\spool\drivers\color\tool.exe",
            @"C:\Windows\System32\..\Temp\tool.exe",
            @"C:\Windows\System32\shippedtool.exe:stream.exe",
            @"C:\Windows \System32\shippedtool.exe",
            @"\\127.0.0.1\C$\Windows\System32\shippedtool.exe",
        ];
        for (int i = 0; i < writablePlaces.Length; i++)
        {
            TrustActor planted = session.Start(8100 + i, writablePlaces[i]);
            session.ReportImage(planted, unsignedPe);
            AssertUnsigned(session.Trust(planted));
        }

        // An embedded signature that does not hold up stays what it is, wherever the file lies.
        byte[] patched = session.SignAsVendor(unsignedPe);
        patched[0x300] ^= 0xFF;
        TrustActor tampered = session.Start(8200, @"C:\Windows\System32\shippedtool2.exe");
        session.ReportImage(tampered, patched);
        Assert.Equal(ImageSignatureTrustTier.Tampered, session.Trust(tampered).TrustTier);
        Assert.False(session.Trust(tampered).IsSystemPathUnverified);

        // Once file events were lost, "no write seen" is no longer evidence.
        session.Send(files: null, drops: new TelemetryCategoryDropDelta(FileMutationDropped: 1));
        TrustActor afterLoss = session.Start(8201, @"C:\Windows\System32\shippedtool3.exe");
        session.ReportImage(afterLoss, unsignedPe);
        AssertUnsigned(session.Trust(afterLoss));
    }

    [Theory]
    [InlineData("Created", @"C:\Windows\System32\wbem\dropped.exe", null)]
    [InlineData("Modified", @"C:\Windows\System32\wbem\dropped.exe", null)]
    [InlineData("Renamed", @"C:\Windows\System32\wbem\dropped.exe", @"C:\Users\admin\Downloads\payload.exe")]
    [InlineData("Renamed", @"C:\Windows\System32\wbem", @"C:\Users\admin\Downloads\folder")]
    [InlineData("Created", @"C:\Windows\System32\wbem\DROPPE~1.EXE", null)]
    [InlineData("Created", @"\\127.0.0.1\C$\Windows\System32\wbem\dropped.exe", null)]
    [InlineData("Created", @"\\?\UNC\localhost\c$\Windows\System32\wbem\dropped.exe", null)]
    [InlineData("Renamed", @"\\localhost\ADMIN$\System32\wbem\dropped.exe", @"\\localhost\ADMIN$\Temp\payload.exe")]
    [InlineData("Created", @"\Device\Mup\127.0.0.1\C$\Windows\System32\wbem\dropped.exe", null)]
    [InlineData("Created", @"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\localhost\ADMIN$\System32\wbem\dropped.exe", null)]
    public void UnsignedProgramWrittenToWindowsFolderDuringTheSessionStaysUnsigned(string action, string path, string? oldPath)
    {
        const string Image = @"C:\Windows\System32\wbem\dropped.exe";
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);

        using TrustSession writeFirst = CreateTrustSession();
        TrustActor dropper = writeFirst.Start(8300, @"C:\Users\admin\Downloads\dropper.exe");
        writeFirst.WriteFile(dropper, path, action, oldPath);
        TrustActor dropped = writeFirst.Start(8301, Image, dropper);
        writeFirst.ReportImage(dropped, unsignedPe);
        AssertUnsigned(writeFirst.Trust(dropped));

        // File events and signature results come from different guest streams and can arrive the other way round.
        using TrustSession verdictFirst = CreateTrustSession();
        dropper = verdictFirst.Start(8300, @"C:\Users\admin\Downloads\dropper.exe");
        dropped = verdictFirst.Start(8301, Image, dropper);
        verdictFirst.ReportImage(dropped, unsignedPe);
        Assert.True(verdictFirst.Trust(dropped).IsSystemPathUnverified);
        verdictFirst.WriteFile(dropper, path, action, oldPath);
        AssertUnsigned(verdictFirst.Trust(dropped));

        // The dropped file is still there after the guest restarts.
        verdictFirst.Table.ResetForNewBoot();
        TrustActor autostarted = verdictFirst.Start(8400, Image);
        verdictFirst.ReportImage(autostarted, unsignedPe);
        AssertUnsigned(verdictFirst.Trust(autostarted));

        // Files can also be moved into place while Windows starts, which the guest cannot report.
        TrustActor neverSeenWritten = verdictFirst.Start(8401, @"C:\Windows\System32\shippedtool.exe");
        verdictFirst.ReportImage(neverSeenWritten, unsignedPe);
        AssertUnsigned(verdictFirst.Trust(neverSeenWritten));
    }

    [Fact]
    public async Task WindowsProgramIsOnlyAssumedShippedDuringTheFirstRunOfASandbox()
    {
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        var tool = new TrustActor(8450, 84_500ul, @"C:\Windows\System32\shippedtool.exe");
        await using var host = new TelemetryHost(_tempRoot);

        Assert.True(RunOnce("sbx-restarted", isResuming: false).IsSystemPathUnverified);
        AssertUnsigned(RunOnce("sbx-restarted", isResuming: false));

        // Resumed, but nothing was stored about the time before, as after an upgrade from an older version.
        Assert.True(RunOnce("sbx-hibernated", isResuming: false).IsSystemPathUnverified);
        AssertUnsigned(RunOnce("sbx-hibernated", isResuming: true));

        Assert.True(RunOnce("sbx-service-restart", isResuming: false).IsSystemPathUnverified);
        host.RestartService();
        AssertUnsigned(RunOnce("sbx-service-restart", isResuming: false));

        // An agent that was restarted while Windows kept running has missed something, too.
        const string AgentRestart = "sbx-agent-restart";
        var vmId = Guid.NewGuid();
        host.Merge(AgentRestart, vmId, processes: [CreateProcessRecord(tool)], agentInstanceId: "agent-1");
        host.Merge(AgentRestart, vmId, images: [InspectImage(tool, unsignedPe)], agentInstanceId: "agent-1");
        Assert.True(host.Trust(AgentRestart, tool).IsSystemPathUnverified);
        host.Merge(AgentRestart, vmId, agentInstanceId: "agent-2");
        AssertUnsigned(host.Trust(AgentRestart, tool));

        ProcessTrustSnapshot RunOnce(string sandboxId, bool isResuming)
        {
            host.Merge(
                sandboxId,
                Guid.NewGuid(),
                isResuming,
                processes: [CreateProcessRecord(tool)],
                images: [InspectImage(tool, unsignedPe)]);
            ProcessTrustSnapshot trust = host.Trust(sandboxId, tool);
            host.Coordinator.MarkSandboxStopped(sandboxId);
            return trust;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TrustSurvivesHibernationEvenWhenTheServiceIsRestarted(bool isServiceRestarted)
    {
        const string SandboxId = "sbx-hibernation";
        const string AppPath = @"C:\Program Files\Vendor\app.exe";
        const string DroppedModule = @"C:\Windows\System32\dropped.dll";
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        byte[] signedPe = File.ReadAllBytes(ResolveRealEmbeddedSignedWindowsBinary());
        await using var host = new TelemetryHost(_tempRoot);

        var explorer = new TrustActor(9500, 95_000ul, @"C:\Windows\explorer.exe");
        var app = new TrustActor(9501, 95_010ul, AppPath);
        var shippedTool = new TrustActor(9502, 95_020ul, @"C:\Windows\System32\shippedtool.exe");
        var dropper = new TrustActor(9503, 95_030ul, @"C:\Users\admin\Downloads\dropper.exe");
        var fromDropper = new TrustActor(9504, 95_040ul, AppPath);
        var sideloaded = new TrustActor(9505, 95_050ul, AppPath);
        var uncheckedWriter = new TrustActor(9506, 95_060ul, @"C:\Users\admin\Downloads\writer.exe");
        var loader = new TrustActor(9507, 95_070ul, AppPath);
        TelemetryProcessRecord[] processes =
        [
            CreateProcessRecord(explorer),
            .. ((TrustActor[])[app, shippedTool, dropper, sideloaded, uncheckedWriter, loader])
                .Select(process => CreateProcessRecord(process, explorer)),
            CreateProcessRecord(fromDropper, dropper),
        ];
        TrustActor[] actors = [explorer, app, shippedTool, dropper, fromDropper, sideloaded, uncheckedWriter, loader];
        host.Merge(SandboxId, Guid.NewGuid(), processes: processes);
        host.Merge(
            SandboxId,
            vmId: null,
            files: [CreateWriteEvent(uncheckedWriter, DroppedModule)],
            etw:
            [
                CreateModuleLoad(sideloaded, @"C:\Users\admin\Downloads\version.dll", signatureLevel: 1),
                CreateModuleLoad(loader, DroppedModule, signatureLevel: 0),
            ],
            images:
            [
                InspectImage(shippedTool, unsignedPe),
                InspectImage(dropper, unsignedPe) with
                {
                    ArchitectureCode = 1,
                    StaticStructuralAnomalies = StaticStructuralAnomalies.Tier2DirectSyscall,
                },
                .. ((TrustActor[])[app, fromDropper, sideloaded, loader]).Select(process => InspectImage(process, signedPe)),
            ]);

        ProcessTrustSnapshot[] before = [.. actors.Select(actor => host.Trust(SandboxId, actor))];
        Assert.True(before[1] is { SignatureValid: true, ChainTrust: ProcessChainTrust.Clean, DampingRevoked: false });
        Assert.True(before[2].IsSystemPathUnverified);
        Assert.True(before[3].StaticProfile?.HasHighSpecificityMaliciousPrimitive);
        Assert.Equal(ProcessChainTrust.UntrustedAncestor, before[4].ChainTrust);
        Assert.True(before[5].IsMixedTrustLineage);
        Assert.False(before[7].IsMixedTrustLineage);

        // The guest continues where it was. It reports its processes again, but not their signatures.
        host.Coordinator.FlushDetectionStateForSaveState(SandboxId);
        if (isServiceRestarted)
        {
            host.RestartService();
        }

        host.Merge(SandboxId, Guid.NewGuid(), isResuming: true, processes: processes);
        for (int i = 0; i < actors.Length; i++)
        {
            ProcessTrustSnapshot after = host.Trust(SandboxId, actors[i]);
            Assert.Equal(before[i] with { StaticProfile = null }, after with { StaticProfile = null });
            Assert.Equal(
                before[i].StaticProfile?.HasHighSpecificityMaliciousPrimitive,
                after.StaticProfile?.HasHighSpecificityMaliciousPrimitive);
        }

        // What was still open before is decided by what arrives now: who dropped the module, and a later child.
        host.Merge(SandboxId, vmId: null, isResuming: true, images: [InspectImage(uncheckedWriter, unsignedPe)]);
        Assert.True(host.Trust(SandboxId, loader).IsMixedTrustLineage);
        var laterChild = new TrustActor(9510, 95_100ul, AppPath);
        host.Merge(
            SandboxId,
            vmId: null,
            isResuming: true,
            processes: [CreateProcessRecord(laterChild, dropper)],
            images: [InspectImage(laterChild, signedPe)]);
        Assert.Equal(ProcessChainTrust.UntrustedAncestor, host.Trust(SandboxId, laterChild).ChainTrust);

        // A program that was found bad stays bad, even if the guest now reports a good signature for it.
        host.Merge(
            SandboxId,
            vmId: null,
            isResuming: true,
            images: [InspectImage(dropper, signedPe), InspectImage(sideloaded, signedPe)]);
        Assert.True(host.Trust(SandboxId, dropper).DampingRevoked);
        Assert.True(host.Trust(SandboxId, sideloaded) is { IsMixedTrustLineage: true, DampingRevoked: true });

        // The saved state is discarded and Windows starts afresh: none of it may be carried over.
        host.Coordinator.FlushDetectionStateForSaveState(SandboxId);
        if (isServiceRestarted)
        {
            host.RestartService();
        }

        host.Merge(SandboxId, Guid.NewGuid(), processes: [CreateProcessRecord(app, explorer)]);
        ProcessTrustSnapshot fresh = host.Trust(SandboxId, app);
        Assert.False(fresh.SignatureValid);
        Assert.True(fresh.IsVerdictPending);
        Assert.Null(host.FindTrust(SandboxId, dropper));
    }

    [Fact]
    public async Task SavedTrustIsDiscardedWhenTheGuestStillReportsAfterwards()
    {
        const string SandboxId = "sbx-late-batch";
        byte[] signedPe = File.ReadAllBytes(ResolveRealEmbeddedSignedWindowsBinary());
        var app = new TrustActor(9600, 96_000ul, @"C:\Program Files\Vendor\app.exe");
        var tool = new TrustActor(9601, 96_010ul, @"C:\Windows\System32\shippedtool.exe");
        await using var host = new TelemetryHost(_tempRoot);
        host.Merge(
            SandboxId,
            Guid.NewGuid(),
            processes: [CreateProcessRecord(app), CreateProcessRecord(tool)],
            images: [InspectImage(app, signedPe), InspectImage(tool, BuildMinimalPe32PlusImage(4096))]);
        host.Coordinator.FlushDetectionStateForSaveState(SandboxId);

        // The app turns out to be sideloaded in a batch that is processed after the state was stored.
        host.Merge(
            SandboxId,
            vmId: null,
            etw: [CreateModuleLoad(app, @"C:\Users\admin\Downloads\version.dll", signatureLevel: 1)]);
        Assert.True(host.Trust(SandboxId, app).IsMixedTrustLineage);
        host.RestartService();
        AssertResumesWithoutTrust(host, SandboxId, app, tool);
    }

    [Theory]
    [InlineData("SystemFiles")]
    [InlineData("HasEarlierRun")]
    [InlineData("Processes.0.IsMixedTrustLineage")]
    [InlineData("Processes.1")]
    [InlineData("SystemFiles.0.HasUnidentifiedWriter")]
    public async Task DamagedSavedTrustIsNotUsedInPart(string missingMember)
    {
        const string SandboxId = "sbx-damaged-state";
        byte[] signedPe = File.ReadAllBytes(ResolveRealEmbeddedSignedWindowsBinary());
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        var app = new TrustActor(9610, 96_100ul, @"C:\Program Files\Vendor\app.exe");
        var tool = new TrustActor(9611, 96_110ul, @"C:\Windows\System32\shippedtool.exe");
        await using var host = new TelemetryHost(_tempRoot);
        host.Merge(
            SandboxId,
            Guid.NewGuid(),
            processes: [CreateProcessRecord(app), CreateProcessRecord(tool)],
            images: [InspectImage(app, signedPe), InspectImage(tool, unsignedPe)]);
        host.Merge(SandboxId, vmId: null, files: [CreateWriteEvent(tool, @"C:\Windows\System32\dropped.dll")]);
        host.Coordinator.FlushDetectionStateForSaveState(SandboxId);
        host.RestartService();

        using (SandboxTelemetryDatabase database = host.OpenDatabase(SandboxId))
        {
            JsonNode state = JsonNode.Parse(database.TakeProcessTrustState()!)!;
            string[] path = missingMember.Split('.');
            JsonNode parent = path[..^1].Aggregate(state, static (node, name) =>
                int.TryParse(name, CultureInfo.InvariantCulture, out int index) ? node[index]! : node[name]!);
            if (parent is JsonArray list)
            {
                // The process that wrote the file is gone, so nothing says any more who that was.
                list.RemoveAt(int.Parse(path[^1], CultureInfo.InvariantCulture));
                state["TrackedProcessCount"] = list.Count;
            }
            else
            {
                Assert.True(parent.AsObject().Remove(path[^1]));
            }

            database.SaveProcessTrustState(state.ToJsonString());
        }

        AssertResumesWithoutTrust(host, SandboxId, app, tool);
    }

    /// <summary>
    /// Resumes a sandbox that has a signed app and an unverified Windows tool. Neither may be trusted, and the tool
    /// must count as unsigned, because it is not known who wrote to the Windows folders.
    /// </summary>
    private static void AssertResumesWithoutTrust(TelemetryHost host, string sandboxId, TrustActor app, TrustActor tool)
    {
        host.Merge(
            sandboxId,
            Guid.NewGuid(),
            isResuming: true,
            processes: [CreateProcessRecord(app), CreateProcessRecord(tool)]);
        ProcessTrustSnapshot resumedApp = host.Trust(sandboxId, app);
        Assert.False(resumedApp.SignatureValid);
        Assert.Equal(ImageSignatureTrustTier.Unknown, resumedApp.TrustTier);

        host.Merge(
            sandboxId,
            vmId: null,
            isResuming: true,
            images: [InspectImage(tool, BuildMinimalPe32PlusImage(4096))]);
        AssertUnsigned(host.Trust(sandboxId, tool));
    }

    [Fact]
    public void CredentialVaultIsOnlyOpenToVerifiedToolsAndGenuineWindowsProcesses()
    {
        const string VaultRule = "SV.Hook.Creds.VaultEnumApi";
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);

        // Benign: a signed Git, and Windows brokers, for which the guest does not report a verdict.
        using TrustSession session = CreateTrustSession();
        TrustActor git = session.StartSigned(8470, @"C:\Program Files\Git\cmd\git.exe");
        TrustActor service = session.Start(8471, @"C:\Windows\System32\svchost.exe");
        TrustActor broker = session.Start(8472, @"C:\Windows\System32\RuntimeBroker.exe");
        foreach (TrustActor benign in (TrustActor[])[git, service, broker])
        {
            Assert.DoesNotContain(VaultRule, session.EnumerateVault(benign));
        }

        // Hostile twin: the name of a known helper in a Windows folder, not signed, and no write to it was seen.
        TrustActor planted = session.Start(8473, @"C:\Windows\System32\git.exe");
        session.ReportImage(planted, unsignedPe);
        Assert.True(session.Trust(planted).IsSystemPathUnverified);
        Assert.Contains(VaultRule, session.EnumerateVault(planted));
    }

    [Fact]
    public void ModuleDroppedIntoSystemFolderTaintsSignedProgramButShippedAndInstalledRuntimesDoNot()
    {
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        const string DroppedModule = @"C:\Windows\System32\dropped.dll";

        // Benign: a shipped module, and a shared runtime that a signed setup put into System32.
        using (TrustSession session = CreateTrustSession())
        {
            TrustActor app = session.StartSigned(8500, @"C:\Program Files\Vendor\app.exe");
            session.LoadModule(app, @"C:\Windows\System32\shipped.dll", signatureLevel: 0);
            TrustActor setup = session.StartSigned(8501, @"C:\Users\admin\Downloads\setup.exe");
            session.WriteFile(setup, @"C:\Windows\System32\vendorruntime.dll");
            session.LoadModule(app, @"C:\Windows\System32\vendorruntime.dll", signatureLevel: 0);
            Assert.False(session.Trust(app).IsMixedTrustLineage);
            Assert.True(session.IsDamped(app));
        }

        // Hostile twin: the same load, but an unsigned program put the file there.
        using (TrustSession session = CreateTrustSession())
        {
            TrustActor app = session.StartSigned(8500, @"C:\Program Files\Vendor\app.exe");
            TrustActor dropper = session.Start(8501, @"C:\Users\admin\Downloads\dropper.exe");
            session.ReportImage(dropper, unsignedPe);
            session.WriteFile(dropper, DroppedModule);
            session.LoadModule(app, DroppedModule, signatureLevel: 0);
            Assert.True(session.Trust(app).IsMixedTrustLineage);
            Assert.False(session.IsDamped(app));
        }

        // Load, write and the verdict on the writer arrive in the least helpful order.
        using (TrustSession session = CreateTrustSession())
        {
            TrustActor app = session.StartSigned(8500, @"C:\Program Files\Vendor\app.exe");
            TrustActor dropper = session.Start(8501, @"C:\Users\admin\Downloads\dropper.exe");
            session.LoadModule(app, DroppedModule, signatureLevel: 0);
            session.WriteFile(dropper, DroppedModule);
            Assert.True(session.IsDamped(app));
            session.ReportImage(dropper, unsignedPe);
            Assert.True(session.Trust(app).IsMixedTrustLineage);
            Assert.False(session.IsDamped(app));
        }

        // The kernel itself found the dropped module unsigned: who wrote it no longer matters.
        using (TrustSession session = CreateTrustSession())
        {
            TrustActor app = session.StartSigned(8500, @"C:\Program Files\Vendor\app.exe");
            TrustActor setup = session.StartSigned(8501, @"C:\Users\admin\Downloads\setup.exe");
            session.WriteFile(setup, DroppedModule);
            session.LoadModule(app, DroppedModule, signatureLevel: 1);
            Assert.True(session.Trust(app).IsMixedTrustLineage);
            Assert.False(session.IsDamped(app));
        }
    }

    [Fact]
    public void ModulesFromImplausiblyManyWritersCountAsUntrusted()
    {
        const int ModuleCount = 9;
        const int WritersPerModule = 8;
        foreach (bool hasManyWriters in (bool[])[false, true])
        {
            using TrustSession session = CreateTrustSession();
            TrustActor app = session.StartSigned(8550, @"C:\Program Files\Vendor\app.exe");
            for (int i = 0; i < ModuleCount * WritersPerModule; i++)
            {
                string module = $@"C:\Windows\System32\module{i / WritersPerModule}.dll";
                int writerId = 8551 + (hasManyWriters ? i : i % WritersPerModule);
                session.WriteFile(session.Start(writerId, @"C:\Users\admin\Downloads\setup.exe"), module);
                session.LoadModule(app, module, signatureLevel: 0);
            }

            Assert.Equal(hasManyWriters, session.Trust(app).IsMixedTrustLineage);
        }
    }

    [Fact]
    public void VerdictIsPendingOnlyWhileTheGuestCanStillReportOne()
    {
        using TrustSession session = CreateTrustSession();
        TrustActor app = session.Start(8600, @"C:\Users\admin\Downloads\app.exe");
        TrustActor shell = session.Start(8601, @"C:\Windows\explorer.exe");
        TrustActor fakeService = session.Start(8603, @"C:\Windows\System32\spool\drivers\color\svchost.exe");
        Assert.True(session.Trust(app).IsVerdictPending);
        Assert.False(session.Trust(shell).IsVerdictPending);
        Assert.True(session.Trust(fakeService).IsVerdictPending);

        // Too large to hash is a final answer: nothing better will follow.
        TrustActor oversized = session.Start(8602, @"C:\Users\admin\Downloads\huge.exe");
        Assert.True(session.Trust(oversized).IsVerdictPending);
        session.ReportImage(oversized, session.SignAsVendor(BuildMinimalPe32PlusImage(4096)), hashBudgetBytes: 0);
        Assert.Equal(ImageSignatureTrustTier.Unknown, session.Trust(oversized).TrustTier);
        Assert.False(session.Trust(oversized).IsVerdictPending);

        session.Advance(ProcessTrustTable.VerdictWaitLimit);
        Assert.False(session.Trust(app).IsVerdictPending);
    }

    [Fact]
    public void SignedProgramLosesDiscountUnderUntrustedAncestorButKeepsItWhenTheUserStartedIt()
    {
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        const string ToolPath = @"C:\Users\admin\Downloads\vendor-tool.exe";
        using TrustSession session = CreateTrustSession();
        TrustActor explorer = session.Start(8700, @"C:\Windows\explorer.exe");

        // Benign: started from the desktop, directly or through another signed or shipped program.
        TrustActor fromDesktop = session.StartSigned(8701, ToolPath, explorer);
        TrustActor fromSignedSetup = session.StartSigned(8702, ToolPath, fromDesktop);
        TrustActor shippedTool = session.Start(8703, @"C:\Windows\System32\shippedtool.exe", explorer);
        session.ReportImage(shippedTool, unsignedPe);
        TrustActor fromShippedTool = session.StartSigned(8704, ToolPath, shippedTool);
        foreach (TrustActor benign in (TrustActor[])[fromDesktop, fromSignedSetup, fromShippedTool])
        {
            Assert.Equal(ProcessChainTrust.Clean, session.Trust(benign).ChainTrust);
            Assert.True(session.IsDamped(benign));
        }

        // An unknown parent neither helps nor hurts, and nor does a command shell, which may run any script.
        TrustActor orphan = session.StartSigned(8705, ToolPath, new TrustActor(4242, 42_420ul, "gone.exe"));
        TrustActor shell = session.Start(8706, @"C:\Windows\System32\cmd.exe", explorer);
        session.ReportImage(shell, unsignedPe);
        TrustActor fromShell = session.StartSigned(8707, ToolPath, shell);
        foreach (TrustActor undetermined in (TrustActor[])[orphan, fromShell])
        {
            Assert.Equal(ProcessChainTrust.Unknown, session.Trust(undetermined).ChainTrust);
            Assert.True(session.IsDamped(undetermined));
        }

        // Hostile: the same signed tool, started by an unsigned dropper, directly and through a shipped shell.
        // The dropper's own verdict arrives after its children have started.
        TrustActor dropper = session.Start(8710, @"C:\Users\admin\Downloads\dropper.exe", explorer);
        TrustActor direct = session.StartSigned(8711, ToolPath, dropper);
        TrustActor dropperShell = session.Start(8712, @"C:\Windows\System32\cmd.exe", dropper);
        TrustActor viaShell = session.StartSigned(8713, ToolPath, dropperShell);
        Assert.Equal(ProcessChainTrust.Unknown, session.Trust(direct).ChainTrust);
        session.ReportImage(dropper, unsignedPe);
        foreach (TrustActor hostile in (TrustActor[])[direct, viaShell])
        {
            ProcessTrustSnapshot trust = session.Trust(hostile);
            Assert.True(trust.SignatureValid);
            Assert.False(trust.IsMixedTrustLineage);
            Assert.Equal(ProcessChainTrust.UntrustedAncestor, trust.ChainTrust);
            Assert.False(session.IsDamped(hostile));
        }

        // A shipped Windows program is neutral until an untrusted program uses it. A shell never is.
        TrustActor abusedTool = session.Start(8714, @"C:\Windows\System32\shippedtool.exe", dropperShell);
        session.ReportImage(abusedTool, unsignedPe);
        Assert.True(session.Trust(shippedTool).IsSystemPathUnverified);
        Assert.True(session.Trust(abusedTool).IsSystemPathUnverified);
        Assert.False(session.Trust(shippedTool).IsUntrustedActor);
        Assert.True(session.Trust(abusedTool).IsUntrustedActor);
        Assert.True(session.Trust(shell).IsUntrustedActor);

        // A dropper padded beyond the size limit, so that it cannot be checked, does no better than an unsigned one.
        TrustActor padded = session.Start(8720, @"C:\Users\admin\Downloads\padded.exe", explorer);
        session.ReportImage(padded, session.SignAsVendor(unsignedPe), hashBudgetBytes: 0);
        TrustActor fromPadded = session.StartSigned(8721, ToolPath, padded);
        Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(fromPadded).ChainTrust);
        Assert.False(session.IsDamped(fromPadded));
    }

    [Theory]
    [InlineData(@"C:\Windows\explorer.exe")]
    [InlineData(@"C:\Windows\System32\svchost.exe")]
    [InlineData(@"C:\Windows\System32\RuntimeBroker.exe")]
    public void WindowsLauncherEndsTheChainUnlessAnUntrustedProgramStartedIt(string launcherPath)
    {
        const string ToolPath = @"C:\Users\admin\Downloads\vendor-tool.exe";
        const string DropperPath = @"C:\Users\admin\Downloads\dropper.exe";
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        using TrustSession session = CreateTrustSession();

        // Benign: started by another launcher, by a process the guest never reported, or by one that has ended
        // and whose ID an unsigned program got later.
        TrustActor services = session.Start(9300, @"C:\Windows\System32\services.exe");
        TrustActor fromServices = session.Start(9301, launcherPath, services);
        TrustActor fromUnreported = session.Start(9302, launcherPath, new TrustActor(4242, 42ul, "gone.exe"));
        TrustActor fromReusedId = session.Start(9303, launcherPath, new TrustActor(4300, 0ul, "gone.exe"));
        TrustActor laterProgram = session.Start(4300, DropperPath, startKey: 900_000ul);
        session.ReportImage(laterProgram, unsignedPe);
        TrustActor[] genuine = [fromServices, fromUnreported, fromReusedId];
        for (int i = 0; i < genuine.Length; i++)
        {
            TrustActor tool = session.StartSigned(9310 + i, ToolPath, genuine[i]);
            Assert.Equal(ProcessChainTrust.Clean, session.Trust(tool).ChainTrust);
            Assert.True(session.IsDamped(tool));
        }

        // Without a start key nobody can say whether the unsigned program came first. No proof either way.
        TrustActor withoutKey = session.Start(4301, DropperPath, startKey: 0ul);
        session.ReportImage(withoutKey, unsignedPe);
        TrustActor ambiguous = session.Start(9304, launcherPath, withoutKey);
        TrustActor fromAmbiguous = session.StartSigned(9313, ToolPath, ambiguous);
        Assert.Equal(ProcessChainTrust.Unknown, session.Trust(fromAmbiguous).ChainTrust);
        Assert.True(session.IsDamped(fromAmbiguous));

        // Hostile: the dropper starts the launcher to run its own code in it, directly, below a second launcher,
        // and while naming a Windows process as the parent. The verdict on the dropper arrives last.
        TrustActor dropper = session.Start(9320, DropperPath, fromServices);
        TrustActor hollowed = session.Start(9321, launcherPath, dropper);
        TrustActor belowHollowed = session.Start(9322, @"C:\Windows\System32\svchost.exe", hollowed);
        TrustActor spoofed = session.Start(9323, launcherPath, services, dropper.ProcessId);
        TrustActor[] abused = [hollowed, belowHollowed, spoofed];
        for (int i = 0; i < abused.Length; i++)
        {
            abused[i] = session.StartSigned(9330 + i, ToolPath, abused[i]);
        }

        session.ReportImage(dropper, unsignedPe);
        foreach (TrustActor tool in abused)
        {
            Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(tool).ChainTrust);
            Assert.False(session.IsDamped(tool));
        }
    }

    [Fact]
    public void UntrustedProgramOutlastsItsOwnChildrenWhenTheTableIsFull()
    {
        const string ToolPath = @"C:\Users\admin\Downloads\vendor-tool.exe";
        const string DropperPath = @"C:\Users\admin\Downloads\dropper.exe";
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        HostAuthenticodeVerificationResult unsigned = new HostAuthenticodeVerifier().VerifyGuestEvent(
            InspectImage(new TrustActor(9400, 94_000ul, DropperPath), unsignedPe));

        foreach (bool startsCopiesOfItself in (bool[])[false, true])
        {
            using TrustSession session = CreateTrustSession();
            TrustActor explorer = session.Start(9399, @"C:\Windows\explorer.exe");
            TrustActor dropper = session.Start(9400, DropperPath, explorer);
            session.ReportImage(dropper, unsignedPe);
            for (int i = 0; i < 5000; i++)
            {
                var child = new TrustActor(
                    10_000 + i,
                    1_000_000ul + (ulong)i,
                    startsCopiesOfItself ? DropperPath : @"C:\Windows\System32\cmd.exe");
                _ = session.Table.RecordProcessLineage(
                    child.ProcessId, child.ProcessStartKey, dropper.ProcessId, dropper.ProcessStartKey, child.ImagePath);
                if (startsCopiesOfItself)
                {
                    _ = session.Table.RecordGuestImageSignature(InspectImage(child, unsignedPe), unsigned);
                }
            }

            Assert.Null(session.Table.TryGetProcessTrust(10_000, 1_000_000ul));
            TrustActor tool = session.Start(90_000, ToolPath, dropper, startKey: 5_000_000ul);
            session.ReportImage(tool, session.SignAsVendor(unsignedPe));
            Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(tool).ChainTrust);
            Assert.False(session.IsDamped(tool));
        }
    }

    [Fact]
    public void AncestorWalkResistsParentSpoofingElevationProcessIdReuseCyclesAndLongChains()
    {
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        const string ToolPath = @"C:\Users\admin\Downloads\vendor-tool.exe";
        using TrustSession session = CreateTrustSession();
        TrustActor explorer = session.Start(8800, @"C:\Windows\explorer.exe", startKey: 100ul);
        TrustActor elevationService = session.Start(8801, @"C:\Windows\System32\svchost.exe", startKey: 101ul);
        TrustActor dropper = session.Start(8802, @"C:\Users\admin\Downloads\dropper.exe", explorer, startKey: 102ul);
        session.ReportImage(dropper, unsignedPe);

        // Elevation: a Windows service creates the process, the program that asked for it is the declared parent.
        TrustActor elevatedByUser = session.StartSigned(8810, ToolPath, explorer, elevationService.ProcessId);
        Assert.Equal(ProcessChainTrust.Clean, session.Trust(elevatedByUser).ChainTrust);
        TrustActor elevatedByDropper = session.StartSigned(8811, ToolPath, dropper, elevationService.ProcessId);
        Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(elevatedByDropper).ChainTrust);

        // Spoofing: the dropper creates the process and declares Explorer as its parent.
        TrustActor spoofed = session.StartSigned(8812, ToolPath, explorer, dropper.ProcessId);
        Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(spoofed).ChainTrust);
        Assert.False(session.IsDamped(spoofed));

        // The ID of the creator is reused afterwards, once by an unsigned program and once by a signed one.
        TrustActor launcher = session.StartSigned(8820, @"C:\Program Files\Vendor\launcher.exe", explorer);
        TrustActor launched = session.StartSigned(8821, ToolPath, explorer, launcher.ProcessId);
        TrustActor reusedByDropper = session.Start(launcher.ProcessId, @"C:\Users\admin\Downloads\other.exe", explorer, startKey: 900_000ul);
        session.ReportImage(reusedByDropper, unsignedPe);
        Assert.Equal(ProcessChainTrust.Clean, session.Trust(launched).ChainTrust);
        Assert.True(session.IsDamped(launched));

        _ = session.Start(dropper.ProcessId, @"C:\Windows\explorer.exe", startKey: 900_001ul);
        Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(spoofed).ChainTrust);

        // Two processes that name each other as parent.
        TrustActor first = session.StartSigned(8830, ToolPath, new TrustActor(8831, 88_310ul, ToolPath));
        TrustActor second = session.StartSigned(8831, ToolPath, first);
        Assert.Equal(ProcessChainTrust.Unknown, session.Trust(first).ChainTrust);
        Assert.Equal(ProcessChainTrust.Unknown, session.Trust(second).ChainTrust);
        TrustActor belowLoop = session.StartSigned(8832, ToolPath, second);
        Assert.Equal(ProcessChainTrust.Unknown, session.Trust(belowLoop).ChainTrust);

        // A long row of shells does not put enough distance between the dropper and the signed tool.
        TrustActor previous = dropper;
        for (int i = 0; i < 100; i++)
        {
            previous = session.Start(9000 + i, @"C:\Windows\System32\cmd.exe", previous);
        }

        TrustActor farAway = session.StartSigned(9200, ToolPath, previous);
        Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(farAway).ChainTrust);

        // Only the real shell ends the walk, not a program that borrows its name or its place.
        TrustActor fakeShell = session.Start(8840, @"C:\Users\Public\explorer.exe", explorer);
        session.ReportImage(fakeShell, unsignedPe);
        TrustActor fromFakeShell = session.StartSigned(8841, ToolPath, fakeShell);
        Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(fromFakeShell).ChainTrust);
        string[] borrowedNames =
        [
            @"C:\Windows\System32\spool\drivers\color\svchost.exe",
            @"C:\Windows\System32\explorer.exe",
            @"C:\ProgramData\Sandvisor\Sandvisor.GuestAgent.exe",
        ];
        for (int i = 0; i < borrowedNames.Length; i++)
        {
            TrustActor borrower = session.Start(8850 + i, borrowedNames[i], explorer);
            TrustActor fromBorrower = session.StartSigned(8860 + i, ToolPath, borrower);
            Assert.Equal(ProcessChainTrust.Unknown, session.Trust(fromBorrower).ChainTrust);
            session.WriteFile(dropper, borrowedNames[i]);
            session.ReportImage(borrower, unsignedPe);
            Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(fromBorrower).ChainTrust);
        }

        TrustActor replacedService = session.Start(8842, @"C:\Windows\System32\sihost.exe", explorer);
        TrustActor fromReplacedService = session.StartSigned(8843, ToolPath, replacedService);
        Assert.Equal(ProcessChainTrust.Clean, session.Trust(fromReplacedService).ChainTrust);
        session.WriteFile(dropper, @"C:\Windows\System32\sihost.exe");
        session.ReportImage(replacedService, unsignedPe);
        Assert.Equal(ProcessChainTrust.UntrustedAncestor, session.Trust(fromReplacedService).ChainTrust);
    }

    [Fact]
    public void SignedSetupLoadingItsOwnUnsignedPluginLosesDiscountWithoutBeingTreatedAsSideloaded()
    {
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        const string SetupPath = @"C:\Users\admin\Downloads\setup.exe";
        const string NsisPlugin = @"C:\Users\admin\AppData\Local\Temp\nsk4A2B.tmp\System.dll";

        // Benign: the module load, the write and the file check describe the same plug-in in any order.
        using (TrustSession session = CreateTrustSession())
        {
            TrustActor explorer = session.Start(8899, @"C:\Windows\explorer.exe");
            TrustActor setup = session.StartSigned(8900, SetupPath, explorer, overlay: NsisOverlay);
            Assert.True(session.IsDamped(setup));
            session.LoadModule(setup, NsisPlugin, signatureLevel: 1);
            Assert.True(session.Trust(setup).IsMixedTrustLineage);
            session.WriteFile(setup, NsisPlugin);
            session.ReportImage(setup, unsignedPe, modulePath: NsisPlugin);
            AssertOwnPlugin(session, setup);

            // Programs the setup starts are judged by their own signature.
            TrustActor installed = session.StartSigned(8901, @"C:\Program Files\Vendor\app.exe", setup);
            Assert.Equal(ProcessChainTrust.Clean, session.Trust(installed).ChainTrust);
            Assert.True(session.IsDamped(installed));

            // Neutral is not immunity: a serious finding still revokes trust for good.
            _ = session.Table.RecordSuspiciousBehavior(setup.ProcessId, setup.ProcessStartKey, TelemetrySignalSeverity.High);
            Assert.True(session.Trust(setup).DampingRevoked);
        }

        // Benign: an Inno Setup program unpacks its engine, which unpacks and loads the plug-in.
        const string InnoEngine = @"C:\Users\admin\AppData\Local\Temp\is-0AB1C.tmp\setup.tmp";
        const string InnoPlugin = @"C:\Users\admin\AppData\Local\Temp\is-7QX2D.tmp\helper.dll";
        using (TrustSession session = CreateTrustSession())
        {
            TrustActor setup = session.StartSigned(8910, SetupPath, overlay: InnoOverlay);
            TrustActor engine = session.StartSigned(8911, InnoEngine, setup);
            session.WriteFile(engine, InnoPlugin);
            session.LoadModule(engine, InnoPlugin, signatureLevel: 1);
            AssertOwnPlugin(session, engine);

            // Hostile twin: the same engine file, but not started by its setup program.
            TrustActor looseEngine = session.StartSigned(8912, InnoEngine);
            session.WriteFile(looseEngine, @"C:\Users\admin\AppData\Local\Temp\is-8RY3E.tmp\helper.dll");
            session.LoadModule(looseEngine, @"C:\Users\admin\AppData\Local\Temp\is-8RY3E.tmp\helper.dll", signatureLevel: 1);
            Assert.True(session.Trust(looseEngine).IsMixedTrustLineage);
        }

        // An unsigned setup gains nothing.
        using (TrustSession session = CreateTrustSession())
        {
            TrustActor unsignedSetup = session.Start(8920, SetupPath);
            session.ReportImage(unsignedSetup, [.. unsignedPe, .. NsisOverlay]);
            session.WriteFile(unsignedSetup, NsisPlugin);
            session.LoadModule(unsignedSetup, NsisPlugin, signatureLevel: 1);
            AssertUnsigned(session.Trust(unsignedSetup));
            Assert.False(session.Trust(unsignedSetup).HasOwnInstallerPlugin);
        }
    }

    [Theory]
    [InlineData("Created", @"C:\Users\admin\AppData\Local\Temp\nsk4A2B.tmp\System.dll")]
    [InlineData("Modified", @"C:\Users\admin\AppData\Local\Temp\nsk4A2B.tmp\System.dll")]
    [InlineData("Renamed", @"C:\Users\admin\AppData\Local\Temp\nsk4A2B.tmp\System.dll")]
    [InlineData("Renamed", @"C:\Users\admin\AppData\Local\Temp\nsk4A2B.tmp")]
    [InlineData("Renamed", @"C:\Users\admin\AppData\Local\Temp")]
    [InlineData("Created", @"C:\Users\admin\AppData\Local\Temp\NSK4A2~1.TMP\System.dll")]
    public void SetupPluginTouchedByAnotherProcessIsStillSideloading(string action, string path)
    {
        const string Plugin = @"C:\Users\admin\AppData\Local\Temp\nsk4A2B.tmp\System.dll";
        using TrustSession session = CreateTrustSession();
        TrustActor setup = session.StartSigned(8950, @"C:\Users\admin\Downloads\setup.exe", overlay: NsisOverlay);
        TrustActor other = session.Start(8951, @"C:\Users\admin\Downloads\dropper.exe");
        session.WriteFile(setup, Plugin);
        session.LoadModule(setup, Plugin, signatureLevel: 1);
        AssertOwnPlugin(session, setup);

        session.WriteFile(other, path, action, oldPath: action == "Renamed" ? @"C:\Users\Public\staged" : null);
        Assert.True(session.Trust(setup).IsMixedTrustLineage);
        Assert.True(session.Trust(setup).DampingRevoked);
        Assert.False(session.Trust(setup).HasOwnInstallerPlugin);
    }

    [Fact]
    public void UnsignedModuleOutsideTheSetupsOwnFolderIsStillSideloading()
    {
        byte[] unsignedPe = BuildMinimalPe32PlusImage(4096);
        const string SetupPath = @"C:\Users\admin\Downloads\setup.exe";
        const string NsisPlugin = @"C:\Users\admin\AppData\Local\Temp\nsk4A2B.tmp\System.dll";
        string[] otherPlaces =
        [
            @"C:\Users\admin\Downloads\version.dll",
            @"C:\Users\admin\AppData\Local\Temp\version.dll",
            @"C:\Users\admin\AppData\Local\Temp\unpacked\System.dll",
            @"C:\Users\admin\AppData\Local\Temp\unpacked\nsk4A2B.tmp\System.dll",
            @"C:\Users\admin\AppData\Local\Temp\is-7QX2D.tmp\helper.dll",
            @"C:\ProgramData\nsk4A2B.tmp\System.dll",
        ];
        foreach (string module in otherPlaces)
        {
            using TrustSession session = CreateTrustSession();
            TrustActor setup = session.StartSigned(8960, SetupPath, overlay: NsisOverlay);
            session.WriteFile(setup, module);
            session.LoadModule(setup, module, signatureLevel: 1);
            Assert.True(session.Trust(setup).IsMixedTrustLineage, module);
        }

        // A signed program that is no setup program does not become one by using such a folder.
        using (TrustSession session = CreateTrustSession())
        {
            TrustActor app = session.StartSigned(8961, @"C:\Users\admin\Downloads\vendor-tool.exe");
            session.WriteFile(app, NsisPlugin);
            session.LoadModule(app, NsisPlugin, signatureLevel: 1);
            Assert.True(session.Trust(app).IsMixedTrustLineage);
        }

        // Patched signed code is worse than unsigned code.
        using (TrustSession session = CreateTrustSession())
        {
            byte[] patched = session.SignAsVendor(unsignedPe);
            patched[0x300] ^= 0xFF;
            TrustActor setup = session.StartSigned(8962, SetupPath, overlay: NsisOverlay);
            session.WriteFile(setup, NsisPlugin);
            session.LoadModule(setup, NsisPlugin, signatureLevel: 1);
            AssertOwnPlugin(session, setup);
            session.ReportImage(setup, patched, modulePath: NsisPlugin);
            Assert.True(session.Trust(setup).IsMixedTrustLineage);
        }

        // Without complete file events nobody can say who wrote the plug-in.
        using (TrustSession session = CreateTrustSession())
        {
            TrustActor setup = session.StartSigned(8963, SetupPath, overlay: NsisOverlay);
            session.WriteFile(setup, NsisPlugin);
            session.LoadModule(setup, NsisPlugin, signatureLevel: 1);
            session.Send(drops: new TelemetryCategoryDropDelta(FileMutationDropped: 1));
            Assert.True(session.Trust(setup).IsMixedTrustLineage);
        }
    }

    // ---------- Helpers ----------

    private static ReadOnlySpan<byte> NsisOverlay => "\0\0\0\0NullsoftInst"u8;

    private static ReadOnlySpan<byte> InnoOverlay => "Inno Setup Setup Data (6"u8;

    private static void AssertOwnPlugin(TrustSession session, TrustActor setup)
    {
        ProcessTrustSnapshot trust = session.Trust(setup);
        Assert.True(trust.SignatureValid);
        Assert.True(trust.HasOwnInstallerPlugin);
        Assert.False(trust.IsMixedTrustLineage);
        Assert.False(trust.DampingRevoked);
        Assert.False(session.IsDamped(setup));
    }

    private static void AssertUnsigned(ProcessTrustSnapshot trust)
    {
        Assert.Equal(ImageSignatureTrustTier.Unsigned, trust.TrustTier);
        Assert.False(trust.IsSystemPathUnverified);
        Assert.True(trust.DampingRevoked);
    }

    private static TelemetryProcessRecord CreateProcessRecord(
        TrustActor process,
        TrustActor parent = default,
        int creatorProcessId = 0) =>
        new(
            process.ProcessId,
            parent.ProcessId,
            Path.GetFileName(process.ImagePath),
            process.ImagePath,
            CommandLine: null,
            DateTimeOffset.UtcNow,
            ProcessStartKey: process.ProcessStartKey,
            ParentProcessStartKey: parent.ProcessStartKey,
            CreatorProcessId: creatorProcessId);

    private static TelemetryFileEvent CreateWriteEvent(
        TrustActor writer,
        string path,
        string action = "Created",
        string? oldPath = null,
        long sequence = 1) =>
        new(
            sequence,
            DateTimeOffset.UtcNow,
            action,
            path,
            Path.GetFileName(writer.ImagePath),
            writer.ProcessId,
            OldPath: oldPath,
            ProcessStartKey: writer.ProcessStartKey);

    private static TelemetryStructuredEtwEvent CreateModuleLoad(
        TrustActor process,
        string modulePath,
        byte signatureLevel,
        long sequence = 1) =>
        new(
            sequence,
            DateTimeOffset.UtcNow,
            TelemetryStructuredEtwKind.ModuleLoad,
            process.ProcessId,
            process.ProcessStartKey,
            Path.GetFileName(process.ImagePath),
            "ModuleLoad",
            modulePath,
            Detail: null,
            SignatureLevel: signatureLevel);

    private static GuestProcessImageSignatureEvent InspectImage(
        TrustActor process,
        byte[] peBytes,
        string? modulePath = null,
        long hashBudgetBytes = PeStaticInspector.DefaultSandboxHashBudgetBytes)
    {
        using var stream = new MemoryStream(peBytes, writable: false);
        PeStaticInspectionResult inspected = PeStaticInspector.InspectStream(
            stream,
            ref hashBudgetBytes,
            cancellationToken: TestContext.Current.CancellationToken);
        return new GuestProcessImageSignatureEvent(
            process.ProcessId,
            process.ProcessStartKey,
            modulePath ?? process.ImagePath,
            inspected.FileSizeBytes,
            inspected.HeaderIdentity.TimeDateStamp,
            inspected.HeaderIdentity.SizeOfImage,
            inspected.HeaderIdentity.CheckSum,
            modulePath is null ? GuestImageHeaderMatchState.LiveHeaderMatched : GuestImageHeaderMatchState.NotChecked,
            inspected.Flags,
            inspected.VersionProfile.Marker,
            inspected.AuthentihashSha256Hex,
            inspected.CertBlobSha256Hex,
            inspected.EmbeddedPkcs7Der,
            inspected.VersionProfile.CompanyName,
            inspected.VersionProfile.ProductName,
            inspected.VersionProfile.OriginalFileName,
            DateTimeOffset.UtcNow,
            modulePath is null ? GuestImageKind.ProcessExe : GuestImageKind.LoadedModule);
    }

    private TrustSession CreateTrustSession() => new(Path.Combine(_tempRoot, Guid.NewGuid().ToString("N")));

    private readonly record struct TrustActor(int ProcessId, ulong ProcessStartKey, string ImagePath);

    /// <summary>
    /// A detection pipeline fed with guest batches, one event at a time, so that arrival order is explicit.
    /// Signature results are produced by inspecting real PE bytes and verified against a test root.
    /// </summary>
    private sealed class TrustSession : IDisposable
    {
        private readonly RSA _rootKey = RSA.Create(2048);
        private readonly RSA _leafKey = RSA.Create(2048);
        private readonly X509Certificate2 _rootCa;
        private readonly X509Certificate2 _leaf;
        private readonly ModelProtocolClients _clients = new();
        private readonly SandboxDetectionPipeline _pipeline;
        private long _timestamp = Stopwatch.Frequency;
        private long _sequence;

        public TrustSession(string root)
        {
            Directory.CreateDirectory(root);
            _rootCa = CreateTestRootCa(_rootKey, "CN=Trust Session Root");
            _leaf = CreateIssuedCodeSigningCert(_leafKey, "CN=Vendor, O=Vendor", _rootCa, _rootKey);
            Table = new ProcessTrustTable(() => _timestamp);
            _pipeline = new SandboxDetectionPipeline(
                "trust-session",
                "trust-session",
                ownerSid: null,
                new RulePackManager(root, NullLogger.Instance),
                new ModelVaultStore(root, _clients, NullLogger.Instance),
                _clients,
                new NeroReportEngine(_clients),
                NullLogger.Instance,
                timestampProvider: () => _timestamp,
                processTrustTable: Table,
                authenticodeVerifier: new HostAuthenticodeVerifier(testCustomTrustRootsDer: [_rootCa.RawData]));
        }

        public ProcessTrustTable Table { get; }

        public byte[] SignAsVendor(byte[] unsignedPe) => EmbedAuthenticodeSignature(unsignedPe, _leaf, _leafKey, [_rootCa]);

        public void Advance(TimeSpan elapsed) => _timestamp += (long)(elapsed.TotalSeconds * Stopwatch.Frequency);

        public TrustActor Start(
            int processId,
            string imagePath,
            TrustActor parent = default,
            int creatorProcessId = 0,
            ulong? startKey = null)
        {
            var actor = new TrustActor(processId, startKey ?? (ulong)processId * 10ul, imagePath);
            Send(processes: [CreateProcessRecord(actor, parent, creatorProcessId)]);
            return actor;
        }

        public TrustActor StartSigned(
            int processId,
            string imagePath,
            TrustActor parent = default,
            int creatorProcessId = 0,
            ReadOnlySpan<byte> overlay = default)
        {
            TrustActor actor = Start(processId, imagePath, parent, creatorProcessId);
            ReportImage(actor, SignAsVendor([.. BuildMinimalPe32PlusImage(4096), .. overlay]));
            Assert.Equal(ImageSignatureTrustTier.TrustedVendor, Trust(actor).TrustTier);
            return actor;
        }

        public void WriteFile(TrustActor writer, string path, string action = "Created", string? oldPath = null) =>
            Send(files: [CreateWriteEvent(writer, path, action, oldPath, ++_sequence)]);

        public void LoadModule(TrustActor process, string modulePath, byte signatureLevel) =>
            Send(etw: [CreateModuleLoad(process, modulePath, signatureLevel, ++_sequence)]);

        public void ReportImage(
            TrustActor process,
            byte[] peBytes,
            string? modulePath = null,
            long hashBudgetBytes = PeStaticInspector.DefaultSandboxHashBudgetBytes) =>
            Send(images: [InspectImage(process, peBytes, modulePath, hashBudgetBytes)]);

        /// <summary>Lets <paramref name="process"/> list the credential vault and returns the rules that reported it.</summary>
        public IReadOnlyList<string> EnumerateVault(TrustActor process) =>
            Send(apis:
            [
                new TelemetryApiEvent(
                    ++_sequence,
                    DateTimeOffset.UtcNow,
                    0x0509u,
                    "CryptoTls",
                    "VaultEnumerateItems",
                    "vaultcli.dll",
                    "vault=web",
                    "0x0",
                    Path.GetFileName(process.ImagePath),
                    process.ProcessId,
                    ThreadId: process.ProcessId + 1,
                    process.ProcessStartKey,
                    1u),
            ]);

        public ProcessTrustSnapshot Trust(TrustActor process)
        {
            ProcessTrustSnapshot? trust = Table.TryGetProcessTrust(process.ProcessId, process.ProcessStartKey);
            Assert.NotNull(trust);
            return trust;
        }

        public bool IsDamped(TrustActor process) =>
            EvaluateInstallerNoise(Table, process.ProcessId, process.ProcessStartKey, process.ImagePath).IsDamped;

        /// <summary>Returns the rules that matched.</summary>
        public IReadOnlyList<string> Send(
            IReadOnlyList<TelemetryProcessRecord>? processes = null,
            IReadOnlyList<TelemetryFileEvent>? files = null,
            IReadOnlyList<TelemetryStructuredEtwEvent>? etw = null,
            IReadOnlyList<GuestProcessImageSignatureEvent>? images = null,
            IReadOnlyList<TelemetryApiEvent>? apis = null,
            TelemetryCategoryDropDelta? drops = null)
        {
            DetectionBatchOutput output = _pipeline.EvaluateGuestBatch(new GuestTelemetryBatch(
                ++_sequence,
                processes ?? [],
                files ?? [],
                [],
                [],
                CategoryDropDelta: drops,
                ProcessImageSignatures: images,
                StructuredEtwEvents: etw,
                ApiEvents: apis));
            return [.. output.Findings.Select(static finding => finding.RuleId)];
        }

        public void Dispose()
        {
            _clients.Dispose();
            _leaf.Dispose();
            _rootCa.Dispose();
            _leafKey.Dispose();
            _rootKey.Dispose();
        }
    }

    /// <summary>The telemetry side of the service over one data folder, which outlives a restart of the service.</summary>
    private sealed class TelemetryHost : IAsyncDisposable
    {
        private readonly SandvisorConfigStore _configStore;
        private readonly HcnNetworkManager _hcn = new();
        private readonly WarmStandbyPool _standby;
        private readonly GuestControlClient _guestClient = new();
        private readonly SandboxRuntimeCoordinator _runtime;
        private long _sequence;

        public TelemetryHost(string root)
        {
            _configStore = new SandvisorConfigStore(root);
            _configStore.EnsureDirectoryStructure();
            var hcs = new HcsComputeManager();
            var vhdx = new VhdxManager();
            _standby = new WarmStandbyPool(_configStore, hcs, _hcn, vhdx);
            _runtime = new SandboxRuntimeCoordinator(
                _configStore, hcs, _hcn, vhdx, _standby, _guestClient, NullLogger.Instance);
            Coordinator = new SandboxTelemetryCoordinator(_configStore, _guestClient, _runtime);
        }

        public SandboxTelemetryCoordinator Coordinator { get; private set; }

        public SandboxTelemetryDatabase OpenDatabase(string sandboxId) =>
            new(sandboxId, sandboxId, SandboxTelemetryDatabase.GetDatabasePath(_configStore.DataRootPath, sandboxId));

        public void RestartService()
        {
            Coordinator.Dispose();
            Coordinator = new SandboxTelemetryCoordinator(_configStore, _guestClient, _runtime);
        }

        public void Merge(
            string sandboxId,
            Guid? vmId,
            bool isResuming = false,
            IReadOnlyList<TelemetryProcessRecord>? processes = null,
            IReadOnlyList<TelemetryFileEvent>? files = null,
            IReadOnlyList<TelemetryStructuredEtwEvent>? etw = null,
            IReadOnlyList<GuestProcessImageSignatureEvent>? images = null,
            string? agentInstanceId = null) =>
            Coordinator.MergeGuestBatch(
                sandboxId,
                sandboxId,
                new GuestTelemetryBatch(
                    ++_sequence,
                    processes ?? [],
                    files ?? [],
                    [],
                    [],
                    AgentInstanceId: agentInstanceId,
                    ProcessImageSignatures: images,
                    StructuredEtwEvents: etw),
                vmId,
                isResumingSavedState: isResuming);

        public ProcessTrustSnapshot? FindTrust(string sandboxId, TrustActor process) =>
            Coordinator.TryGetProcessTrustTable(sandboxId, out ProcessTrustTable? table)
                ? table!.TryGetProcessTrust(process.ProcessId, process.ProcessStartKey)
                : null;

        public ProcessTrustSnapshot Trust(string sandboxId, TrustActor process)
        {
            ProcessTrustSnapshot? trust = FindTrust(sandboxId, process);
            Assert.NotNull(trust);
            return trust;
        }

        public async ValueTask DisposeAsync()
        {
            Coordinator.Dispose();
            await _standby.DisposeAsync();
            _hcn.Dispose();
            _configStore.Dispose();
        }
    }

    // Just above the 64 MiB limit that applies to everything except main programs.
    private const int LargeProgramPayloadBytes = 65 * 1024 * 1024;

    private static async Task<GuestProcessImageSignatureEvent> InspectWithWorkerAsync(
        GuestImageSignatureWorker worker,
        SemaphoreSlim completed,
        int processId,
        ulong processStartKey,
        string imagePath,
        GuestImageKind imageKind = GuestImageKind.ProcessExe)
    {
        Assert.True(worker.Enqueue(processId, processStartKey, imagePath, DateTimeOffset.UtcNow, imageKind));
        Assert.True(await completed.WaitAsync(TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken));
        List<GuestProcessImageSignatureEvent>? batch = worker.DrainCompletedBatch(16, 1024 * 1024);
        Assert.NotNull(batch);
        return Assert.Single(batch);
    }

    private static TrustDampingDecision EvaluateInstallerNoise(
        ProcessTrustTable table,
        int processId,
        ulong processStartKey,
        string imagePath) =>
        table.EvaluateDamping(new TrustDampingContext(
            processId,
            processStartKey,
            imagePath,
            "Generic.Installer.TempDrop",
            "InstallerTempDrop",
            AstaRuleLayer.Generic,
            TelemetrySignalSeverity.Low));

    private static string ResolveRealEmbeddedSignedWindowsBinary()
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string[] candidates =
        [
            Path.Combine(winDir, "explorer.exe"),
            Path.Combine(sys32, "consent.exe"),
            Path.Combine(sys32, "msiexec.exe"),
            Path.Combine(sys32, "svchost.exe"),
            Path.Combine(sys32, "cmd.exe"),
            Path.Combine(sys32, "ntdll.dll"),
            Path.Combine(sys32, "kernel32.dll"),
            Path.Combine(sys32, "WindowsPowerShell", "v1.0", "powershell.exe"),
        ];

        for (int i = 0; i < candidates.Length; i++)
        {
            string candidate = candidates[i];
            if (!File.Exists(candidate))
            {
                continue;
            }

            PeStaticInspectionResult inspected = PeTestHelper.InspectFile(candidate);
            if (inspected.IsPe && inspected.HasEmbeddedSignature && !inspected.IsUnsigned)
            {
                return candidate;
            }
        }

        // Fallback: scan System32 executables for any embedded-signed Microsoft binary.
        foreach (string exe in Directory.EnumerateFiles(sys32, "*.exe"))
        {
            PeStaticInspectionResult inspected = PeTestHelper.InspectFile(exe);
            if (inspected.IsPe && inspected.HasEmbeddedSignature && !inspected.IsUnsigned)
            {
                return exe;
            }
        }

        throw new InvalidOperationException("No embedded-signed Windows system binary was found on this host.");
    }

    private static PeStaticInspectionResult InspectBytes(byte[] peBytes)
    {
        using var ms = new MemoryStream(peBytes, writable: false);
        return PeStaticInspector.InspectStream(ms);
    }

    private static GuestProcessImageSignatureEvent BuildSyntheticGuestSigEvent(
        int pid,
        ulong startKey,
        string path,
        string? authentihash,
        PeStaticAnomalies flags = PeStaticAnomalies.None) =>
        new(
            ProcessId: pid,
            ProcessStartKey: startKey,
            ImagePath: path,
            FileSizeBytes: 512_000,
            TimeDateStamp: 0x67000001u,
            SizeOfImage: 0x00020000u,
            CheckSum: 0x00012345u,
            LiveHeaderState: GuestImageHeaderMatchState.LiveHeaderMatched,
            StaticFlags: flags,
            Marker: PeInstallerRuntimeMarker.None,
            AuthentihashSha256Hex: authentihash,
            CertBlobSha256Hex: authentihash is not null ? new string('c', 64) : null,
            EmbeddedPkcs7Der: null,
            CompanyName: null,
            ProductName: null,
            OriginalFileName: null,
            ObservedAtUtc: DateTimeOffset.UtcNow);

    private static byte[] BuildMinimalPe32PlusImage(int textPayloadBytes)
    {
        const int PeOffset = 0x80;
        const int SizeOfOptionalHeader = 0xF0;
        const int SizeOfHeaders = 0x200;
        int alignedRawSize = (textPayloadBytes + 0x1FF) & ~0x1FF;
        int totalLength = SizeOfHeaders + alignedRawSize;
        byte[] image = new byte[totalLength];

        // DOS header
        image[0] = (byte)'M';
        image[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(0x3C, 4), PeOffset);

        // PE signature + COFF header
        image[PeOffset] = (byte)'P';
        image[PeOffset + 1] = (byte)'E';
        int coff = PeOffset + 4;
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(coff + 0, 2), 0x8664); // AMD64
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(coff + 2, 2), 1); // NumberOfSections
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(coff + 4, 4), 0x67001234u); // TimeDateStamp
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(coff + 16, 2), SizeOfOptionalHeader);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(coff + 18, 2), 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

        // PE32+ Optional Header
        int opt = coff + 20;
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(opt + 0, 2), 0x020B); // PE32+
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(opt + 32, 4), 0x1000u); // SectionAlignment
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(opt + 36, 4), 0x200u); // FileAlignment
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(opt + 56, 4), (uint)(0x1000 + ((alignedRawSize + 0xFFF) & ~0xFFF))); // SizeOfImage
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(opt + 60, 4), SizeOfHeaders);
        BinaryPrimitives.WriteUInt16LittleEndian(image.AsSpan(opt + 68, 2), 3); // Windows CUI
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(opt + 108, 4), 16u); // NumberOfRvaAndSizes

        // Section Header: .text
        int sec = opt + SizeOfOptionalHeader;
        ".text"u8.CopyTo(image.AsSpan(sec, 5));
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(sec + 8, 4), (uint)textPayloadBytes);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(sec + 12, 4), 0x1000u);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(sec + 16, 4), (uint)alignedRawSize);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(sec + 20, 4), SizeOfHeaders);
        BinaryPrimitives.WriteUInt32LittleEndian(image.AsSpan(sec + 36, 4), 0x60000020u);

        // Deterministic payload bytes in .text
        for (int i = 0; i < Math.Min(alignedRawSize, 4096); i++)
        {
            image[SizeOfHeaders + i] = (byte)((i * 31 + 7) & 0xFF);
        }

        return image;
    }

    private static byte[] EmbedAuthenticodeSignature(
        byte[] unsignedPe,
        X509Certificate2 signingCert,
        RSA signingKey,
        X509Certificate2[]? extraCerts = null,
        byte[]? intraEntryTrailingBytes = null)
    {
        // Compute authentic SHA-256 Authentihash of unsigned PE (excluding CheckSum @ 0xD8 and SecurityDir @ 0x128).
        const int PeOffset = 0x80;
        const int OptOffset = PeOffset + 24;
        const int CheckSumOffset = OptOffset + 64;
        const int SecurityDirOffset = OptOffset + 144;

        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hasher.AppendData(unsignedPe, 0, CheckSumOffset);
        hasher.AppendData(unsignedPe, CheckSumOffset + 4, SecurityDirOffset - (CheckSumOffset + 4));
        hasher.AppendData(unsignedPe, SecurityDirOffset + 8, unsignedPe.Length - (SecurityDirOffset + 8));
        byte[] authentihash = hasher.GetHashAndReset();

        // Build valid ASN.1 SpcIndirectDataContent.
        byte[] spcContent = BuildSpcIndirectDataContent(authentihash);
        var contentInfo = new ContentInfo(new Oid(SpcIndirectDataContentOid), spcContent);
        var signedCms = new SignedCms(contentInfo, detached: false);
        using X509Certificate2 certWithKey = signingCert.HasPrivateKey
            ? X509CertificateLoader.LoadPkcs12(signingCert.Export(X509ContentType.Pfx), null)
            : signingCert.CopyWithPrivateKey(signingKey);
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, certWithKey)
        {
            DigestAlgorithm = new Oid(Sha256Oid),
            IncludeOption = X509IncludeOption.EndCertOnly,
        };
        if (extraCerts is { Length: > 0 })
        {
            for (int i = 0; i < extraCerts.Length; i++)
            {
                signer.Certificates.Add(extraCerts[i]);
            }
        }

        signedCms.ComputeSignature(signer);
        byte[] pkcs7Der = signedCms.Encode();

        // Build WIN_CERTIFICATE (8-byte header + pkcs7Der + optional intra-entry trailing bytes, padded to 8 bytes).
        int trailingLen = intraEntryTrailingBytes?.Length ?? 0;
        int rawEntryLen = 8 + pkcs7Der.Length + trailingLen;
        int alignedEntryLen = (rawEntryLen + 7) & ~7;
        byte[] certTable = new byte[alignedEntryLen];
        BinaryPrimitives.WriteUInt32LittleEndian(certTable.AsSpan(0, 4), (uint)alignedEntryLen);
        BinaryPrimitives.WriteUInt16LittleEndian(certTable.AsSpan(4, 2), 0x0200); // WIN_CERT_REVISION_2_0
        BinaryPrimitives.WriteUInt16LittleEndian(certTable.AsSpan(6, 2), 0x0002); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
        pkcs7Der.CopyTo(certTable, 8);
        if (trailingLen > 0)
        {
            intraEntryTrailingBytes!.CopyTo(certTable, 8 + pkcs7Der.Length);
        }

        int certOffset = (unsignedPe.Length + 7) & ~7;
        byte[] signedPe = new byte[certOffset + certTable.Length];
        unsignedPe.CopyTo(signedPe, 0);
        certTable.CopyTo(signedPe, certOffset);

        BinaryPrimitives.WriteUInt32LittleEndian(signedPe.AsSpan(SecurityDirOffset, 4), (uint)certOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(signedPe.AsSpan(SecurityDirOffset + 4, 4), (uint)certTable.Length);
        uint checksum = PeAuthenticodeStripper.ComputePeCheckSum(signedPe, CheckSumOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(signedPe.AsSpan(CheckSumOffset, 4), checksum);

        return signedPe;
    }

    private static byte[] BuildSpcIndirectDataContent(byte[] sha256Digest)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            // SpcAttributeTypeAndOptionalValue
            using (writer.PushSequence())
            {
                writer.WriteObjectIdentifier(SpcPeImageDataObjId);
                writer.WriteNull();
            }

            // DigestInfo
            using (writer.PushSequence())
            {
                using (writer.PushSequence())
                {
                    writer.WriteObjectIdentifier(Sha256Oid);
                    writer.WriteNull();
                }

                writer.WriteOctetString(sha256Digest);
            }
        }

        return writer.Encode();
    }

    private static byte[] BuildOmahaTlv(string queryAscii)
    {
        byte[] magic = "Gact2.0Omaha"u8.ToArray();
        byte[] query = Encoding.ASCII.GetBytes(queryAscii);
        byte[] buf = new byte[magic.Length + 2 + query.Length];
        magic.CopyTo(buf, 0);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(magic.Length, 2), (ushort)query.Length);
        query.CopyTo(buf, magic.Length + 2);
        return buf;
    }

    private static X509Certificate2 CreateSelfSignedCodeSigningCert(RSA key, string subjectDn)
    {
        var req = new CertificateRequest(subjectDn, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(CodeSigningEkuOid)], false));
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    private static X509Certificate2 CreateTestRootCa(RSA rootKey, string subjectDn)
    {
        var req = new CertificateRequest(subjectDn, rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
    }

    private static X509Certificate2 CreateIssuedCodeSigningCert(
        RSA leafKey,
        string subjectDn,
        X509Certificate2 issuerCert,
        RSA issuerKey)
    {
        var req = new CertificateRequest(subjectDn, leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(CodeSigningEkuOid)], false));
        byte[] serial = new byte[12];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;
        using X509Certificate2 issuerWithKey = issuerCert.HasPrivateKey
            ? X509CertificateLoader.LoadPkcs12(issuerCert.Export(X509ContentType.Pfx), null)
            : issuerCert.CopyWithPrivateKey(issuerKey);
        return req.Create(
            issuerWithKey,
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddYears(1),
            serial);
    }

    private static byte[] BuildUncompressedUnknownSubBlockBatch(GuestTelemetryBatch batch)
    {
        // Encode a tiny batch with 1 small Tag 7 cert blob, decompress if needed, then rewrite Tag 7 -> Tag 250.
        GuestProcessImageSignatureEvent smallSig = batch.ProcessImageSignatures![0] with
        {
            EmbeddedPkcs7Der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02],
        };
        GuestTelemetryBatch smallBatch = batch with { ProcessImageSignatures = [smallSig] };
        byte[] encoded = TelemetryStreamProtocol.EncodePayload(
            new TelemetryStreamFrame(TelemetryStreamFrameKind.Batch, TelemetryStreamBatchFlags.None, Batch: smallBatch));

        byte[] rawBody;
        if (encoded[0] == 1)
        {
            using var msIn = new MemoryStream(encoded, 1, encoded.Length - 1, writable: false);
            using var deflate = new System.IO.Compression.DeflateStream(msIn, System.IO.Compression.CompressionMode.Decompress);
            using var msOut = new MemoryStream();
            deflate.CopyTo(msOut);
            rawBody = msOut.ToArray();
        }
        else
        {
            rawBody = encoded[1..];
        }

        // Locate "SVE2" magic (0x53564532 LE -> bytes 32 45 56 53) and replace sub-block kind 7 with unknown kind 250.
        byte[] magicBytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(magicBytes, TelemetryStreamProtocol.ExtensionTrailerMagic);
        int magicIdx = rawBody.AsSpan().LastIndexOf(magicBytes);
        Assert.True(magicIdx > 0, "Expected SVE2 extension trailer magic in encoded batch.");

        // After magic(4) + version(1) + subBlockCount(4) lies first subBlockKind byte (7).
        int kindOffset = magicIdx + 4 + 1 + 4;
        Assert.Equal((byte)7, rawBody[kindOffset]);
        rawBody[kindOffset] = 250;

        byte[] result = new byte[1 + rawBody.Length];
        result[0] = 0; // CompressionNone
        rawBody.CopyTo(result, 1);
        return result;
    }

    /// <summary>Ends early, or runs a callback once, when reading reaches an offset.</summary>
    private sealed class InterruptingReadStream(byte[] content, long interruptAtOffset, Action? onInterrupt)
        : MemoryStream(content, writable: false)
    {
        private bool _interrupted;

        public override int Read(byte[] buffer, int offset, int count)
        {
            // The certificate table at the end is read before hashing starts and must stay readable.
            if (Position >= interruptAtOffset && Position < Length - (1024 * 1024))
            {
                if (onInterrupt is null)
                {
                    return 0;
                }

                if (!_interrupted)
                {
                    _interrupted = true;
                    onInterrupt();
                }
            }

            return base.Read(buffer, offset, count);
        }
    }

    private sealed class CountingReadStream(Stream inner) : Stream
    {
        private readonly Stream _inner = inner;

        public long TotalBytesRead { get; private set; }

        public override bool CanRead => _inner.CanRead;

        public override bool CanSeek => _inner.CanSeek;

        public override bool CanWrite => false;

        public override long Length => _inner.Length;

        public override long Position
        {
            get => _inner.Position;
            set => _inner.Position = value;
        }

        public override void Flush() => _inner.Flush();

        public override int Read(byte[] buffer, int offset, int count)
        {
            int read = _inner.Read(buffer, offset, count);
            if (read > 0)
            {
                TotalBytesRead += read;
            }

            return read;
        }

        public override int Read(Span<byte> buffer)
        {
            int read = _inner.Read(buffer);
            if (read > 0)
            {
                TotalBytesRead += read;
            }

            return read;
        }

        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
