using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Orchestration;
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

        PeStaticInspectionResult staticResult = PeStaticInspector.InspectFile(signedBinary);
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
        PeStaticInspectionResult inspected = PeStaticInspector.InspectStream(countingStream, ref sandboxBudget);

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
            PeStaticInspectionResult selfDisk = PeStaticInspector.InspectFile(currentExe);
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

    // ---------- Helpers ----------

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

            PeStaticInspectionResult inspected = PeStaticInspector.InspectFile(candidate);
            if (inspected.IsPe && inspected.HasEmbeddedSignature && !inspected.IsUnsigned)
            {
                return candidate;
            }
        }

        // Fallback: scan System32 executables for any embedded-signed Microsoft binary.
        foreach (string exe in Directory.EnumerateFiles(sys32, "*.exe"))
        {
            PeStaticInspectionResult inspected = PeStaticInspector.InspectFile(exe);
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
