using Sandvisor.Analysis;
using Sandvisor.Core.Models;
using Sandvisor.GuestAgent.Hooks;
using Sandvisor.Service.Detection;
using Xunit;

namespace Sandvisor.Tests.Integration;

public sealed class InspectorHookCatalogTests
{
    private const string GuestText = "private guest detail";

    [Fact]
    public void PackagedCatalogMatchesGuestNamesAndOnlyReviewedNativeCallsHaveResults()
    {
        int statusReports = 0;
        foreach (HookSpecManifestEntry entry in HookCoverageManifestGenerated.AllApis)
        {
            TelemetryApiEvent call = Call(entry.ApiId);
            HookFact fact = Assert.IsType<HookFact>(HookCatalog.Normalize(call));
            Assert.Equal(entry.ApiName, fact.Api);
            Assert.Equal(entry.Category == "Unhook" ? "Integrity" : entry.Category, fact.Category.ToString());
            Assert.DoesNotContain(GuestText, fact.ToString(), StringComparison.Ordinal);
            if (fact.Outcome == "success")
            {
                Assert.StartsWith("Nt", fact.Api, StringComparison.Ordinal);
                Assert.Equal("ntdll.dll", call.ModuleName);
                statusReports++;
            }
            else
            {
                Assert.Equal("unknown", fact.Outcome);
            }
        }
        Assert.Equal(70, statusReports);

        foreach (HookSignalManifestEntry entry in HookCoverageManifestGenerated.AllSignals)
        {
            (string code, string category, _) = HookMetadataGenerated.ResolveSignalMetadata(entry.SignalId);
            HookFact fact = Assert.IsType<HookFact>(HookCatalog.Normalize(Signal(code, category)));
            Assert.Equal(entry.SignalCode, fact.Api);
            Assert.Equal("unknown", fact.Outcome);
            Assert.Equal("unknown", fact.Trust);
        }
    }

    [Fact]
    public void SpoofedAndSyntheticIdentitiesNeverResolveEvenWithARealApiId()
    {
        TelemetryApiEvent call = Call((uint)SvApiId.NtProtectVirtualMemory);
        Assert.Null(HookCatalog.Normalize(call with { ApiName = "MemoryPayloadCapture" }));
        Assert.Null(HookCatalog.Normalize(call with { ApiId = 0, Source = TelemetrySource.LiveKernel }));
        Assert.Null(HookCatalog.Normalize(call with { ApiId = uint.MaxValue }));
        Assert.Null(HookCatalog.Normalize(call with { ModuleName = "NTDLL.DLL" }));
        Assert.Null(HookCatalog.Normalize(call with { ModuleName = null }));
        Assert.Null(HookCatalog.Normalize(call with { Category = "Process" }));
        Assert.Null(HookCatalog.Normalize(call with { Source = TelemetrySource.HostAudit }));
        TelemetrySecuritySignal signal = Signal("ScreenCapture", "Input");
        Assert.Null(HookCatalog.Normalize(signal with { SignalCode = "screencapture" }));
        Assert.Null(HookCatalog.Normalize(signal with { Category = "Integrity" }));
        Assert.Null(HookCatalog.Normalize(signal with { Source = TelemetrySource.LiveKernel }));
        Assert.Null(HookCatalog.Normalize(signal with { TrustLevel = TelemetryTrustLevel.HostVerified }));
    }

    [Fact]
    public void OnlyRecordedNativeResultsResolveAndCallerTiersRemainGuestClassifications()
    {
        TelemetryApiEvent call = Call((uint)SvApiId.NtDeleteFile);
        Assert.Equal(new HookFact("NtDeleteFile", HookCategory.File, "file.delete", "success", "app"),
            HookCatalog.Normalize(call));
        Assert.Equal(new HookFact("NtDeleteFile", HookCategory.File, "file.delete", "failure", "other"),
            HookCatalog.Normalize(call with { ReturnStatus = "0xC0000022", CallerTrustTier = 2 }));
        Assert.Equal("system", HookCatalog.Normalize(call with { CallerTrustTier = 0 })!.Trust);
        Assert.Equal("unknown", HookCatalog.Normalize(call with { CallerTrustTier = 99 })!.Trust);
        foreach (string? value in new[] { null, "", "0x00000103", "success", "0", "0x0000000\0" })
        {
            Assert.Equal("unknown", HookCatalog.Normalize(call with { ReturnStatus = value })!.Outcome);
        }
        foreach (SvApiId id in new[] { SvApiId.NtDelayExecution, SvApiId.NtTerminateProcess,
            SvApiId.NtContinue, SvApiId.NtContinueEx, SvApiId.DeleteFileW, SvApiId.HookInitialized })
        {
            Assert.Equal("unknown", HookCatalog.Normalize(Call((uint)id))!.Outcome);
        }
    }

    [Fact]
    public void RegistryOperationsPreserveKeyAndValueDistinctions()
    {
        Assert.Equal("registry.set", HookCatalog.Normalize(Call((uint)SvApiId.NtSetValueKey))!.Operation);
        Assert.Equal("registry.set", HookCatalog.Normalize(Call((uint)SvApiId.RegSetValueExW))!.Operation);
        Assert.Equal("registry.delete", HookCatalog.Normalize(Call((uint)SvApiId.NtDeleteValueKey))!.Operation);
        Assert.Equal("registry.deletekey", HookCatalog.Normalize(Call((uint)SvApiId.NtDeleteKey))!.Operation);
        Assert.Equal("registry.createkey", HookCatalog.Normalize(Call((uint)SvApiId.NtCreateKey))!.Operation);
    }

    private static TelemetryApiEvent Call(uint id)
    {
        (string name, string module) = HookMetadataGenerated.ResolveApiMetadata(id);
        string category = HookMetadataGenerated.FormatCategory((SvApiCategory)(id >> 8));
        return new(1, DateTimeOffset.UnixEpoch, id, category, name, module, GuestText, "0x00000000",
            GuestText, 51, ProcessStartKey: 123, CallerModule: GuestText, Detail: GuestText);
    }

    private static TelemetrySecuritySignal Signal(string code, string category) =>
        new(1, DateTimeOffset.UnixEpoch, code, category, TelemetrySignalSeverity.High,
            TelemetryTrustLevel.GuestReported, 80, GuestText, GuestText, GuestText, 51, 123, TelemetrySource.UserApiHook);
}
