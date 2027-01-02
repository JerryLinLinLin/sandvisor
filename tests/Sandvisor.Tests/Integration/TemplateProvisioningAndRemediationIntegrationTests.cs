using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent;
using Sandvisor.GuestAgent.Services;
using Sandvisor.GuestAgent.WinFsp;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;

namespace Sandvisor.Tests.Integration;

[SuppressMessage(
    "Naming",
    "CA1707:Identifiers should not contain underscores",
    Justification = "xUnit integration test naming convention.")]
public sealed class TemplateProvisioningAndRemediationIntegrationTests : ServiceOrchestratorTestBase
{
    [Fact]
    public async Task StageTemplateGuestEnvironmentProducesDistinctRandomizedLayoutsCredentialsAndUnattendPerTemplate()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        string hostStagingDir = Path.Combine(TempRoot, "tpl-stage-host");
        string windowsRootA = Path.Combine(TempRoot, "tpl-stage-root-a");
        string windowsRootB = Path.Combine(TempRoot, "tpl-stage-root-b");
        Directory.CreateDirectory(hostStagingDir);
        Directory.CreateDirectory(windowsRootA);
        Directory.CreateDirectory(windowsRootB);

        byte[] agentStubBytes = PeTestHelper.BuildMinimalUnsignedPeBytes("stub-template-guest-agent-pe");
        byte[] wintunStubBytes = "stub-template-wintun-dll"u8.ToArray();
        byte[] hevStubBytes = PeTestHelper.BuildMinimalUnsignedPeBytes("stub-template-hev-tunnel-exe");
        byte[] winFspMsiStubBytes = "stub-template-winfsp-msi"u8.ToArray();

        string hostAgentPath = Path.Combine(hostStagingDir, "Sandvisor.GuestAgent.exe");
        string hostWintunPath = Path.Combine(hostStagingDir, SandvisorConstants.WintunDllFileName);
        string hostHevPath = Path.Combine(hostStagingDir, SandvisorConstants.HevSocks5TunnelFileName);
        string hostWinFspMsiPath = Path.Combine(hostStagingDir, SandvisorConstants.WinFspInstallerFileName);

        await File.WriteAllBytesAsync(hostAgentPath, agentStubBytes, ct);
        await File.WriteAllBytesAsync(hostWintunPath, wintunStubBytes, ct);
        await File.WriteAllBytesAsync(hostHevPath, hevStubBytes, ct);
        await File.WriteAllBytesAsync(hostWinFspMsiPath, winFspMsiStubBytes, ct);

        StagedTemplateGuestEnvironment stagedA = await InvokeStageTemplateGuestEnvironmentToRootAsync(
            target: null,
            windowsRoot: windowsRootA,
            guestAgentBinaryPath: hostAgentPath,
            winFspMsiPath: hostWinFspMsiPath,
            processorArchitecture: "amd64",
            imageLanguage: "en-US",
            provisioningOptions: null,
            cancellationToken: ct);

        StagedTemplateGuestEnvironment stagedB = await InvokeStageTemplateGuestEnvironmentToRootAsync(
            target: null,
            windowsRoot: windowsRootB,
            guestAgentBinaryPath: hostAgentPath,
            winFspMsiPath: hostWinFspMsiPath,
            processorArchitecture: "amd64",
            imageLanguage: "zh-CN",
            provisioningOptions: new TemplateProvisioningOptions(GuestUsername: " Casey.dev-01 "),
            cancellationToken: ct);

        // Names that could break out of the SYSTEM setup scripts or collide with a Windows account never reach the disk.
        foreach (string rejectedUsername in new[] { "a'; calc; '", "a&calc", "%PATH%", "a b", "-dev", "dev.", "Administrator", "nul.txt", "dwm-team", "UMFD-1", "desktop.ini", "Benutzer", "沙盒", new string('a', 21) })
        {
            string rejectedRoot = Path.Combine(hostStagingDir, "rejected-username");
            await Assert.ThrowsAsync<ArgumentException>(() => InvokeStageTemplateGuestEnvironmentToRootAsync(
                target: null,
                windowsRoot: rejectedRoot,
                guestAgentBinaryPath: hostAgentPath,
                winFspMsiPath: hostWinFspMsiPath,
                processorArchitecture: "amd64",
                imageLanguage: "en-US",
                provisioningOptions: new TemplateProvisioningOptions(GuestUsername: rejectedUsername),
                cancellationToken: ct));
            Assert.False(Directory.Exists(rejectedRoot));
        }

        GuestEnvironmentLayout layoutA = stagedA.Layout;
        GuestEnvironmentLayout layoutB = stagedB.Layout;

        // 1. Both templates receive distinct randomized paths, service/pipe/ETW identities, computer names, and credentials.
        Assert.NotEqual(layoutA.GuestAgentDirectory, layoutB.GuestAgentDirectory, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestAgentFileName, layoutB.GuestAgentFileName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestAgentExecutablePath, layoutB.GuestAgentExecutablePath, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestAgentServiceName, layoutB.GuestAgentServiceName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestRailTrackerPipeName, layoutB.GuestRailTrackerPipeName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestEtwSessionName, layoutB.GuestEtwSessionName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestVpnDirectory, layoutB.GuestVpnDirectory, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestVpnTunnelFileName, layoutB.GuestVpnTunnelFileName, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestVpnTunnelExecutablePath, layoutB.GuestVpnTunnelExecutablePath, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestWinFspInstallDirectory, layoutB.GuestWinFspInstallDirectory, StringComparer.OrdinalIgnoreCase);
        Assert.NotEqual(layoutA.GuestComputerName, layoutB.GuestComputerName, StringComparer.OrdinalIgnoreCase);

        Assert.Equal(SandvisorConstants.DefaultGuestUsername, stagedA.GuestUsername);
        Assert.Equal("Casey.dev-01", stagedB.GuestUsername);
        Assert.False(string.IsNullOrWhiteSpace(stagedA.ProtectedPasswordBase64));
        Assert.False(string.IsNullOrWhiteSpace(stagedB.ProtectedPasswordBase64));
        Assert.NotEqual(stagedA.ProtectedPasswordBase64, stagedB.ProtectedPasswordBase64, StringComparer.Ordinal);

        string plainPasswordA = BaseImageBuilder.UnprotectPassword(stagedA.ProtectedPasswordBase64);
        string plainPasswordB = BaseImageBuilder.UnprotectPassword(stagedB.ProtectedPasswordBase64);
        Assert.Equal(24, plainPasswordA.Length);
        Assert.Equal(24, plainPasswordB.Length);
        Assert.NotEqual(plainPasswordA, plainPasswordB, StringComparer.Ordinal);

        // 2. Verify staged binaries, randomized WinFsp INSTALLDIR escaping, valid Unattend.xml, SetupComplete.cmd,
        //    and zero product-name leaks across both template roots.
        (string Root, StagedTemplateGuestEnvironment Staged, string PlainPassword, string ExpectedLanguage)[] stagedRoots =
        [
            (windowsRootA, stagedA, plainPasswordA, "en-US"),
            (windowsRootB, stagedB, plainPasswordB, "zh-CN"),
        ];

        XNamespace unattendNs = "urn:schemas-microsoft-com:unattend";

        foreach ((string root, StagedTemplateGuestEnvironment staged, string plainPassword, string expectedLanguage) in stagedRoots)
        {
            GuestEnvironmentLayout layout = staged.Layout;

            Assert.StartsWith("DESKTOP-", layout.GuestComputerName, StringComparison.Ordinal);
            Assert.Equal(15, layout.GuestComputerName.Length);
            Assert.All(
                layout.GuestComputerName[8..],
                ch => Assert.True(char.IsAsciiLetterUpper(ch) || char.IsAsciiDigit(ch)));
            Assert.False(string.IsNullOrWhiteSpace(layout.GuestVpnAdapterName));

            string stagedAgentPath = Path.Combine(
                root,
                GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(layout.GuestAgentExecutablePath));
            Assert.True(File.Exists(stagedAgentPath));
            Assert.Equal(agentStubBytes, await File.ReadAllBytesAsync(stagedAgentPath, ct));

            string stagedVpnDir = Path.Combine(
                root,
                GuestEnvironmentLayoutGenerator.ToRelativeVolumePath(layout.GuestVpnDirectory));
            string stagedVpnExePath = Path.Combine(stagedVpnDir, layout.GuestVpnTunnelFileName);
            string stagedWintunPath = Path.Combine(stagedVpnDir, SandvisorConstants.WintunDllFileName);
            Assert.True(File.Exists(stagedVpnExePath));
            Assert.Equal(hevStubBytes, await File.ReadAllBytesAsync(stagedVpnExePath, ct));
            Assert.True(File.Exists(stagedWintunPath));
            Assert.Equal(wintunStubBytes, await File.ReadAllBytesAsync(stagedWintunPath, ct));
            Assert.False(File.Exists(Path.Combine(stagedVpnDir, SandvisorConstants.HevSocks5TunnelFileName)));

            string windowsTempDir = Path.Combine(root, "Windows", "Temp");
            string stagedMsiPath = Assert.Single(Directory.GetFiles(windowsTempDir, "pkg_*.msi"));
            string stagedMsiGuestPath = $@"C:\Windows\Temp\{Path.GetFileName(stagedMsiPath)}";
            Assert.Equal(winFspMsiStubBytes, await File.ReadAllBytesAsync(stagedMsiPath, ct));

            string stagedProvisionPath = Assert.Single(Directory.GetFiles(windowsTempDir, "prov_*.cmd"));
            string provisionGuestPath = $@"C:\Windows\Temp\{Path.GetFileName(stagedProvisionPath)}";
            string provisionText = await File.ReadAllTextAsync(stagedProvisionPath, ct);

            string trimmedWinFspDir = layout.GuestWinFspInstallDirectory.TrimEnd('\\');
            Assert.Contains($"INSTALLDIR=\"{trimmedWinFspDir}\\\\\"", provisionText, StringComparison.Ordinal);
            Assert.Contains($"sc.exe create {layout.GuestAgentServiceName}", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--service-name {layout.GuestAgentServiceName}", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--pipe {layout.GuestRailTrackerPipeName}", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--etw-session {layout.GuestEtwSessionName}", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--vpn-exe \\\"{layout.GuestVpnTunnelExecutablePath}\\\"", provisionText, StringComparison.Ordinal);
            Assert.Contains($"--vpn-adapter {layout.GuestVpnAdapterName}", provisionText, StringComparison.Ordinal);

            string unattendPath = Path.Combine(root, "Windows", "Panther", "Unattend.xml");
            Assert.True(File.Exists(unattendPath));
            string unattendXml = await File.ReadAllTextAsync(unattendPath, ct);
            XDocument parsedUnattend = XDocument.Parse(unattendXml);

            Assert.Equal(
                layout.GuestComputerName,
                parsedUnattend.Descendants(unattendNs + "ComputerName").Single().Value);
            Assert.Equal(
                expectedLanguage,
                parsedUnattend.Descendants(unattendNs + "UILanguage").Single().Value);
            Assert.Equal(
                staged.GuestUsername,
                parsedUnattend.Descendants(unattendNs + "LocalAccount").Single().Element(unattendNs + "Name")?.Value);
            Assert.Equal(
                plainPassword,
                parsedUnattend.Descendants(unattendNs + "Password").Single().Element(unattendNs + "Value")?.Value);
            Assert.Contains(
                provisionGuestPath,
                parsedUnattend.Descendants(unattendNs + "RunSynchronousCommand").Single().Element(unattendNs + "Path")?.Value ?? string.Empty,
                StringComparison.Ordinal);

            string setupCompletePath = Path.Combine(root, "Windows", "Setup", "Scripts", "SetupComplete.cmd");
            Assert.True(File.Exists(setupCompletePath));
            string setupCompleteText = await File.ReadAllTextAsync(setupCompletePath, ct);

            // The account Windows creates, the password policy, the first-boot policy pass, and the GuestAgent
            // service must all target the same username.
            Assert.Contains($"Set-LocalUser -Name '{staged.GuestUsername}'", setupCompleteText, StringComparison.Ordinal);
            string initPolicyLine = Assert.Single(
                provisionText.Split("\r\n"),
                static line => line.Contains("--init-policy", StringComparison.Ordinal));
            Assert.Equal(staged.GuestUsername, GuestAgentOptions.Parse(initPolicyLine.Split(' ')).GuestUsername);
            string[] serviceRegistrationLines = [.. $"{provisionText}\r\n{setupCompleteText}"
                .Split("\r\n")
                .Where(static line => line.Contains("binPath=", StringComparison.Ordinal))];
            Assert.Equal(3, serviceRegistrationLines.Length);
            Assert.All(serviceRegistrationLines, line =>
            {
                int commandStart = line.IndexOf("binPath= \"", StringComparison.Ordinal) + "binPath= \"".Length;
                string serviceCommand = line[commandStart..line.IndexOf("\" start=", commandStart, StringComparison.Ordinal)];
                Assert.Equal(staged.GuestUsername, GuestAgentOptions.Parse(serviceCommand.Split(' ')).GuestUsername);
            });

            Assert.Contains($"call \"{provisionGuestPath}\"", setupCompleteText, StringComparison.Ordinal);
            Assert.Contains("del /f /q \"C:\\Windows\\Panther\\Unattend.xml\"", setupCompleteText, StringComparison.Ordinal);
            int deleteMsiIndex = setupCompleteText.IndexOf(
                $"del /f /q \"{stagedMsiGuestPath}\"",
                StringComparison.Ordinal);
            int deleteProvisionIndex = setupCompleteText.IndexOf(
                $"del /f /q \"{provisionGuestPath}\"",
                StringComparison.Ordinal);
            int startAgentIndex = setupCompleteText.IndexOf(
                $"sc.exe start {layout.GuestAgentServiceName}",
                StringComparison.Ordinal);
            Assert.True(deleteMsiIndex >= 0);
            Assert.True(deleteProvisionIndex >= 0);
            Assert.True(startAgentIndex > deleteMsiIndex);
            Assert.True(startAgentIndex > deleteProvisionIndex);
            Assert.Contains("del /f /q C:\\Windows\\Setup\\Scripts\\SetupComplete.cmd", setupCompleteText, StringComparison.Ordinal);

            foreach (string forbidden in ForbiddenGuestFingerprintTokens)
            {
                Assert.DoesNotContain(forbidden, unattendXml, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(forbidden, provisionText, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(forbidden, setupCompleteText, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Fact]
    public async Task AsyncTemplateBuildLifecycleEnforcesConcurrencyBaseDeleteGuardCancelCleanupCloneAndRedaction()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await StartServiceStackAsync(ct);
        await DisableWarmStandbyAsync(ct);

        BaseImageRecord baseImage = await SeedBaseImageAsync(
            "base-async-build",
            "Windows 11 Pro Async Base",
            ct,
            guestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);

        // 1. Gate an in-flight template build via TemplateProvisioningHook to test GetStatus progress,
        //    single-build concurrency guard, BaseImage delete guard, and CancelTemplateBuild disk cleanup.
        var hookEnteredTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var allowContinueTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        string? capturedCanceledVhdxPath = null;

        TemplateProvisioningHookOverride =
            async (_, templateVhdxPath, _, reportStep, buildCt) =>
            {
                Volatile.Write(ref capturedCanceledVhdxPath, templateVhdxPath);
                reportStep("TemplateStep.StagingGuest", 35, null, false);
                hookEnteredTcs.TrySetResult();
                await allowContinueTcs.Task.WaitAsync(buildCt).ConfigureAwait(false);
                GuestEnvironmentLayout layout = GuestEnvironmentLayoutGenerator.Generate();
                string protectedPwd = BaseImageBuilder.ProtectPassword($"GatedPass!{Guid.NewGuid():N}"[..20]);
                return new StagedTemplateGuestEnvironment(layout, SandvisorConstants.DefaultGuestUsername, protectedPwd);
            };

        try
        {
            IpcResponse startResp = await Client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.CreateTemplate,
                    CreateTemplate: new CreateTemplateRequest(
                        Name: "Canceled Draft Template",
                        Description: "Gated build to verify cancel cleanup",
                        BaseImageId: baseImage.Id),
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                ct);
            Assert.True(startResp.Success, startResp.ErrorMessage);
            Assert.NotNull(startResp.TemplateBuildProgress);
            Assert.False(startResp.TemplateBuildProgress.IsCompleted);
            Assert.Equal("Canceled Draft Template", startResp.TemplateBuildProgress.TargetName);

            await hookEnteredTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
            string? canceledVhdxPath = Volatile.Read(ref capturedCanceledVhdxPath);
            Assert.NotNull(canceledVhdxPath);
            Assert.False(string.IsNullOrWhiteSpace(canceledVhdxPath));
            Assert.True(File.Exists(canceledVhdxPath));

            // GetStatus surfaces live TemplateBuildProgress while build is in progress.
            IpcResponse statusWhileBuilding = await Client.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
                ct);
            Assert.True(statusWhileBuilding.Success, statusWhileBuilding.ErrorMessage);
            Assert.NotNull(statusWhileBuilding.TemplateBuildProgress);
            Assert.False(statusWhileBuilding.TemplateBuildProgress.IsCompleted);
            Assert.Equal("Canceled Draft Template", statusWhileBuilding.TemplateBuildProgress.TargetName);
            Assert.Equal(
                startResp.TemplateBuildProgress.OperationId,
                statusWhileBuilding.TemplateBuildProgress.OperationId);

            // Second concurrent CreateTemplate is rejected with ServiceErr.TemplateBuildAlreadyRunning.
            IpcResponse concurrentResp = await Client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.CreateTemplate,
                    CreateTemplate: new CreateTemplateRequest(
                        Name: "Concurrent Second Template",
                        Description: "Should be rejected",
                        BaseImageId: baseImage.Id),
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                ct);
            Assert.False(concurrentResp.Success);
            using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
            {
                Assert.Equal(
                    SandvisorLocalizer.Get("ServiceErr.TemplateBuildAlreadyRunning"),
                    concurrentResp.ErrorMessage);
            }

            Assert.NotNull(concurrentResp.TemplateBuildProgress);

            // DeleteBaseImage on the active base image is rejected with ServiceErr.BaseImageInUseByTemplateBuild.
            IpcResponse deleteActiveBaseResp = await Client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.DeleteBaseImage,
                    BaseImageId: baseImage.Id,
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                ct);
            Assert.False(deleteActiveBaseResp.Success);
            using (SandvisorLocalizer.BeginScope(SandvisorLocalizer.EnglishLanguageCode))
            {
                Assert.Equal(
                    SandvisorLocalizer.Format("ServiceErr.BaseImageInUseByTemplateBuild", baseImage.Name),
                    deleteActiveBaseResp.ErrorMessage);
            }

            Assert.True(File.Exists(baseImage.VhdxPath));

            // CancelTemplateBuild aborts cleanly, deletes partial tpl-*.vhdx, persists nothing, and marks completed with error.
            IpcResponse cancelResp = await Client.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.CancelTemplateBuild,
                    ClientLanguage: SandvisorLocalizer.EnglishLanguageCode),
                ct);
            Assert.True(cancelResp.Success, cancelResp.ErrorMessage);
            Assert.NotNull(cancelResp.TemplateBuildProgress);
            Assert.NotNull(cancelResp.State);
            Assert.True(cancelResp.TemplateBuildProgress.IsCompleted);
            Assert.Equal("BuildStep.Canceled", cancelResp.TemplateBuildProgress.StageKey);
            Assert.False(string.IsNullOrWhiteSpace(cancelResp.TemplateBuildProgress.ErrorMessage));
            Assert.False(File.Exists(canceledVhdxPath));
            Assert.Empty(cancelResp.State.Templates);

            SandvisorStateDocument reloadedAfterCancel = await ConfigStore.ReloadAsync(ct);
            Assert.Empty(reloadedAfterCancel.Templates);
        }
        finally
        {
            allowContinueTcs.TrySetCanceled(ct);
            TemplateProvisioningHookOverride = null;
        }

        // 2. Completed manual CreateTemplate auto-seals read-only with v2 TemplateEnvironmentVersion, the username
        //    chosen in Settings, and populated randomized Guest* layout + DPAPI credentials.
        const string ChosenUsername = "Casey.dev-01";
        await ConfigStore.UpdateSettingsAsync(
            (await ConfigStore.GetSettingsAsync(ct)) with { TemplateGuestUsername = ChosenUsername },
            ct);
        SoftwareTemplateRecord sealedTemplate = await CreateTemplateViaPipeAsync(
            "Provisioned Ready Template",
            baseImage.Id,
            ct);

        Assert.True(sealedTemplate.IsSealedReadOnly);
        Assert.Equal(GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion, sealedTemplate.TemplateEnvironmentVersion);
        Assert.Equal(ChosenUsername, sealedTemplate.GuestUsername);
        Assert.Null(sealedTemplate.ProtectedPasswordBase64);
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestAgentExecutablePath));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestAgentServiceName));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestRailTrackerPipeName));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestEtwSessionName));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestVpnDirectory));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestVpnTunnelExecutablePath));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestVpnAdapterName));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestWinFspInstallDirectory));
        Assert.False(string.IsNullOrWhiteSpace(sealedTemplate.GuestComputerName));
        Assert.True(File.Exists(sealedTemplate.VhdxPath));
        Assert.True((File.GetAttributes(sealedTemplate.VhdxPath) & FileAttributes.ReadOnly) != 0);

        SoftwareTemplateRecord? storedSealed = await ConfigStore.GetTemplateAsync(sealedTemplate.Id, ct);
        Assert.NotNull(storedSealed);
        Assert.False(string.IsNullOrWhiteSpace(storedSealed.ProtectedPasswordBase64));
        Assert.False(string.IsNullOrWhiteSpace(BaseImageBuilder.UnprotectPassword(storedSealed.ProtectedPasswordBase64)));

        // 3. CloneTemplate -> verify clone preserves TemplateEnvironmentVersion and all Guest* layout + credentials on disk
        //    while redacting ProtectedPasswordBase64 over IPC. A later username change must not reach the clone,
        //    because its disk already contains the original account.
        await ConfigStore.UpdateSettingsAsync(
            (await ConfigStore.GetSettingsAsync(ct)) with { TemplateGuestUsername = "someone-else" },
            ct);
        IpcResponse cloneResp = await Client.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.CloneTemplate,
                TemplateId: sealedTemplate.Id,
                Name: "Provisioned Cloned Template"),
            ct);
        Assert.True(cloneResp.Success, cloneResp.ErrorMessage);
        Assert.NotNull(cloneResp.Template);
        SoftwareTemplateRecord clonedTemplate = cloneResp.Template;

        Assert.False(clonedTemplate.IsSealedReadOnly);
        Assert.Equal(sealedTemplate.TemplateEnvironmentVersion, clonedTemplate.TemplateEnvironmentVersion);
        Assert.Equal(ChosenUsername, clonedTemplate.GuestUsername);
        Assert.Null(clonedTemplate.ProtectedPasswordBase64);
        Assert.Equal(sealedTemplate.GuestAgentExecutablePath, clonedTemplate.GuestAgentExecutablePath);
        Assert.Equal(sealedTemplate.GuestAgentServiceName, clonedTemplate.GuestAgentServiceName);
        Assert.Equal(sealedTemplate.GuestRailTrackerPipeName, clonedTemplate.GuestRailTrackerPipeName);
        Assert.Equal(sealedTemplate.GuestEtwSessionName, clonedTemplate.GuestEtwSessionName);
        Assert.Equal(sealedTemplate.GuestVpnDirectory, clonedTemplate.GuestVpnDirectory);
        Assert.Equal(sealedTemplate.GuestVpnTunnelExecutablePath, clonedTemplate.GuestVpnTunnelExecutablePath);
        Assert.Equal(sealedTemplate.GuestVpnAdapterName, clonedTemplate.GuestVpnAdapterName);
        Assert.Equal(sealedTemplate.GuestWinFspInstallDirectory, clonedTemplate.GuestWinFspInstallDirectory);
        Assert.Equal(sealedTemplate.GuestComputerName, clonedTemplate.GuestComputerName);

        SoftwareTemplateRecord? storedCloned = await ConfigStore.GetTemplateAsync(clonedTemplate.Id, ct);
        Assert.NotNull(storedCloned);
        Assert.Equal(storedSealed.ProtectedPasswordBase64, storedCloned.ProtectedPasswordBase64);

        // 4. ExportDiagnostics redacts ProtectedPasswordBase64 on SoftwareTemplateRecord as well as BaseImageRecord
        //    without mutating persisted state.json.
        string redactedExportPath = Path.Combine(TempRoot, "template-redacted-diag.zip");
        IpcResponse exportResp = await Client.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: redactedExportPath),
            ct);
        Assert.True(exportResp.Success, exportResp.ErrorMessage);
        Assert.NotNull(exportResp.DiagnosticBundlePath);
        Assert.False(string.IsNullOrWhiteSpace(exportResp.DiagnosticBundlePath));

        using (ZipArchive archive = ZipFile.OpenRead(exportResp.DiagnosticBundlePath))
        {
            string redactedStateJson = await ReadZipEntryTextAsync(archive, "state-redacted.json", ct);
            Assert.DoesNotContain(storedSealed.ProtectedPasswordBase64, redactedStateJson, StringComparison.Ordinal);
            Assert.DoesNotContain(ChosenUsername, redactedStateJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("someone-else", redactedStateJson, StringComparison.OrdinalIgnoreCase);

            SandvisorStateDocument? redactedState = JsonSerializer.Deserialize(
                redactedStateJson,
                SandvisorStateJsonContext.Default.SandvisorStateDocument);
            Assert.NotNull(redactedState);
            Assert.Equal("[REDACTED]", Assert.Single(redactedState.BaseImages).ProtectedPasswordBase64);
            Assert.Equal(2, redactedState.Templates.Count);
            Assert.All(redactedState.Templates, t => Assert.Equal("[REDACTED]", t.ProtectedPasswordBase64));
        }

        SandvisorStateDocument persistedState = await ConfigStore.ReloadAsync(ct);
        SoftwareTemplateRecord persistedSealed = Assert.Single(persistedState.Templates, t => t.Id == sealedTemplate.Id);
        Assert.Equal(storedSealed.ProtectedPasswordBase64, persistedSealed.ProtectedPasswordBase64);
    }

    [Fact]
    public async Task AsyncCreateTemplateAutoSealsSetsDefaultAndFiresStandbyHook()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        BaseImageRecord baseImage = await SeedBaseImageAsync("base-autoseal-01", "Win11 AutoSeal Base", ct);

        SandvisorGlobalSettings initialSettings = await ConfigStore.GetSettingsAsync(ct);
        await ConfigStore.UpdateSettingsAsync(initialSettings with { DefaultTemplateId = null }, ct);
        Assert.Null((await ConfigStore.GetStateAsync(ct)).Settings.DefaultTemplateId);

        var sealedCallbacks = new ConcurrentQueue<SoftwareTemplateRecord>();
        TaskCompletionSource<SoftwareTemplateRecord> nextSealTcs =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var allowFirstCallbackExit = new ManualResetEventSlim(initialState: false);
        int callbackCount = 0;

        await using var provisioningService = new TemplateProvisioningService(
            ConfigStore,
            VhdxManager,
            new BaseImageBuilder(VhdxManager),
            new HcsComputeManager(),
            new GuestControlClient(),
            NullLogger.Instance,
            orchestratorToken: ct,
            activityLog: new ActivityLogStore(),
            provisioningHook: RunTestTemplateProvisioningHookAsync,
            onTemplateSealed: sealedTemplate =>
            {
                sealedCallbacks.Enqueue(sealedTemplate);
                Volatile.Read(ref nextSealTcs).TrySetResult(sealedTemplate);
                if (Interlocked.Increment(ref callbackCount) == 1)
                {
                    allowFirstCallbackExit.Wait(ct);
                }
            });

        async Task<SoftwareTemplateRecord> WaitForTemplateCompletionAsync(string name, string operationId)
        {
            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(15);
            while (DateTimeOffset.UtcNow < deadline)
            {
                IpcResponse progressResp = await provisioningService.HandleGetTemplateBuildProgressAsync(
                    Guid.NewGuid().ToString("N"),
                    ct);
                Assert.True(progressResp.Success, progressResp.ErrorMessage);

                BuildProgressInfo? progress = progressResp.TemplateBuildProgress;
                if (progress is { IsCompleted: true }
                    && string.Equals(progress.OperationId, operationId, StringComparison.Ordinal))
                {
                    Assert.True(
                        string.IsNullOrWhiteSpace(progress.ErrorMessage),
                        $"Async template build failed: {progress.ErrorMessage}");
                    Assert.NotNull(progressResp.Template);
                    return progressResp.Template;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(20), ct);
            }

            Assert.Fail($"Timed out waiting for async template '{name}' build to complete.");
            throw new UnreachableException();
        }

        // 1. First template auto-seals read-only, sets DefaultTemplateId from null, and invokes onTemplateSealed
        //    BEFORE publishing IsCompleted=true and releasing active-build ownership atomically.
        SoftwareTemplateRecord firstTemplate;
        SoftwareTemplateRecord firstCallbackTemplate;
        try
        {
            IpcResponse firstStartResp = await provisioningService.HandleCreateTemplateAsync(
                Guid.NewGuid().ToString("N"),
                new CreateTemplateRequest("Auto-Sealed First", "Auto-seal integration test", baseImage.Id),
                ct);
            Assert.True(firstStartResp.Success, firstStartResp.ErrorMessage);
            Assert.NotNull(firstStartResp.TemplateBuildProgress);
            string firstOpId = firstStartResp.TemplateBuildProgress.OperationId;

            firstCallbackTemplate = await nextSealTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

            // While post-seal callback/cleanup is still running, progress must NOT report IsCompleted=true yet.
            IpcResponse midCallbackProgress = await provisioningService.HandleGetTemplateBuildProgressAsync(
                Guid.NewGuid().ToString("N"),
                ct);
            Assert.True(midCallbackProgress.Success, midCallbackProgress.ErrorMessage);
            Assert.NotNull(midCallbackProgress.TemplateBuildProgress);
            Assert.Equal(firstOpId, midCallbackProgress.TemplateBuildProgress.OperationId);
            Assert.False(midCallbackProgress.TemplateBuildProgress.IsCompleted);
            Assert.True(provisioningService.IsBuildRunning);
            Assert.True(provisioningService.IsBuildingOnBaseImage(baseImage.Id));

            allowFirstCallbackExit.Set();
            firstTemplate = await WaitForTemplateCompletionAsync("Auto-Sealed First", firstOpId);
        }
        finally
        {
            allowFirstCallbackExit.Set();
        }

        // The instant IsCompleted=true is observed, active-build ownership must already be released
        // so an immediate back-to-back CreateTemplate cannot race ServiceErr.TemplateBuildAlreadyRunning.
        Assert.False(provisioningService.IsBuildRunning);
        Assert.False(provisioningService.IsBuildingOnBaseImage(baseImage.Id));

        // 2. Immediately start second template right after first completion; also auto-seals and keeps DefaultTemplateId pinned.
        var secondSealTcs = new TaskCompletionSource<SoftwareTemplateRecord>(TaskCreationOptions.RunContinuationsAsynchronously);
        Volatile.Write(ref nextSealTcs, secondSealTcs);

        IpcResponse secondStartResp = await provisioningService.HandleCreateTemplateAsync(
            Guid.NewGuid().ToString("N"),
            new CreateTemplateRequest("Auto-Sealed Second", "Auto-seal integration test", baseImage.Id),
            ct);
        Assert.True(secondStartResp.Success, secondStartResp.ErrorMessage);
        Assert.NotNull(secondStartResp.TemplateBuildProgress);
        SoftwareTemplateRecord secondTemplate = await WaitForTemplateCompletionAsync(
            "Auto-Sealed Second",
            secondStartResp.TemplateBuildProgress.OperationId);
        SoftwareTemplateRecord secondCallbackTemplate = await secondSealTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);

        Assert.False(provisioningService.IsBuildRunning);
        Assert.False(provisioningService.IsBuildingOnBaseImage(baseImage.Id));

        Assert.True(firstTemplate.IsSealedReadOnly);
        Assert.True(File.Exists(firstTemplate.VhdxPath));
        Assert.True((File.GetAttributes(firstTemplate.VhdxPath) & FileAttributes.ReadOnly) != 0);
        Assert.Equal(firstTemplate.Id, firstCallbackTemplate.Id);
        Assert.True(firstCallbackTemplate.IsSealedReadOnly);

        Assert.True(secondTemplate.IsSealedReadOnly);
        Assert.True((File.GetAttributes(secondTemplate.VhdxPath) & FileAttributes.ReadOnly) != 0);
        Assert.Equal(secondTemplate.Id, secondCallbackTemplate.Id);
        Assert.Equal(2, sealedCallbacks.Count);

        SandvisorStateDocument stateAfterSecond = await ConfigStore.ReloadAsync(ct);
        Assert.Equal(firstTemplate.Id, stateAfterSecond.Settings.DefaultTemplateId);

        // 3. BaseImageProvisioningService also releases active-build ownership atomically on terminal completion
        //    so a caller polling GetBuildProgress can immediately issue another build without Conflict.
        string dummyIsoPath = Path.Combine(TempRoot, "invalid-test.iso");
        await File.WriteAllBytesAsync(dummyIsoPath, [0x00, 0x01, 0x02, 0x03], ct);
        var currentCaller = new CallerIdentityInfo(
            ProcessId: Environment.ProcessId,
            Sid: ProcessTokenHelper.GetCurrentUserSid(),
            IsElevatedAdmin: true);

        await using var baseProvisioningService = new BaseImageProvisioningService(
            ConfigStore,
            VhdxManager,
            new BaseImageBuilder(VhdxManager),
            NullLogger.Instance,
            orchestratorToken: ct,
            activityLog: new ActivityLogStore());

        IpcResponse firstBaseStart = await baseProvisioningService.HandleBuildBaseImageAsync(
            Guid.NewGuid().ToString("N"),
            new BuildBaseImageRequest(dummyIsoPath, ImageIndex: 1, Name: "First Base Attempt"),
            currentCaller,
            ct);
        Assert.True(firstBaseStart.Success, firstBaseStart.ErrorMessage);
        Assert.NotNull(firstBaseStart.BuildProgress);
        string firstBaseOpId = firstBaseStart.BuildProgress.OperationId;

        DateTimeOffset baseDeadline = DateTimeOffset.UtcNow.AddSeconds(15);
        BuildProgressInfo? completedBaseProgress = null;
        while (DateTimeOffset.UtcNow < baseDeadline)
        {
            IpcResponse baseProgressResp = await baseProvisioningService.HandleGetBuildProgressAsync(
                Guid.NewGuid().ToString("N"),
                ct);
            Assert.True(baseProgressResp.Success, baseProgressResp.ErrorMessage);
            if (baseProgressResp.BuildProgress is { IsCompleted: true } progress
                && string.Equals(progress.OperationId, firstBaseOpId, StringComparison.Ordinal))
            {
                completedBaseProgress = progress;
                break;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(20), ct);
        }

        Assert.NotNull(completedBaseProgress);
        Assert.False(string.IsNullOrWhiteSpace(completedBaseProgress.ErrorMessage));

        // Immediate follow-up HandleBuildBaseImageAsync must never fail with ServiceErr.IsoBuildAlreadyRunning.
        IpcResponse secondBaseStart = await baseProvisioningService.HandleBuildBaseImageAsync(
            Guid.NewGuid().ToString("N"),
            new BuildBaseImageRequest(dummyIsoPath, ImageIndex: 1, Name: "Second Base Attempt"),
            currentCaller,
            ct);
        Assert.True(secondBaseStart.Success, secondBaseStart.ErrorMessage);
        Assert.NotEqual(IpcErrorCodes.Conflict, secondBaseStart.ErrorCode);
    }

    [Fact]
    public async Task DegradedOrchestratorStartsCleanlyBlocksVirtualizationAndAllowsSettingsAndDiagnostics()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string degradedRoot = Path.Combine(TempRoot, "degraded-orchestrator");
        Directory.CreateDirectory(degradedRoot);

        var configStore = new SandvisorConfigStore(degradedRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcs = new HcsComputeManager();
        var hcn = new HcnNetworkManager();
        var standby = new WarmStandbyPool(configStore, hcs, hcn, vhdxManager);
        FakeHostPrerequisiteProbe probe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
        var executor = new FakeHostRemediationExecutor();

        await using var orchestrator = new SandboxOrchestrator(
            configStore,
            hcs,
            hcn,
            vhdxManager,
            baseImageBuilder,
            standby,
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: probe,
            hostRemediationExecutor: executor);

        await orchestrator.InitializeAsync(ct);

        Assert.False(orchestrator.IsHostEnvironmentReady);
        Assert.True(orchestrator.IsHostOsSupported);
        Assert.False(orchestrator.IsHostRebootPending);
        Assert.False(standby.GetStatus().Ready);
        Assert.False(standby.GetStatus().IsPreparing);

        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, ProcessTokenHelper.GetCurrentUserSid(), IsElevatedAdmin: true);
        var standardCaller = new CallerIdentityInfo(Environment.ProcessId, ProcessTokenHelper.GetCurrentUserSid(), IsElevatedAdmin: false);

        // 1. GetStatus exposes degraded flags and prerequisite report cleanly.
        IpcResponse status = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetStatus),
            adminCaller,
            ct);
        Assert.True(status.Success, status.ErrorMessage);
        Assert.False(status.IsHostEnvironmentReady);
        Assert.True(status.IsHostOsSupported);
        Assert.False(status.IsHostRebootPending);
        Assert.NotNull(status.HostPrerequisites);
        Assert.True(status.HostPrerequisites.CanAutoRemediate);

        // 2. Virtualization commands return HostEnvironmentNotReady cleanly.
        string[] blockedCommands =
        [
            IpcCommandNames.InspectIso,
            IpcCommandNames.BuildBaseImage,
            IpcCommandNames.CreateTemplate,
            IpcCommandNames.UpsertSandbox,
            IpcCommandNames.LaunchSandbox,
            IpcCommandNames.RunOfflineDiskScan,
        ];
        for (int i = 0; i < blockedCommands.Length; i++)
        {
            IpcResponse blocked = await orchestrator.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), blockedCommands[i]),
                adminCaller,
                ct);
            Assert.False(blocked.Success);
            Assert.Equal(IpcErrorCodes.HostEnvironmentNotReady, blocked.ErrorCode);
        }

        // 3. UpdateSettings works without waking WarmStandbyPool.
        IpcResponse updateSettings = await orchestrator.HandleRequestAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommandNames.UpdateSettings,
                Settings: status.State!.Settings with { UiTheme = "dark", EnableWarmStandby = true }),
            adminCaller,
            ct);
        Assert.True(updateSettings.Success, updateSettings.ErrorMessage);
        Assert.False(standby.GetStatus().IsPreparing);

        // 4. ExportDiagnostics succeeds and skips HCS/HCN cleanly while recording Host Prerequisites.
        string diagZip = Path.Combine(TempRoot, "degraded-diag.zip");
        IpcResponse diagResp = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.ExportDiagnostics, Path: diagZip),
            adminCaller,
            ct);
        Assert.True(diagResp.Success, diagResp.ErrorMessage);
        Assert.True(File.Exists(diagZip));
        using (ZipArchive zip = ZipFile.OpenRead(diagZip))
        {
            ZipArchiveEntry? envEntry = zip.GetEntry("environment.txt");
            Assert.NotNull(envEntry);
            using var reader = new StreamReader(envEntry.Open());
            string envText = await reader.ReadToEndAsync(ct);
            Assert.Contains("Host Prerequisites", envText, StringComparison.Ordinal);
            Assert.Contains("IsRuntimeReady: False", envText, StringComparison.Ordinal);
        }

        // 5. Non-admin callers are strictly rejected on RemediateHostPrerequisites and RequestSystemRestart.
        IpcResponse nonAdminRemediate = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RemediateHostPrerequisites),
            standardCaller,
            ct);
        Assert.False(nonAdminRemediate.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminRemediate.ErrorCode);

        IpcResponse nonAdminRestart = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RequestSystemRestart),
            standardCaller,
            ct);
        Assert.False(nonAdminRestart.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, nonAdminRestart.ErrorCode);

        // 6. Restart is refused when no reboot is pending.
        IpcResponse restartBeforePending = await orchestrator.HandleRequestAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RequestSystemRestart),
            adminCaller,
            ct);
        Assert.False(restartBeforePending.Success);
        Assert.Equal(0, executor.RestartCallCount);
    }

    [Fact]
    public async Task HostRemediationHandlesDismChunkProgressRebootMarkerErrorsHotRecoveryAndIpcJsonRoundTrip()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Verify \r chunk reader parses real DISM progress percentages incrementally.
        List<double> parsedPercents = [];
        using (var dismReader = new StringReader("Enabling feature(s)\r[=== 20.0% ]\r[========= 65.5% ]\r[============= 100.0% ]\n"))
        {
            await HostPrerequisiteRemediationService.ReadDismOutputAsync(
                dismReader,
                pct => parsedPercents.Add(pct),
                ct);
        }

        Assert.Equal([20.0, 65.5, 100.0], parsedPercents);

        var adminCaller = new CallerIdentityInfo(Environment.ProcessId, ProcessTokenHelper.GetCurrentUserSid(), IsElevatedAdmin: true);

        // 2. VMP enable returning 3010 writes boot-session reboot marker, blocks concurrent start, and permits planned restart.
        string rebootRoot = Path.Combine(TempRoot, "remediation-reboot");
        Directory.CreateDirectory(rebootRoot);
        var dismGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        FakeHostPrerequisiteProbe rebootProbe = FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp();
        var rebootExecutor = new FakeHostRemediationExecutor
        {
            DismHandler = async (onPercent, _) =>
            {
                onPercent(45.0);
                await dismGate.Task.ConfigureAwait(false);
                onPercent(100.0);
                return new HostProcessExecutionResult(3010, "The operation completed successfully.", string.Empty);
            },
        };

        await using (var orch = new SandboxOrchestrator(
            new SandvisorConfigStore(rebootRoot),
            new HcsComputeManager(),
            new HcnNetworkManager(),
            new VhdxManager(),
            new BaseImageBuilder(new VhdxManager()),
            new WarmStandbyPool(new SandvisorConfigStore(rebootRoot), new HcsComputeManager(), new HcnNetworkManager(), new VhdxManager()),
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: rebootProbe,
            hostRemediationExecutor: rebootExecutor))
        {
            await orch.InitializeAsync(ct);

            IpcResponse startResp = await orch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RemediateHostPrerequisites),
                adminCaller,
                ct);
            Assert.True(startResp.Success, startResp.ErrorMessage);
            Assert.True(startResp.IsHostRemediationInProgress);
            Assert.NotNull(startResp.HostRemediationProgress);

            // Second concurrent invocation must be rejected single-flight.
            IpcResponse secondResp = await orch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RemediateHostPrerequisites),
                adminCaller,
                ct);
            Assert.False(secondResp.Success);

            // RequestSystemRestart must ALSO be blocked while remediation is in progress.
            HostPrerequisiteEvaluator.WriteRebootPendingMarker(rebootRoot, "test-in-flight", probe: rebootProbe);
            IpcResponse restartWhileRunning = await orch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RequestSystemRestart),
                adminCaller,
                ct);
            Assert.False(restartWhileRunning.Success);
            Assert.Equal(0, rebootExecutor.RestartCallCount);
            HostPrerequisiteEvaluator.ClearRebootPendingMarkerBestEffort(rebootRoot);

            dismGate.TrySetResult();

            HostRemediationProgress? completedProgress = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                IpcResponse poll = await orch.HandleRequestAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetHostRemediationProgress),
                    adminCaller,
                    ct);
                if (poll.HostRemediationProgress is { IsCompleted: true } done)
                {
                    completedProgress = done;
                    break;
                }

                await Task.Delay(25, ct);
            }

            Assert.NotNull(completedProgress);
            Assert.True(completedProgress.Succeeded);
            Assert.True(completedProgress.RequiresReboot);
            Assert.False(completedProgress.RecoveredWithoutReboot);
            Assert.True(orch.IsHostRebootPending);
            Assert.True(File.Exists(HostPrerequisiteEvaluator.GetRebootPendingMarkerPath(rebootRoot)));

            // Now RequestSystemRestart must succeed and call executor once (no real OS restart!).
            IpcResponse restartResp = await orch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RequestSystemRestart),
                adminCaller,
                ct);
            Assert.True(restartResp.Success, restartResp.ErrorMessage);
            Assert.Equal(1, rebootExecutor.RestartCallCount);

            // Verify source-generated JSON round-trip of IpcResponse with HostPrerequisites & HostRemediationProgress.
            string json = JsonSerializer.Serialize(startResp, SandvisorIpcJsonContext.Default.IpcResponse);
            IpcResponse? roundTripped = JsonSerializer.Deserialize(json, SandvisorIpcJsonContext.Default.IpcResponse);
            Assert.NotNull(roundTripped);
            Assert.Equal(startResp.HostRemediationProgress.OperationId, roundTripped.HostRemediationProgress?.OperationId);
            Assert.Equal(startResp.HostPrerequisites?.OsEditionKey, roundTripped.HostPrerequisites?.OsEditionKey);
        }

        // 3. Service-only disabled remediation recovers hot WITHOUT requiring a reboot.
        string hotRoot = Path.Combine(TempRoot, "remediation-hot");
        Directory.CreateDirectory(hotRoot);
        FakeHostPrerequisiteProbe hotProbe = FakeHostPrerequisiteProbe.CreateWin11ServicesDisabled();
        var hotExecutor = new FakeHostRemediationExecutor
        {
            ServiceStartTypeHandler = (svc, startType) => hotProbe.ServiceStartTypes[svc] = startType,
        };

        await using (var hotOrch = new SandboxOrchestrator(
            new SandvisorConfigStore(hotRoot),
            new HcsComputeManager(),
            new HcnNetworkManager(),
            new VhdxManager(),
            new BaseImageBuilder(new VhdxManager()),
            new WarmStandbyPool(new SandvisorConfigStore(hotRoot), new HcsComputeManager(), new HcnNetworkManager(), new VhdxManager()),
            templateProvisioningHook: null,
            ownsDependencies: true,
            hostPrerequisiteProbe: hotProbe,
            hostRemediationExecutor: hotExecutor))
        {
            await hotOrch.InitializeAsync(ct);
            Assert.False(hotOrch.IsHostEnvironmentReady);

            IpcResponse hotStart = await hotOrch.HandleRequestAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.RemediateHostPrerequisites),
                adminCaller,
                ct);
            Assert.True(hotStart.Success, hotStart.ErrorMessage);

            HostRemediationProgress? hotDone = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                IpcResponse poll = await hotOrch.HandleRequestAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.GetHostRemediationProgress),
                    adminCaller,
                    ct);
                if (poll.HostRemediationProgress is { IsCompleted: true } done)
                {
                    hotDone = done;
                    break;
                }

                await Task.Delay(25, ct);
            }

            Assert.NotNull(hotDone);
            Assert.True(hotDone.Succeeded);
            Assert.False(hotDone.RequiresReboot);
            Assert.True(hotDone.RecoveredWithoutReboot);
            Assert.True(hotOrch.IsHostEnvironmentReady);
            Assert.Contains(hotExecutor.ConfiguredServices, s => s.ServiceName == "vmcompute" && s.StartType == Advapi32ServiceConfig.ServiceDemandStart);
            Assert.Contains(hotExecutor.ConfiguredServices, s => s.ServiceName == "hns" && s.StartType == Advapi32ServiceConfig.ServiceDemandStart);
        }

        // 4. DISM error codes 3017, 0x800f081f, and 0x800f0806 surface explicit mapped error codes and messages.
        int[] errorExitCodes = [3017, unchecked((int)0x800F081F), unchecked((int)0x800F0806)];
        string[] expectedCodes = ["DISM_3017", "DISM_0x800F081F", "DISM_0x800F0806"];
        for (int idx = 0; idx < errorExitCodes.Length; idx++)
        {
            int code = errorExitCodes[idx];
            string errRoot = Path.Combine(TempRoot, $"remediation-err-{idx}");
            Directory.CreateDirectory(errRoot);
            var errService = new HostPrerequisiteRemediationService(
                errRoot,
                new ActivityLogStore(),
                probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp(),
                executor: new FakeHostRemediationExecutor
                {
                    DismHandler = (_, _) => Task.FromResult(new HostProcessExecutionResult(code, string.Empty, "error")),
                });

            try
            {
                HostRemediationStartResult started = errService.StartRemediation(HostRemediationActions.EnableVirtualMachinePlatform);
                Assert.True(started.Started);

                HostRemediationProgress? failed = null;
                for (int attempt = 0; attempt < 50; attempt++)
                {
                    HostRemediationProgress? p = errService.GetLatestProgress();
                    if (p is { IsCompleted: true })
                    {
                        failed = p;
                        break;
                    }

                    await Task.Delay(20, ct);
                }

                Assert.NotNull(failed);
                Assert.False(failed.Succeeded);
                Assert.Equal(expectedCodes[idx], failed.ErrorCode);
                Assert.False(string.IsNullOrWhiteSpace(failed.ErrorMessage));
            }
            finally
            {
                await errService.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task HostRemediationHandlesDetachedDismTimeoutBfeServiceStartAndDisposeSafety()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        // 1. Detached DISM timeout keeps IsRemediationInProgress == true and blocks retries + restarts until child exits;
        //    once detached dism.exe exits with 3010, it writes the reboot marker and refreshes cached host readiness.
        string timeoutRoot = Path.Combine(TempRoot, "remediation-detached-timeout");
        Directory.CreateDirectory(timeoutRoot);
        var detachedExitTcs = new TaskCompletionSource<int?>(TaskCreationOptions.RunContinuationsAsynchronously);
        HostPrerequisiteReport? latestTimeoutReport = null;
        int timeoutReportUpdates = 0;
        var timeoutExecutor = new FakeHostRemediationExecutor
        {
            DismHandler = (_, _) => Task.FromResult(
                new HostProcessExecutionResult(
                    ExitCode: -1,
                    StandardOutput: string.Empty,
                    StandardError: string.Empty,
                    TimedOut: true,
                    DetachedExitTask: detachedExitTcs.Task)),
        };

        await using (var timeoutService = new HostPrerequisiteRemediationService(
            timeoutRoot,
            new ActivityLogStore(),
            probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp(),
            executor: timeoutExecutor,
            onReportUpdated: (report, _) =>
            {
                latestTimeoutReport = report;
                Interlocked.Increment(ref timeoutReportUpdates);
                return Task.CompletedTask;
            }))
        {
            HostRemediationStartResult started = timeoutService.StartRemediation(
                HostRemediationActions.EnableVirtualMachinePlatform);
            Assert.True(started.Started);

            HostRemediationProgress? timedOutProgress = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                HostRemediationProgress? p = timeoutService.GetLatestProgress();
                if (p is { IsCompleted: true })
                {
                    timedOutProgress = p;
                    break;
                }

                await Task.Delay(20, ct);
            }

            Assert.NotNull(timedOutProgress);
            Assert.False(timedOutProgress.Succeeded);
            Assert.Equal("DISM_TIMEOUT", timedOutProgress.ErrorCode);

            // Detached child is still running: IsRemediationInProgress stays true and blocks retry + restart!
            Assert.True(timeoutService.IsRemediationInProgress);
            HostRemediationStartResult retryWhileDetached = timeoutService.StartRemediation(
                HostRemediationActions.EnableVirtualMachinePlatform);
            Assert.False(retryWhileDetached.Started);

            HostRestartResult restartWhileDetached = timeoutService.RequestSystemRestart(isHostRebootPending: true);
            Assert.False(restartWhileDetached.Succeeded);
            Assert.Equal(0, timeoutExecutor.RestartCallCount);

            int updatesBeforeExit = Volatile.Read(ref timeoutReportUpdates);

            // Once detached child exits with 3010, marker is written, report refreshes with IsRebootPending=true,
            // and run gate / IsRemediationInProgress release cleanly.
            detachedExitTcs.TrySetResult(3010);
            for (int attempt = 0; attempt < 50 && timeoutService.IsRemediationInProgress; attempt++)
            {
                await Task.Delay(20, ct);
            }

            Assert.False(timeoutService.IsRemediationInProgress);
            Assert.True(Volatile.Read(ref timeoutReportUpdates) > updatesBeforeExit);
            Assert.True(File.Exists(HostPrerequisiteEvaluator.GetRebootPendingMarkerPath(timeoutRoot)));
            Assert.NotNull(latestTimeoutReport);
            Assert.True(latestTimeoutReport.IsRebootPending);

            HostRestartResult restartAfterExit = timeoutService.RequestSystemRestart(isHostRebootPending: true);
            Assert.True(restartAfterExit.Succeeded, restartAfterExit.ErrorMessage);
            Assert.Equal(1, timeoutExecutor.RestartCallCount);
        }

        // 2. Service-only BFE remediation sets SERVICE_AUTO_START AND best-effort starts BFE so NatAndFirewall passes.
        string bfeRoot = Path.Combine(TempRoot, "remediation-bfe-start");
        Directory.CreateDirectory(bfeRoot);
        FakeHostPrerequisiteProbe bfeProbe = FakeHostPrerequisiteProbe.CreateReady();
        bfeProbe.ServiceStartTypes["BFE"] = Advapi32ServiceConfig.ServiceDisabled;
        bfeProbe.ServiceStates["BFE"] = Advapi32ServiceConfig.ServiceStopped;

        var bfeExecutor = new FakeHostRemediationExecutor
        {
            ServiceStartTypeHandler = (svc, startType) => bfeProbe.ServiceStartTypes[svc] = startType,
            ServiceStartHandler = svc =>
            {
                bfeProbe.ServiceStates[svc] = Advapi32ServiceConfig.ServiceRunning;
                return true;
            },
        };

        HostPrerequisiteReport? refreshedAfterBfe = null;
        await using (var bfeService = new HostPrerequisiteRemediationService(
            bfeRoot,
            new ActivityLogStore(),
            probe: bfeProbe,
            executor: bfeExecutor,
            onReportUpdated: (report, _) =>
            {
                refreshedAfterBfe = report;
                return Task.CompletedTask;
            }))
        {
            HostRemediationStartResult started = bfeService.StartRemediation(HostRemediationActions.EnableBfeService);
            Assert.True(started.Started);

            HostRemediationProgress? done = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                HostRemediationProgress? p = bfeService.GetLatestProgress();
                if (p is { IsCompleted: true })
                {
                    done = p;
                    break;
                }

                await Task.Delay(20, ct);
            }

            Assert.NotNull(done);
            Assert.True(done.Succeeded);
            Assert.False(done.RequiresReboot);
            Assert.Contains("BFE", bfeExecutor.StartedServices);
            Assert.NotNull(refreshedAfterBfe);
            HostPrerequisiteItem natItem = Assert.Single(
                refreshedAfterBfe.Items,
                i => i.Id == PrerequisiteCheckId.NatAndFirewall);
            Assert.Equal(PrerequisiteStatus.Passed, natItem.Status);
        }

        // 3. Disposing while a remediation is finishing never throws ObjectDisposedException and rejects new starts.
        string disposeRoot = Path.Combine(TempRoot, "remediation-dispose-race");
        Directory.CreateDirectory(disposeRoot);
        var disposeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var disposeService = new HostPrerequisiteRemediationService(
            disposeRoot,
            new ActivityLogStore(),
            probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp(),
            executor: new FakeHostRemediationExecutor
            {
                DismHandler = async (_, _) =>
                {
                    await disposeGate.Task.ConfigureAwait(false);
                    return new HostProcessExecutionResult(0, string.Empty, string.Empty);
                },
            });

        HostRemediationStartResult beforeDispose = disposeService.StartRemediation(
            HostRemediationActions.EnableVirtualMachinePlatform);
        Assert.True(beforeDispose.Started);

        ValueTask disposeTask = disposeService.DisposeAsync();
        Assert.Throws<ObjectDisposedException>(
            () => disposeService.StartRemediation(HostRemediationActions.EnableVirtualMachinePlatform));
        disposeGate.TrySetResult();
        await disposeTask;

        // 4. Partial failure after DISM 3010 or bcdedit succeeds preserves the committed reboot marker
        //    and propagates RequiresReboot == true + UpdatedReport.IsRebootPending == true on the failure progress.
        string partialRoot = Path.Combine(TempRoot, "remediation-partial-reboot-fail");
        Directory.CreateDirectory(partialRoot);
        HostPrerequisiteReport? partialRefreshed = null;
        var partialExecutor = new FakeHostRemediationExecutor
        {
            DismHandler = (_, _) => Task.FromResult(new HostProcessExecutionResult(3010, string.Empty, string.Empty)),
            BcdeditHandler = _ => Task.FromResult(new HostProcessExecutionResult(0, string.Empty, string.Empty)),
            ServiceStartTypeHandler = (svc, _) => throw new System.ComponentModel.Win32Exception(5, $"Access denied configuring {svc}"),
        };

        await using (var partialService = new HostPrerequisiteRemediationService(
            partialRoot,
            new ActivityLogStore(),
            probe: FakeHostPrerequisiteProbe.CreateWin11HomeNoVmp(),
            executor: partialExecutor,
            onReportUpdated: (report, _) =>
            {
                partialRefreshed = report;
                return Task.CompletedTask;
            }))
        {
            HostRemediationStartResult started = partialService.StartRemediation(
                HostRemediationActions.EnableVirtualMachinePlatform
                | HostRemediationActions.EnableHypervisorAutoLaunch
                | HostRemediationActions.EnableVmComputeService);
            Assert.True(started.Started);

            HostRemediationProgress? failed = null;
            for (int attempt = 0; attempt < 50; attempt++)
            {
                HostRemediationProgress? p = partialService.GetLatestProgress();
                if (p is { IsCompleted: true })
                {
                    failed = p;
                    break;
                }

                await Task.Delay(20, ct);
            }

            Assert.NotNull(failed);
            Assert.False(failed.Succeeded);
            Assert.True(failed.RequiresReboot);
            Assert.Equal("SCM_CONFIG_FAILED", failed.ErrorCode);
            Assert.True(File.Exists(HostPrerequisiteEvaluator.GetRebootPendingMarkerPath(partialRoot)));
            Assert.NotNull(failed.UpdatedReport);
            Assert.True(failed.UpdatedReport.IsRebootPending);
            Assert.NotNull(partialRefreshed);
            Assert.True(partialRefreshed.IsRebootPending);
        }
    }

    [Fact]
    public async Task TemplateStagingDisablesHighIoBackgroundTasksAndLastAccessWithoutBumpingCompatibilityVersion()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string fakeWindowsRoot = Path.Combine(TempRoot, "fake-win-root");
        Directory.CreateDirectory(Path.Combine(fakeWindowsRoot, "Windows", "System32"));
        string fakeGuestAgent = Path.Combine(TempRoot, "Sandvisor.GuestAgent.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "whoami.exe"), fakeGuestAgent, overwrite: true);

        StagedTemplateGuestEnvironment staged = await InvokeStageTemplateGuestEnvironmentToRootAsync(
            null,
            fakeWindowsRoot,
            fakeGuestAgent,
            winFspMsiPath: null,
            processorArchitecture: "amd64",
            imageLanguage: "en-US",
            provisioningOptions: null,
            cancellationToken: ct);

        string provisionScriptPath = Assert.Single(
            Directory.EnumerateFiles(Path.Combine(fakeWindowsRoot, "Windows", "Temp"), "*.cmd"));
        string script = await File.ReadAllTextAsync(provisionScriptPath, ct);

        Assert.Contains("DODownloadMode /t REG_DWORD /d 99", script, StringComparison.Ordinal);
        Assert.Contains("ManagePreviewBuildsPolicyValue /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("AllowTelemetry /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("AutoDownload /t REG_DWORD /d 2", script, StringComparison.Ordinal);
        Assert.Contains("AllowNewsAndInterests /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("ComponentUpdatesEnabled /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("Microsoft365CopilotChatIconEnabled /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config DiagTrack start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config WerSvc start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config MicrosoftEdgeElevationService start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config InventorySvc start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config DPS start= disabled", script, StringComparison.Ordinal);
        Assert.Contains("sc.exe config CDPSvc start= disabled", script, StringComparison.Ordinal);
        Assert.Contains(@"SYSTEM\CurrentControlSet\Services\CDPUserSvc", script, StringComparison.Ordinal);
        Assert.Contains("UserServiceFlags /t REG_DWORD /d 0", script, StringComparison.Ordinal);
        Assert.Contains(@"Control\WMI\Autologger\AutoLogger-Diagtrack-Listener", script, StringComparison.Ordinal);
        Assert.Contains(@"ContentDeliveryManager", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Defrag\ScheduledDefrag", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser Exp", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\InstallService\ScanForUpdates", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\DiskCleanup\SilentCleanup", script, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Servicing\StartComponentCleanup", script, StringComparison.Ordinal);
        Assert.Contains("fsutil.exe behavior set disablelastaccess 1", script, StringComparison.Ordinal);
        Assert.Contains(
            $"\"{staged.Layout.GuestAgentExecutablePath}\" --init-policy --service-name {staged.Layout.GuestAgentServiceName}",
            script,
            StringComparison.Ordinal);
        Assert.DoesNotContain("Sandvisor", script, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(2, GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        Assert.Equal(2, GuestEnvironmentCompatibility.MinimumSupportedBaseImageFormatVersion);
        Assert.Equal(2, GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion);
        Assert.Equal(2, GuestEnvironmentCompatibility.MinimumSupportedTemplateEnvironmentVersion);
        Assert.False(string.IsNullOrWhiteSpace(staged.Layout.GuestAgentExecutablePath));
    }

    [Fact]
    public async Task TemplateProvisioningRespectsTrimBackgroundServicesAndSmartAppControlOptions()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string fakeGuestAgent = Path.Combine(TempRoot, "Sandvisor.GuestAgent.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "whoami.exe"), fakeGuestAgent, overwrite: true);

        // 1. Default template options (TrimBackgroundServices=true, DisableSmartAppControl=true)
        //    write BackgroundTrimEnabled=1 strictly AFTER sc.exe create and BEFORE --init-policy,
        //    include optional trims, and turn Smart App Control Off + refresh CiTool.
        string defaultRoot = Path.Combine(TempRoot, "tpl-opt-default");
        Directory.CreateDirectory(Path.Combine(defaultRoot, "Windows", "System32"));
        StagedTemplateGuestEnvironment defaultStaged = await InvokeStageTemplateGuestEnvironmentToRootAsync(
            null,
            defaultRoot,
            fakeGuestAgent,
            winFspMsiPath: null,
            processorArchitecture: "amd64",
            imageLanguage: "en-US",
            provisioningOptions: new TemplateProvisioningOptions(
                TrimBackgroundServices: true,
                DisableSmartAppControl: true),
            cancellationToken: ct);

        string defaultScriptPath = Assert.Single(
            Directory.EnumerateFiles(Path.Combine(defaultRoot, "Windows", "Temp"), "*.cmd"));
        string defaultScript = await File.ReadAllTextAsync(defaultScriptPath, ct);

        int scCreateIdx = defaultScript.IndexOf(
            $"sc.exe create {defaultStaged.Layout.GuestAgentServiceName}",
            StringComparison.Ordinal);
        int trimFlagOnIdx = defaultScript.IndexOf(
            $"{GuestBackgroundOptimizationPolicy.BackgroundTrimEnabledValueName} /t REG_DWORD /d 1",
            StringComparison.Ordinal);
        int initPolicyIdx = defaultScript.IndexOf(
            $"--init-policy --service-name {defaultStaged.Layout.GuestAgentServiceName}",
            StringComparison.Ordinal);
        Assert.True(scCreateIdx >= 0 && trimFlagOnIdx > scCreateIdx && initPolicyIdx > trimFlagOnIdx,
            "BackgroundTrimEnabled must be written strictly after sc.exe create and before --init-policy.");

        Assert.Contains("VerifiedAndReputablePolicyState /t REG_DWORD /d 0", defaultScript, StringComparison.Ordinal);
        Assert.Contains("CiTool.exe --refresh --json <nul >nul 2>&1", defaultScript, StringComparison.Ordinal);
        Assert.DoesNotContain("CiTool.exe -r >nul", defaultScript, StringComparison.Ordinal);
        Assert.Contains("AllowTelemetry /t REG_DWORD /d 0", defaultScript, StringComparison.Ordinal);
        Assert.Contains("sc.exe config DiagTrack start= disabled", defaultScript, StringComparison.Ordinal);
        Assert.Contains("OneDriveSetup /f", defaultScript, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Registry\rgnupdt-run", defaultScript, StringComparison.Ordinal);

        // 2. Opt-out options (TrimBackgroundServices=false, DisableSmartAppControl=false)
        //    write BackgroundTrimEnabled=0 in the same order, omit optional trims & Smart App Control,
        //    and preserve Core Session / RAIL / OOBE commands.
        string minimalRoot = Path.Combine(TempRoot, "tpl-opt-minimal");
        Directory.CreateDirectory(Path.Combine(minimalRoot, "Windows", "System32"));
        StagedTemplateGuestEnvironment minimalStaged = await InvokeStageTemplateGuestEnvironmentToRootAsync(
            null,
            minimalRoot,
            fakeGuestAgent,
            winFspMsiPath: null,
            processorArchitecture: "amd64",
            imageLanguage: "en-US",
            provisioningOptions: new TemplateProvisioningOptions(
                TrimBackgroundServices: false,
                DisableSmartAppControl: false),
            cancellationToken: ct);

        string minimalScriptPath = Assert.Single(
            Directory.EnumerateFiles(Path.Combine(minimalRoot, "Windows", "Temp"), "*.cmd"));
        string minimalScript = await File.ReadAllTextAsync(minimalScriptPath, ct);

        int minScCreateIdx = minimalScript.IndexOf(
            $"sc.exe create {minimalStaged.Layout.GuestAgentServiceName}",
            StringComparison.Ordinal);
        int trimFlagOffIdx = minimalScript.IndexOf(
            $"{GuestBackgroundOptimizationPolicy.BackgroundTrimEnabledValueName} /t REG_DWORD /d 0",
            StringComparison.Ordinal);
        int minInitPolicyIdx = minimalScript.IndexOf(
            $"--init-policy --service-name {minimalStaged.Layout.GuestAgentServiceName}",
            StringComparison.Ordinal);
        Assert.True(minScCreateIdx >= 0 && trimFlagOffIdx > minScCreateIdx && minInitPolicyIdx > trimFlagOffIdx,
            "BackgroundTrimEnabled=0 must be written strictly after sc.exe create and before --init-policy.");

        Assert.DoesNotContain("VerifiedAndReputablePolicyState", minimalScript, StringComparison.Ordinal);
        Assert.DoesNotContain("CiTool.exe", minimalScript, StringComparison.Ordinal);
        Assert.DoesNotContain("AllowTelemetry", minimalScript, StringComparison.Ordinal);
        Assert.DoesNotContain("UpdateDefault", minimalScript, StringComparison.Ordinal);
        Assert.DoesNotContain("sc.exe config DiagTrack", minimalScript, StringComparison.Ordinal);
        Assert.DoesNotContain("sc.exe config edgeupdate", minimalScript, StringComparison.Ordinal);
        Assert.DoesNotContain(@"\Microsoft\Windows\Defrag\ScheduledDefrag", minimalScript, StringComparison.Ordinal);
        Assert.DoesNotContain("OneDriveSetup /f", minimalScript, StringComparison.Ordinal);

        // Core Session / RAIL / OOBE commands remain intact.
        Assert.Contains("EnableFirstLogonAnimation /t REG_DWORD /d 0", minimalScript, StringComparison.Ordinal);
        Assert.Contains("DisableAutomaticRestartSignOn /t REG_DWORD /d 1", minimalScript, StringComparison.Ordinal);
        Assert.Contains("RemoteAppLogoffTimeLimit /t REG_DWORD /d 3600000", minimalScript, StringComparison.Ordinal);
        Assert.Contains("DisablePrivacyExperience /t REG_DWORD /d 1", minimalScript, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Registry\rgnupdt-run", minimalScript, StringComparison.Ordinal);
        Assert.Contains(@"\Microsoft\Windows\Registry\rgnupdt-cleanup", minimalScript, StringComparison.Ordinal);

        // 3. OfflineTemplateHiveConfigurator uses the exact sign-extended x64 HKEY_LOCAL_MACHINE handle,
        //    validates hive presence, and resolves Select\Current accurately.
        Assert.Equal(Registry.LocalMachine.Handle.DangerousGetHandle(), OfflineTemplateHiveConfigurator.HkeyLocalMachine);
        Assert.Throws<FileNotFoundException>(() =>
            OfflineTemplateHiveConfigurator.ApplyOfflineTemplatePolicies(
                defaultRoot,
                new TemplateProvisioningOptions(TrimBackgroundServices: true, DisableSmartAppControl: true)));

        string testRootKey = $@"Software\SandvisorTest_{Guid.NewGuid():N}";
        try
        {
            using RegistryKey syntheticSystem = Registry.CurrentUser.CreateSubKey(testRootKey, writable: true)!;
            Assert.Equal(1u, OfflineTemplateHiveConfigurator.ReadCurrentControlSetIndex(syntheticSystem.Handle));

            using (RegistryKey selectKey = syntheticSystem.CreateSubKey("Select", writable: true)!)
            {
                selectKey.SetValue("Current", 2, RegistryValueKind.DWord);
            }

            Assert.Equal(2u, OfflineTemplateHiveConfigurator.ReadCurrentControlSetIndex(syntheticSystem.Handle));
        }
        finally
        {
            Registry.CurrentUser.DeleteSubKeyTree(testRootKey, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public async Task TemplateProvisioningService_PrefersVerifiedSiblingWinFspAndRejectsCorruptCache()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;

        string dataRoot = Path.Combine(TempRoot, "provisioning-data");
        Directory.CreateDirectory(dataRoot);

        using var configStore = new SandvisorConfigStore(dataRoot);
        configStore.EnsureDirectoryStructure();

        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var guestControlClient = new GuestControlClient(NullLogger.Instance);

        await using var provisioningService = new TemplateProvisioningService(
            configStore,
            vhdxManager,
            baseImageBuilder,
            hcsComputeManager,
            guestControlClient,
            NullLogger.Instance,
            ct);

        // Verify expected WinFsp SHA-256 constant format and reject mismatched/missing temp files.
        Assert.Equal(64, SandvisorConstants.WinFspExpectedSha256.Length);
        Assert.All(SandvisorConstants.WinFspExpectedSha256, ch => Assert.True(char.IsAsciiHexDigitLower(ch)));

        string corruptTempFile = Path.Combine(TempRoot, "corrupt-winfsp.msi");
        byte[] corruptPayload = Encoding.UTF8.GetBytes("corrupted-winfsp-installer-bytes");
        await File.WriteAllBytesAsync(corruptTempFile, corruptPayload, ct);
        string expectedCorruptSha = Convert.ToHexStringLower(SHA256.HashData(corruptPayload));

        Assert.False(TemplateProvisioningService.VerifyWinFspSha256(corruptTempFile, out string? syncCorruptSha));
        Assert.Equal(expectedCorruptSha, syncCorruptSha, StringComparer.Ordinal);

        (bool asyncCorruptValid, string? asyncCorruptSha) = await TemplateProvisioningService.VerifyWinFspSha256Async(
            corruptTempFile,
            ct);
        Assert.False(asyncCorruptValid);
        Assert.Equal(expectedCorruptSha, asyncCorruptSha, StringComparer.Ordinal);

        string missingTempFile = Path.Combine(TempRoot, "nonexistent-winfsp.msi");
        Assert.False(TemplateProvisioningService.VerifyWinFspSha256(missingTempFile, out string? missingSyncSha));
        Assert.Null(missingSyncSha);

        (bool missingAsyncValid, string? missingAsyncSha) = await TemplateProvisioningService.VerifyWinFspSha256Async(
            missingTempFile,
            ct);
        Assert.False(missingAsyncValid);
        Assert.Null(missingAsyncSha);

        string siblingMsi = Path.Combine(AppContext.BaseDirectory, SandvisorConstants.WinFspInstallerFileName);
        string cachedMsi = Path.Combine(configStore.CacheDirectory, SandvisorConstants.WinFspInstallerFileName);
        bool siblingPreExisted = File.Exists(siblingMsi);
        string? localVerifiedSource = TryFindLocalVerifiedWinFspMsiPath();

        try
        {
            if (!siblingPreExisted)
            {
                // 1. Corrupt cached MSI with no sibling present must be rejected and deleted.
                await File.WriteAllBytesAsync(cachedMsi, corruptPayload, ct);
                Assert.True(File.Exists(cachedMsi));

                string? resolvedCorruptOnly = provisioningService.ResolveExistingWinFspPath(null);
                Assert.Null(resolvedCorruptOnly);
                Assert.False(File.Exists(cachedMsi));

                if (localVerifiedSource is not null)
                {
                    // 2. Real verified WinFsp MSI passes both sync and async SHA-256 verification.
                    Assert.True(TemplateProvisioningService.VerifyWinFspSha256(localVerifiedSource, out string? verifiedSyncSha));
                    Assert.Equal(SandvisorConstants.WinFspExpectedSha256, verifiedSyncSha, StringComparer.Ordinal);

                    (bool verifiedAsyncValid, string? verifiedAsyncSha) = await TemplateProvisioningService.VerifyWinFspSha256Async(
                        localVerifiedSource,
                        ct);
                    Assert.True(verifiedAsyncValid);
                    Assert.Equal(SandvisorConstants.WinFspExpectedSha256, verifiedAsyncSha, StringComparer.Ordinal);

                    // 3. Corrupt sibling is ignored and resolution falls back to verified cached MSI.
                    await File.WriteAllBytesAsync(siblingMsi, corruptPayload, ct);
                    File.Copy(localVerifiedSource, cachedMsi, overwrite: true);

                    string? resolvedFromCache = provisioningService.ResolveExistingWinFspPath(null);
                    Assert.Equal(cachedMsi, resolvedFromCache, StringComparer.OrdinalIgnoreCase);
                    Assert.True(File.Exists(siblingMsi));

                    // 4. Verified sibling WinFsp MSI is preferred over cached MSI.
                    File.Copy(localVerifiedSource, siblingMsi, overwrite: true);

                    string? resolvedFromSibling = provisioningService.ResolveExistingWinFspPath(null);
                    Assert.Equal(siblingMsi, resolvedFromSibling, StringComparer.OrdinalIgnoreCase);
                }
                else
                {
                    // Offline checkout without vendor-cache: corrupt sibling + corrupt cache both rejected, cache cleaned.
                    await File.WriteAllBytesAsync(siblingMsi, corruptPayload, ct);
                    await File.WriteAllBytesAsync(cachedMsi, corruptPayload, ct);

                    string? resolvedBothCorrupt = provisioningService.ResolveExistingWinFspPath(null);
                    Assert.Null(resolvedBothCorrupt);
                    Assert.False(File.Exists(cachedMsi));
                }
            }
            else
            {
                // Pre-existing sibling MSI in output directory is verified and preferred over corrupt cache.
                Assert.True(TemplateProvisioningService.VerifyWinFspSha256(siblingMsi, out string? preExistingSha));
                Assert.Equal(SandvisorConstants.WinFspExpectedSha256, preExistingSha, StringComparer.Ordinal);

                await File.WriteAllBytesAsync(cachedMsi, corruptPayload, ct);
                string? resolvedSibling = provisioningService.ResolveExistingWinFspPath(null);
                Assert.Equal(siblingMsi, resolvedSibling, StringComparer.OrdinalIgnoreCase);
            }
        }
        finally
        {
            if (!siblingPreExisted && File.Exists(siblingMsi))
            {
                try
                {
                    File.Delete(siblingMsi);
                }
                catch (IOException)
                {
                    // Best-effort cleanup of test-staged sibling MSI.
                }
                catch (UnauthorizedAccessException)
                {
                    // Best-effort cleanup of test-staged sibling MSI.
                }
            }
        }
    }

    private static string? TryFindLocalVerifiedWinFspMsiPath()
    {
        string sibling = Path.Combine(AppContext.BaseDirectory, SandvisorConstants.WinFspInstallerFileName);
        if (File.Exists(sibling) && TemplateProvisioningService.VerifyWinFspSha256(sibling, out _))
        {
            return sibling;
        }

        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int depth = 0; depth < 8 && dir is not null; depth++)
        {
            string vendorCandidate = Path.Combine(
                dir.FullName,
                "artifacts",
                "vendor-cache",
                SandvisorConstants.WinFspInstallerFileName);
            if (File.Exists(vendorCandidate) && TemplateProvisioningService.VerifyWinFspSha256(vendorCandidate, out _))
            {
                return vendorCandidate;
            }

            dir = dir.Parent;
        }

        string programDataCandidate = Path.Combine(
            SandvisorConstants.DefaultDataRoot,
            "cache",
            SandvisorConstants.WinFspInstallerFileName);
        if (File.Exists(programDataCandidate) && TemplateProvisioningService.VerifyWinFspSha256(programDataCandidate, out _))
        {
            return programDataCandidate;
        }

        return null;
    }

    [UnsafeAccessor(UnsafeAccessorKind.StaticMethod, Name = "StageTemplateGuestEnvironmentToRootAsync")]
    private static extern Task<StagedTemplateGuestEnvironment> InvokeStageTemplateGuestEnvironmentToRootAsync(
        BaseImageBuilder? target,
        string windowsRoot,
        string guestAgentBinaryPath,
        string? winFspMsiPath,
        string? processorArchitecture,
        string? imageLanguage,
        TemplateProvisioningOptions? provisioningOptions,
        CancellationToken cancellationToken);
}
