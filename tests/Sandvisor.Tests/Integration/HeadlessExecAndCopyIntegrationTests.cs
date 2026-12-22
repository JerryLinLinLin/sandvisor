using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.GuestAgent.Services;
using Sandvisor.Service.Ipc;
using Sandvisor.Service.Orchestration;
using Sandvisor.Tests.Helpers;
using Xunit;
using CliProgram = Sandvisor.Cli.Program;

namespace Sandvisor.Tests.Integration;

public sealed class HeadlessExecAndCopyIntegrationTests : IAsyncDisposable
{
    private const ulong TestVhdxVirtualSizeBytes = 16UL * 1024 * 1024;
    private const uint TestVhdxBlockSizeBytes = 1 * 1024 * 1024;

    private readonly string _tempRoot;
    private readonly string _originalLanguage;
    private readonly List<string> _junctionsToCleanup = [];

    public HeadlessExecAndCopyIntegrationTests()
    {
        _originalLanguage = SandvisorLocalizer.ConfiguredLanguage;
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SandvisorExecCpTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    public ValueTask DisposeAsync()
    {
        SandvisorLocalizer.SetLanguage(_originalLanguage);

        for (int i = _junctionsToCleanup.Count - 1; i >= 0; i--)
        {
            TryDeleteJunction(_junctionsToCleanup[i]);
        }

        try
        {
            if (Directory.Exists(_tempRoot))
            {
                Directory.Delete(_tempRoot, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }

        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task EndToEndExecStreamingShellArgsEnvStdinTimeoutJobTreeAndZeroGuiRegressionAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await using FullExecStackFixture fixture = await CreateFullExecStackFixtureAsync("exec-e2e", ct);
        string workDir = Path.Combine(fixture.GuestProfileDir, "workdir");
        Directory.CreateDirectory(workDir);

        // 1. Direct argv with spaces/quotes, --workdir, --env (including -- as value), and guest flags after --.
        (int directExit, string directOut, string directErr) = await fixture.InvokeCliAsync(
            [
                "exec", fixture.SandboxId,
                "-w", workDir,
                "-e", "SV_TEST_VAL=hello world",
                "-e", "SV_DASH=--",
                "--json",
                "--",
                "cmd.exe", "/c", "echo %CD%::%SV_TEST_VAL%::%SV_DASH%::--help::--json",
            ]);
        Assert.Equal(0, directExit);
        Assert.True(string.IsNullOrWhiteSpace(directErr), directErr);
        Assert.DoesNotContain(fixture.PlaintextPasswordMarker, directOut, StringComparison.Ordinal);
        using (JsonDocument doc = JsonDocument.Parse(directOut))
        {
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("exec", doc.RootElement.GetProperty("command").GetString());
            JsonElement data = doc.RootElement.GetProperty("data");
            Assert.Equal("completed", data.GetProperty("status").GetString());
            Assert.Equal(0, data.GetProperty("exitCode").GetInt32());
            Assert.Equal("utf8", data.GetProperty("outputEncoding").GetString());
            string stdout = data.GetProperty("stdout").GetString() ?? string.Empty;
            Assert.Contains("hello world::--::--help::--json", stdout, StringComparison.Ordinal);
            Assert.Contains(Path.GetFileName(workDir), stdout, StringComparison.OrdinalIgnoreCase);
        }

        // 2. --shell cmd with parentheses and %VAR% (must NOT wrap in (...) which breaks cmd syntax) + multiline rejection.
        (int cmdExit, string cmdOut, string cmdErr) = await fixture.InvokeCliAsync(
            [
                "exec", fixture.SandboxId,
                "--shell", "cmd",
                "-e", "SV_PAR=ok_val",
                "--json",
                "--",
                "echo (parentheses) %SV_PAR%",
            ]);
        Assert.Equal(0, cmdExit);
        Assert.True(string.IsNullOrWhiteSpace(cmdErr), cmdErr);
        using (JsonDocument doc = JsonDocument.Parse(cmdOut))
        {
            JsonElement data = doc.RootElement.GetProperty("data");
            Assert.Equal(0, data.GetProperty("exitCode").GetInt32());
            Assert.Contains("(parentheses) ok_val", data.GetProperty("stdout").GetString(), StringComparison.Ordinal);
        }

        (int multiLineExit, _, string multiLineErr) = await fixture.InvokeCliAsync(
            ["exec", fixture.SandboxId, "--shell", "cmd", "--json", "--", "echo line1\necho line2"]);
        Assert.NotEqual(0, multiLineExit);
        Assert.Contains("multiline", multiLineErr, StringComparison.OrdinalIgnoreCase);

        // 3. --shell powershell UTF-8 Chinese output + --output-encoding base64.
        const string ChineseMarker = "你好沙盒_UTF8";
        (int psExit, string psOut, string psErr) = await fixture.InvokeCliAsync(
            ["exec", fixture.SandboxId, "--shell", "powershell", "--json", "--", $"Write-Output '{ChineseMarker}'"]);
        Assert.Equal(0, psExit);
        Assert.True(string.IsNullOrWhiteSpace(psErr), psErr);
        using (JsonDocument doc = JsonDocument.Parse(psOut))
        {
            Assert.Contains(ChineseMarker, doc.RootElement.GetProperty("data").GetProperty("stdout").GetString(), StringComparison.Ordinal);
        }

        (int b64Exit, string b64Out, string b64Err) = await fixture.InvokeCliAsync(
            [
                "exec", fixture.SandboxId,
                "--shell", "cmd",
                "--output-encoding", "base64",
                "--json",
                "--",
                "echo B64_OK",
            ]);
        Assert.Equal(0, b64Exit);
        Assert.True(string.IsNullOrWhiteSpace(b64Err), b64Err);
        using (JsonDocument doc = JsonDocument.Parse(b64Out))
        {
            JsonElement data = doc.RootElement.GetProperty("data");
            Assert.Equal("base64", data.GetProperty("outputEncoding").GetString());
            string decoded = Encoding.UTF8.GetString(Convert.FromBase64String(data.GetProperty("stdout").GetString()!));
            Assert.Contains("B64_OK", decoded, StringComparison.Ordinal);
        }

        // 4. Non-zero guest exit code semantics: --json -> CLI exit 0 with data.exitCode=42; Human -> CLI exit 42.
        (int nzJsonExit, string nzJsonOut, string nzJsonErr) = await fixture.InvokeCliAsync(
            ["exec", fixture.SandboxId, "--shell", "cmd", "--json", "--", "exit /b 42"]);
        Assert.Equal(0, nzJsonExit);
        Assert.True(string.IsNullOrWhiteSpace(nzJsonErr), nzJsonErr);
        using (JsonDocument doc = JsonDocument.Parse(nzJsonOut))
        {
            Assert.Equal(42, doc.RootElement.GetProperty("data").GetProperty("exitCode").GetInt32());
        }

        (int nzHumanExit, _, _) = await fixture.InvokeCliAsync(
            ["exec", fixture.SandboxId, "--shell", "cmd", "--", "exit /b 42"]);
        Assert.Equal(42, nzHumanExit);

        // 5. Raw stdin streaming + EOF (via RawStdin MemoryStream).
        byte[] stdinPayload = Encoding.UTF8.GetBytes("hello-from-stdin-99\r\n");
        (int stdinExit, string stdinOut, string stdinErr) = await fixture.InvokeCliAsync(
            [
                "exec", fixture.SandboxId,
                "--stdin",
                "--shell", "powershell",
                "--json",
                "--",
                "$line = [Console]::In.ReadLine(); Write-Output ('ECHO:' + $line)",
            ],
            rawStdinBytes: stdinPayload);
        Assert.Equal(0, stdinExit);
        Assert.True(string.IsNullOrWhiteSpace(stdinErr), stdinErr);
        using (JsonDocument doc = JsonDocument.Parse(stdinOut))
        {
            Assert.Contains("ECHO:hello-from-stdin-99", doc.RootElement.GetProperty("data").GetProperty("stdout").GetString(), StringComparison.Ordinal);
        }

        // 6. Timeout kills parent + grandchild process tree AND emits ok:true JSON on stdout with exit code 7 and empty stderr.
        string psGrandchildScript =
            "$c = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c ping -n 60 127.0.0.1 >nul' -WindowStyle Hidden -PassThru; " +
            "Write-Output ('GRANDCHILD_PID=' + $c.Id); [Console]::Out.Flush(); Start-Sleep -Seconds 30";
        (int toExit, string toOut, string toErr) = await fixture.InvokeCliAsync(
            ["exec", fixture.SandboxId, "--shell", "powershell", "--timeout", "5", "--json", "--", psGrandchildScript]);
        Assert.Equal(CliExitCodes.Timeout, toExit);
        Assert.True(string.IsNullOrWhiteSpace(toErr), $"Expected empty stderr on JSON timeout, got: {toErr}");
        int? grandchildPid = null;
        using (JsonDocument doc = JsonDocument.Parse(toOut))
        {
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
            JsonElement data = doc.RootElement.GetProperty("data");
            Assert.Equal(ExecJobStatuses.TimedOut, data.GetProperty("status").GetString());
            Assert.True(data.GetProperty("timedOut").GetBoolean());
            string partialOut = data.GetProperty("stdout").GetString() ?? string.Empty;
            int idx = partialOut.IndexOf("GRANDCHILD_PID=", StringComparison.Ordinal);
            Assert.True(idx >= 0, $"Expected GRANDCHILD_PID in partial stdout, got: '{partialOut}'");
            string pidText = partialOut[(idx + "GRANDCHILD_PID=".Length)..].Split(['\r', '\n', ' '], StringSplitOptions.RemoveEmptyEntries)[0];
            grandchildPid = int.Parse(pidText, CultureInfo.InvariantCulture);
        }

        Assert.NotNull(grandchildPid);
        await WaitUntilProcessExitedAsync(grandchildPid.Value, TimeSpan.FromSeconds(5), ct);

        // 7. 2-second post-exit drain + straggler termination warning when a detached child keeps stdout handle open.
        (int stragglerExit, string stragglerOut, string stragglerErr) = await fixture.InvokeCliAsync(
            ["exec", fixture.SandboxId, "--shell", "cmd", "--json", "--", "start /b ping -n 30 127.0.0.1 & echo PRIMARY_FINISHED"]);
        Assert.Equal(0, stragglerExit);
        Assert.True(string.IsNullOrWhiteSpace(stragglerErr), stragglerErr);
        using (JsonDocument doc = JsonDocument.Parse(stragglerOut))
        {
            JsonElement data = doc.RootElement.GetProperty("data");
            Assert.Equal(0, data.GetProperty("exitCode").GetInt32());
            Assert.Contains("PRIMARY_FINISHED", data.GetProperty("stdout").GetString(), StringComparison.Ordinal);
            Assert.True(
                doc.RootElement.TryGetProperty("warnings", out JsonElement warningsEl)
                && warningsEl.GetArrayLength() > 0,
                $"Expected straggler termination warning in JSON envelope: {stragglerOut}");
        }

        // 8. Zero GUI regression: while a headless exec is running, ActiveProcessCount == 0, ProcessTreeExited == false,
        //    ActiveNonExecTrackedProcessCount == 0, and ActiveExecCount >= 1.
        (int detExit, string detOut, _) = await fixture.InvokeCliAsync(
            ["exec", fixture.SandboxId, "--detach", "--shell", "cmd", "--json", "--", "ping -n 30 127.0.0.1 >nul"]);
        Assert.Equal(0, detExit);
        string activeExecId;
        using (JsonDocument doc = JsonDocument.Parse(detOut))
        {
            activeExecId = doc.RootElement.GetProperty("data").GetProperty("executionId").GetString()!;
        }

        try
        {
            GuestControlResponse? activeProcResp = await fixture.GuestControlClient.TryGetActiveProcessesAsync(fixture.RuntimeVmId, ct);
            Assert.NotNull(activeProcResp);
            Assert.True(activeProcResp.Success);
            Assert.Equal(0, activeProcResp.ActiveProcessCount);
            Assert.False(activeProcResp.ProcessTreeExited);
            Assert.True(activeProcResp.ActiveExecCount >= 1);
            Assert.Equal(0, fixture.TelemetryCollector.ActiveNonExecTrackedProcessCount);
        }
        finally
        {
            (int killExit, _, _) = await fixture.InvokeCliAsync(["sandbox", "job", "kill", fixture.SandboxId, activeExecId, "--json"]);
            Assert.Equal(0, killExit);
        }

        // status --json surfaces guestUserProfilePath and activeExecCount cleanly.
        (int statusExit, string statusOut, _) = await fixture.InvokeCliAsync(["status", "--json"]);
        Assert.Equal(0, statusExit);
        Assert.Contains("guestUserProfilePath", statusOut, StringComparison.Ordinal);
        Assert.Contains("activeExecCount", statusOut, StringComparison.Ordinal);

        // 9. Fail-closed when K_vm session key cannot be bootstrapped (unauthenticated GuestControlServer).
        (int noKeyExit, _, string noKeyErr) = await fixture.InvokeCliAsync(
            ["exec", fixture.UnauthenticatedSandboxId, "--json", "--", "cmd.exe", "/c", "echo blocked"]);
        Assert.Equal(CliExitCodes.PreconditionFailed, noKeyExit);
        Assert.Contains("authenticated control channel", noKeyErr, StringComparison.OrdinalIgnoreCase);

        // 10. Direct .bat execution quotes cmd.exe metacharacters (preventing & command injection) and rejects quote+meta.
        string batPath = Path.Combine(workDir, "echo-arg.bat");
        await File.WriteAllTextAsync(batPath, "@echo off\r\necho ARG1=%1\r\n", ct);
        (int batExit, string batOut, string batErr) = await fixture.InvokeCliAsync(
            ["exec", fixture.SandboxId, "--json", "--", batPath, "safe&echo INJECTED_BAD"]);
        Assert.Equal(0, batExit);
        Assert.True(string.IsNullOrWhiteSpace(batErr), batErr);
        using (JsonDocument doc = JsonDocument.Parse(batOut))
        {
            string stdout = doc.RootElement.GetProperty("data").GetProperty("stdout").GetString() ?? string.Empty;
            Assert.Contains("ARG1=\"safe&echo INJECTED_BAD\"", stdout, StringComparison.Ordinal);
            Assert.DoesNotContain("\nINJECTED_BAD", stdout, StringComparison.Ordinal);
        }

        (int batQuoteMetaExit, _, _) = await fixture.InvokeCliAsync(
            ["exec", fixture.SandboxId, "--json", "--", batPath, "a\"&calc"]);
        Assert.NotEqual(0, batQuoteMetaExit);

        // 11. Stopped cross-user sandbox returns ElevationRequired without disclosing another user's sandbox name
        //     (uses an explicit non-admin CallerIdentityInfo so the assertion stays deterministic on elevated CI runners).
        const string OtherUserSecretName = "OtherUserPrivateBoxName_DO_NOT_DISCLOSE";
        await fixture.SeedStoppedSandboxAsync("sbx-other-stopped", OtherUserSecretName, "S-1-5-21-999-999-999-1002", ct);
        var nonAdminCaller = new CallerIdentityInfo(
            ProcessId: 0,
            Sid: PipeSecurityHelper.GetCurrentUserSid(),
            IsElevatedAdmin: false);
        IpcResponse crossJobResp = await fixture.Orchestrator.HandleRequestAsync(
            new IpcRequest(
                "cross-job-1",
                IpcCommandNames.ExecJobControl,
                ExecJobControl: new ExecJobControlRequest("sbx-other-stopped", ExecJobActions.List)),
            nonAdminCaller,
            ct);
        Assert.False(crossJobResp.Success);
        Assert.Equal(IpcErrorCodes.ElevationRequired, crossJobResp.ErrorCode);
        Assert.DoesNotContain(OtherUserSecretName, crossJobResp.ErrorMessage ?? string.Empty, StringComparison.Ordinal);

        using (var crossStreamPipe = new MemoryStream())
        {
            await fixture.Orchestrator.HandleStreamingRequestAsync(
                new IpcRequest(
                    "cross-exec-1",
                    IpcCommandNames.ExecCommand,
                    ExecCommand: new ExecCommandRequest("sbx-other-stopped", ["whoami"])),
                crossStreamPipe,
                nonAdminCaller,
                ct);
            crossStreamPipe.Position = 0;
            IpcResponse? crossExecResp = await IpcFraming.ReceiveAsync(
                crossStreamPipe,
                SandvisorIpcJsonContext.Default.IpcResponse,
                ct);
            Assert.NotNull(crossExecResp);
            Assert.False(crossExecResp.Success);
            Assert.Equal(IpcErrorCodes.ElevationRequired, crossExecResp.ErrorCode);
            Assert.DoesNotContain(OtherUserSecretName, crossExecResp.ErrorMessage ?? string.Empty, StringComparison.Ordinal);
        }

        // 12. Pre-bootstrap unauthenticated GuestControlServer with RequireAuthenticatedChannelsForVpnAndRdp rejects ExecCommandStream.
        var strictKeyStore = new GuestSessionKeyStore(enableVolatileRegistryPersistence: false, requireAuthenticatedChannelsForVpnAndRdp: true);
        var strictListener = new TcpListener(IPAddress.Loopback, 0);
        await using var strictServer = new GuestControlServer(
            strictListener,
            ensureUserProfileForPathOverride: static _ => new GuestProfileEnsureResult(GuestProfileEnsureStatus.NotALocalUser),
            resolveGuestUserProfilePathOverride: () => fixture.GuestProfileDir,
            sessionKeyStore: strictKeyStore);
        strictServer.Start();
        int strictPort = Assert.NotNull(strictServer.LocalListenPort);
        using (var rawTcp = new TcpClient())
        {
            await rawTcp.ConnectAsync(IPAddress.Loopback, strictPort, ct);
            await using NetworkStream rawStream = rawTcp.GetStream();
            await IpcFraming.SendAsync(
                rawStream,
                new GuestControlRequest(
                    RequestId: "preboot-1",
                    Command: GuestControlCommands.ExecCommandStream,
                    ExecStart: new GuestExecStartRequest("exec-pre", ["whoami"])),
                SandvisorIpcJsonContext.Default.GuestControlRequest,
                ct);
            ExecStreamFrame? frame = await IpcFraming.ReceiveAsync(rawStream, SandvisorIpcJsonContext.Default.ExecStreamFrame, ct);
            Assert.NotNull(frame);
            Assert.Equal(ExecStreamFrameTypes.Error, frame.Type);
            Assert.Equal(IpcErrorCodes.AccessDenied, frame.ErrorCode);
        }

        // 13. KernelTelemetryCollector preserves headless exec classification across retroactive exited-child adoption
        //     so ActiveNonExecTrackedProcessCount stays 0.
        using (var lineageCollector = new KernelTelemetryCollector(enableEtwSession: false))
        {
            lineageCollector.SetTelemetryEnabled(true);
            lineageCollector.RecordProcessStart(50002, 50001, @"C:\Tools\wrapper.exe", "wrapper.exe");
            lineageCollector.RecordProcessStart(50003, 50002, @"C:\Tools\grandchild.exe", "grandchild.exe");
            lineageCollector.RecordProcessStop(50002, exitCode: 0);
            lineageCollector.RegisterJobTrackedProcess(50001, isHeadlessExec: true);
            Assert.Equal(0, lineageCollector.ActiveNonExecTrackedProcessCount);
            lineageCollector.RecordProcessStop(50003, exitCode: 0);
            lineageCollector.MarkHeadlessExecProcessExited(50001, exitCode: 0);
            Assert.Equal(0, lineageCollector.ActiveNonExecTrackedProcessCount);
        }
    }

    [Fact]
    public async Task DetachedJobsLifecycleConcurrencyCapAndLruEvictionAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await using FullExecStackFixture fixture = await CreateFullExecStackFixtureAsync("exec-jobs", ct);

        // 1. Start a long detached job -> list -> status -> wait timeout (does NOT kill!) -> kill.
        (int startExit, string startOut, string startErr) = await fixture.InvokeCliAsync(
            ["sandbox", "exec", fixture.SandboxId, "--detach", "--shell", "cmd", "--json", "--", "echo JOB_ALIVE & ping -n 45 127.0.0.1 >nul"]);
        Assert.Equal(0, startExit);
        Assert.True(string.IsNullOrWhiteSpace(startErr), startErr);
        string jobId;
        using (JsonDocument doc = JsonDocument.Parse(startOut))
        {
            JsonElement data = doc.RootElement.GetProperty("data");
            jobId = data.GetProperty("executionId").GetString()!;
            Assert.Equal(ExecJobStatuses.Running, data.GetProperty("status").GetString());
        }

        (int listExit, string listOut, _) = await fixture.InvokeCliAsync(["sandbox", "job", "list", fixture.SandboxId, "--json"]);
        Assert.Equal(0, listExit);
        Assert.Contains(jobId, listOut, StringComparison.Ordinal);

        (int waitToExit, string waitToOut, string waitToErr) = await fixture.InvokeCliAsync(
            ["sandbox", "job", "wait", fixture.SandboxId, jobId, "--timeout", "1", "--json"]);
        Assert.Equal(CliExitCodes.Timeout, waitToExit);
        Assert.True(string.IsNullOrWhiteSpace(waitToErr), waitToErr);
        using (JsonDocument doc = JsonDocument.Parse(waitToOut))
        {
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
            JsonElement data = doc.RootElement.GetProperty("data");
            Assert.True(data.GetProperty("timedOut").GetBoolean());
            Assert.Equal(ExecJobStatuses.Running, data.GetProperty("status").GetString());
        }

        // Verify job is STILL running after wait timeout, then kill it.
        (int stExit, string stOut, _) = await fixture.InvokeCliAsync(["sandbox", "job", "status", fixture.SandboxId, jobId, "--json"]);
        Assert.Equal(0, stExit);
        using (JsonDocument doc = JsonDocument.Parse(stOut))
        {
            Assert.Equal(ExecJobStatuses.Running, doc.RootElement.GetProperty("data").GetProperty("status").GetString());
        }

        (int killExit, string killOut, _) = await fixture.InvokeCliAsync(["sandbox", "job", "kill", fixture.SandboxId, jobId, "--json"]);
        Assert.Equal(0, killExit);
        using (JsonDocument doc = JsonDocument.Parse(killOut))
        {
            Assert.Equal(ExecJobStatuses.Canceled, doc.RootElement.GetProperty("data").GetProperty("status").GetString());
        }

        // 2. Active concurrency cap (max 8 active; 9th fails with ExecConcurrencyLimit / exit 6).
        List<string> concurrentIds = [];
        try
        {
            for (int i = 0; i < GuestCommandExecutor.MaxConcurrentActiveJobs; i++)
            {
                (int e, string o, string err) = await fixture.InvokeCliAsync(
                    ["exec", fixture.SandboxId, "--detach", "--shell", "cmd", "--json", "--", "ping -n 45 127.0.0.1 >nul"]);
                Assert.Equal(0, e);
                Assert.True(string.IsNullOrWhiteSpace(err), err);
                using JsonDocument d = JsonDocument.Parse(o);
                concurrentIds.Add(d.RootElement.GetProperty("data").GetProperty("executionId").GetString()!);
            }

            (int ninthExit, _, string ninthErr) = await fixture.InvokeCliAsync(
                ["exec", fixture.SandboxId, "--detach", "--shell", "cmd", "--json", "--", "echo too-many"]);
            Assert.Equal(CliExitCodes.PreconditionFailed, ninthExit);
            Assert.Contains(IpcErrorCodes.Conflict, ninthErr, StringComparison.Ordinal);
        }
        finally
        {
            foreach (string id in concurrentIds)
            {
                _ = await fixture.InvokeCliAsync(["sandbox", "job", "kill", fixture.SandboxId, id, "--json"]);
            }
        }

        // 3. Completed LRU eviction (max 16 retained): run 18 short detached jobs -> oldest evicted (NotFound / exit 4), newest retained.
        List<string> completedIds = [];
        for (int i = 0; i < GuestCommandExecutor.MaxRetainedCompletedJobs + 2; i++)
        {
            (int e, string o, string err) = await fixture.InvokeCliAsync(
                ["exec", fixture.SandboxId, "--detach", "--shell", "cmd", "--json", "--", $"echo LRU_{i}"]);
            Assert.Equal(0, e);
            Assert.True(string.IsNullOrWhiteSpace(err), err);
            using JsonDocument d = JsonDocument.Parse(o);
            string id = d.RootElement.GetProperty("data").GetProperty("executionId").GetString()!;
            completedIds.Add(id);

            (int waitExit, _, string waitErr) = await fixture.InvokeCliAsync(
                ["sandbox", "job", "wait", fixture.SandboxId, id, "--timeout", "15", "--json"]);
            Assert.Equal(0, waitExit);
            Assert.True(string.IsNullOrWhiteSpace(waitErr), waitErr);
        }

        (int oldestExit, _, _) = await fixture.InvokeCliAsync(
            ["sandbox", "job", "status", fixture.SandboxId, completedIds[0], "--json"]);
        Assert.Equal(CliExitCodes.NotFound, oldestExit);

        (int newestExit, string newestOut, _) = await fixture.InvokeCliAsync(
            ["sandbox", "job", "status", fixture.SandboxId, completedIds[^1], "--json"]);
        Assert.Equal(0, newestExit);
        Assert.Contains($"LRU_{completedIds.Count - 1}", newestOut, StringComparison.Ordinal);
    }

    [Fact]
    public async Task BidirectionalCopyFilesDirectoriesOverwriteLimitsAndReparseSecurityAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        await using FullExecStackFixture fixture = await CreateFullExecStackFixtureAsync("cp-e2e", ct);

        string hostWork = Path.Combine(_tempRoot, "cp-host-work");
        string guestWork = Path.Combine(fixture.GuestProfileDir, "cp-guest-work");
        Directory.CreateDirectory(hostWork);
        Directory.CreateDirectory(guestWork);

        // 1. Multi-chunk (> 1.5 MiB) single-file round-trip Host -> Sandbox -> Host with exact SHA-256 verification.
        byte[] largePayload = new byte[1_600_000];
        RandomNumberGenerator.Fill(largePayload);
        string expectedSha = Convert.ToHexStringLower(SHA256.HashData(largePayload));

        string hostLargeSrc = Path.Combine(hostWork, "payload.bin");
        await File.WriteAllBytesAsync(hostLargeSrc, largePayload, ct);

        string guestLargeDst = Path.Combine(guestWork, "uploaded.bin");
        (int upExit, string upOut, string upErr) = await fixture.InvokeCliAsync(
            ["cp", hostLargeSrc, $"{fixture.SandboxId}:{guestLargeDst}", "--json"]);
        Assert.True(upExit == 0, $"cp upload failed with exit {upExit}. stderr: {upErr}");
        Assert.True(string.IsNullOrWhiteSpace(upErr), upErr);
        using (JsonDocument doc = JsonDocument.Parse(upOut))
        {
            JsonElement data = doc.RootElement.GetProperty("data");
            Assert.Equal(CopyDirections.ToSandbox, data.GetProperty("direction").GetString());
            Assert.Equal(1, data.GetProperty("filesCopied").GetInt32());
            Assert.Equal(largePayload.Length, data.GetProperty("bytesTransferred").GetInt64());
            Assert.Equal(expectedSha, data.GetProperty("sha256").GetString(), ignoreCase: true);
        }

        Assert.Equal(expectedSha, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(guestLargeDst, ct))));

        string hostRoundTripDst = Path.Combine(hostWork, "downloaded.bin");
        (int dnExit, string dnOut, string dnErr) = await fixture.InvokeCliAsync(
            ["sandbox", "cp", $"{fixture.SandboxId}:{guestLargeDst}", hostRoundTripDst, "--json"]);
        Assert.Equal(0, dnExit);
        Assert.True(string.IsNullOrWhiteSpace(dnErr), dnErr);
        using (JsonDocument doc = JsonDocument.Parse(dnOut))
        {
            JsonElement data = doc.RootElement.GetProperty("data");
            Assert.Equal(CopyDirections.FromSandbox, data.GetProperty("direction").GetString());
            Assert.Equal(expectedSha, data.GetProperty("sha256").GetString(), ignoreCase: true);
        }

        Assert.Equal(expectedSha, Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(hostRoundTripDst, ct))));

        // 2. Existing directory destination appends source filename in both directions.
        string smallHostFile = Path.Combine(hostWork, "note.txt");
        await File.WriteAllTextAsync(smallHostFile, "hello-dir-append", ct);
        string guestSubDir = Path.Combine(guestWork, "drop-dir");
        Directory.CreateDirectory(guestSubDir);
        (int appUpExit, _, string appUpErr) = await fixture.InvokeCliAsync(
            ["cp", smallHostFile, $"{fixture.SandboxId}:{guestSubDir}", "--json"]);
        Assert.Equal(0, appUpExit);
        Assert.True(string.IsNullOrWhiteSpace(appUpErr), appUpErr);
        Assert.Equal("hello-dir-append", await File.ReadAllTextAsync(Path.Combine(guestSubDir, "note.txt"), ct));

        string hostRecvDir = Path.Combine(hostWork, "recv-dir");
        Directory.CreateDirectory(hostRecvDir);
        (int appDnExit, _, string appDnErr) = await fixture.InvokeCliAsync(
            ["cp", $"{fixture.SandboxId}:{Path.Combine(guestSubDir, "note.txt")}", hostRecvDir, "--json"]);
        Assert.Equal(0, appDnExit);
        Assert.True(string.IsNullOrWhiteSpace(appDnErr), appDnErr);
        Assert.Equal("hello-dir-append", await File.ReadAllTextAsync(Path.Combine(hostRecvDir, "note.txt"), ct));

        // 3. Conflict refused without --overwrite (exit 6); succeeds with --overwrite.
        await File.WriteAllTextAsync(smallHostFile, "updated-content", ct);
        (int conflictExit, _, string conflictErr) = await fixture.InvokeCliAsync(
            ["cp", smallHostFile, $"{fixture.SandboxId}:{Path.Combine(guestSubDir, "note.txt")}", "--json"]);
        Assert.Equal(CliExitCodes.PreconditionFailed, conflictExit);
        Assert.Contains(IpcErrorCodes.Conflict, conflictErr, StringComparison.Ordinal);

        (int overwriteExit, _, string overwriteErr) = await fixture.InvokeCliAsync(
            ["cp", smallHostFile, $"{fixture.SandboxId}:{Path.Combine(guestSubDir, "note.txt")}", "--overwrite", "--json"]);
        Assert.Equal(0, overwriteExit);
        Assert.True(string.IsNullOrWhiteSpace(overwriteErr), overwriteErr);
        Assert.Equal("updated-content", await File.ReadAllTextAsync(Path.Combine(guestSubDir, "note.txt"), ct));

        // 4. Nested directory copy Host -> Sandbox -> Host + non-destructive conflict behavior on existing guest directory.
        string hostTree = Path.Combine(hostWork, "tree-src");
        Directory.CreateDirectory(Path.Combine(hostTree, "nested"));
        await File.WriteAllTextAsync(Path.Combine(hostTree, "root.txt"), "root-v1", ct);
        await File.WriteAllTextAsync(Path.Combine(hostTree, "nested", "leaf.txt"), "leaf-v1", ct);

        string guestTreeDst = Path.Combine(guestWork, "tree-dst");
        (int dirUpExit, string dirUpOut, string dirUpErr) = await fixture.InvokeCliAsync(
            ["cp", hostTree, $"{fixture.SandboxId}:{guestTreeDst}", "--json"]);
        Assert.Equal(0, dirUpExit);
        Assert.True(string.IsNullOrWhiteSpace(dirUpErr), dirUpErr);
        using (JsonDocument doc = JsonDocument.Parse(dirUpOut))
        {
            Assert.Equal(2, doc.RootElement.GetProperty("data").GetProperty("filesCopied").GetInt32());
        }

        // Pre-existing unrelated file inside guestTreeDst MUST survive a failed non-overwrite directory copy!
        string preExistingKeep = Path.Combine(guestTreeDst, "keep-me.txt");
        await File.WriteAllTextAsync(preExistingKeep, "DO_NOT_DELETE", ct);
        (int dirConflictExit, _, _) = await fixture.InvokeCliAsync(
            ["cp", hostTree, $"{fixture.SandboxId}:{guestTreeDst}", "--json"]);
        Assert.Equal(CliExitCodes.PreconditionFailed, dirConflictExit);
        Assert.True(File.Exists(preExistingKeep), "Failed directory cp into an existing guest directory must NOT delete pre-existing files.");
        Assert.Equal("DO_NOT_DELETE", await File.ReadAllTextAsync(preExistingKeep, ct));

        string hostTreeBack = Path.Combine(hostWork, "tree-back");
        (int dirDnExit, _, string dirDnErr) = await fixture.InvokeCliAsync(
            ["cp", $"{fixture.SandboxId}:{guestTreeDst}", hostTreeBack, "--json"]);
        Assert.Equal(0, dirDnExit);
        Assert.True(string.IsNullOrWhiteSpace(dirDnErr), dirDnErr);
        Assert.Equal("leaf-v1", await File.ReadAllTextAsync(Path.Combine(hostTreeBack, "nested", "leaf.txt"), ct));

        // 5. --max-mb limit enforcement (1.6 MiB file exceeds --max-mb 1).
        (int maxMbExit, _, string maxMbErr) = await fixture.InvokeCliAsync(
            ["cp", hostLargeSrc, $"{fixture.SandboxId}:{Path.Combine(guestWork, "too-big.bin")}", "--max-mb", "1", "--json"]);
        Assert.Equal(CliExitCodes.PreconditionFailed, maxMbExit);
        Assert.Contains("limit", maxMbErr, StringComparison.OrdinalIgnoreCase);

        // 6. Reparse / NTFS junction security on both host and guest + infra directory blocking.
        string outsideSecretDir = Path.Combine(_tempRoot, "outside-secret");
        Directory.CreateDirectory(outsideSecretDir);
        string outsideSecretFile = Path.Combine(outsideSecretDir, "secret.txt");
        await File.WriteAllTextAsync(outsideSecretFile, "TOP_SECRET", ct);

        // 6a. Host source junction rejected (to-sandbox).
        string hostSrcJunction = Path.Combine(hostWork, "src-junction");
        CreateNtfsJunction(hostSrcJunction, outsideSecretDir);
        _junctionsToCleanup.Add(hostSrcJunction);
        (int hostSrcJuncExit, _, _) = await fixture.InvokeCliAsync(
            ["cp", hostSrcJunction, $"{fixture.SandboxId}:{Path.Combine(guestWork, "from-junc")}", "--json"]);
        Assert.NotEqual(0, hostSrcJuncExit);
        Assert.False(File.Exists(Path.Combine(guestWork, "from-junc", "secret.txt")));

        // 6b. Host destination junction rejected (from-sandbox) and outside dir untouched.
        string hostDstJunction = Path.Combine(hostWork, "dst-junction");
        CreateNtfsJunction(hostDstJunction, outsideSecretDir);
        _junctionsToCleanup.Add(hostDstJunction);
        (int hostDstJuncExit, _, _) = await fixture.InvokeCliAsync(
            ["cp", $"{fixture.SandboxId}:{Path.Combine(guestSubDir, "note.txt")}", Path.Combine(hostDstJunction, "pwn.txt"), "--json"]);
        Assert.NotEqual(0, hostDstJuncExit);
        Assert.False(File.Exists(Path.Combine(outsideSecretDir, "pwn.txt")));

        // 6c. Guest destination junction rejected (to-sandbox) and outside dir untouched.
        string guestDstJunction = Path.Combine(guestWork, "guest-dst-junction");
        CreateNtfsJunction(guestDstJunction, outsideSecretDir);
        _junctionsToCleanup.Add(guestDstJunction);
        (int guestDstJuncExit, _, _) = await fixture.InvokeCliAsync(
            ["cp", smallHostFile, $"{fixture.SandboxId}:{Path.Combine(guestDstJunction, "escape.txt")}", "--json"]);
        Assert.NotEqual(0, guestDstJuncExit);
        Assert.False(File.Exists(Path.Combine(outsideSecretDir, "escape.txt")));

        // 6d. Guest junction inside source directory is skipped (never leaks outside secret to host!).
        string guestTreeWithJunc = Path.Combine(guestWork, "tree-with-junc");
        Directory.CreateDirectory(guestTreeWithJunc);
        await File.WriteAllTextAsync(Path.Combine(guestTreeWithJunc, "safe.txt"), "safe", ct);
        string guestNestedJunc = Path.Combine(guestTreeWithJunc, "escape-link");
        CreateNtfsJunction(guestNestedJunc, outsideSecretDir);
        _junctionsToCleanup.Add(guestNestedJunc);

        string hostCopyFromJuncTree = Path.Combine(hostWork, "out-from-junc-tree");
        (int juncTreeExit, string juncTreeOut, _) = await fixture.InvokeCliAsync(
            ["cp", $"{fixture.SandboxId}:{guestTreeWithJunc}", hostCopyFromJuncTree, "--json"]);
        Assert.Equal(0, juncTreeExit);
        Assert.True(File.Exists(Path.Combine(hostCopyFromJuncTree, "safe.txt")));
        Assert.False(File.Exists(Path.Combine(hostCopyFromJuncTree, "escape-link", "secret.txt")));
        Assert.Contains("warnings", juncTreeOut, StringComparison.Ordinal);

        // 6e. Guest infrastructure directory blocked for both to-sandbox and from-sandbox.
        string infraFile = Path.Combine(fixture.GuestInfraDir, "agent-config.txt");
        await File.WriteAllTextAsync(infraFile, "INFRA_INTERNAL", ct);

        (int infraReadExit, _, _) = await fixture.InvokeCliAsync(
            ["cp", $"{fixture.SandboxId}:{infraFile}", Path.Combine(hostWork, "stolen.txt"), "--json"]);
        Assert.NotEqual(0, infraReadExit);
        Assert.False(File.Exists(Path.Combine(hostWork, "stolen.txt")));

        (int infraWriteExit, _, _) = await fixture.InvokeCliAsync(
            ["cp", smallHostFile, $"{fixture.SandboxId}:{Path.Combine(fixture.GuestInfraDir, "evil.dll")}", "--json"]);
        Assert.NotEqual(0, infraWriteExit);
        Assert.False(File.Exists(Path.Combine(fixture.GuestInfraDir, "evil.dll")));

        // 7. HostPathMappingPolicy.EvaluateHostWriteDestination blocks sensitive host paths and allows normal user subpaths.
        string fakeUserProfile = Path.Combine(_tempRoot, "fake-user-profile");
        string fakeDataRoot = Path.Combine(_tempRoot, "fake-sv-data");
        string fakeUpdatesRoot = Path.Combine(_tempRoot, "fake-sv-updates");
        string[] blockedDestinations =
        [
            @"C:\",
            @"D:\",
            @"C:\Windows\System32\calc.exe",
            @"C:\Program Files\Sandvisor\evil.dll",
            @"C:\ProgramData\Foo\bar.txt",
            @"C:\Users",
            fakeUserProfile,
            Path.Combine(fakeDataRoot, "state.json"),
            Path.Combine(fakeUpdatesRoot, "stage.exe"),
            @"\\fileserver\share\out.txt",
            Path.Combine(hostWork, "file.txt:ads"),
        ];

        foreach (string blocked in blockedDestinations)
        {
            HostPathPolicyEvaluation eval = HostPathMappingPolicy.EvaluateHostWriteDestination(
                blocked,
                dataRootPath: fakeDataRoot,
                updatesStagingRootPath: fakeUpdatesRoot,
                callerUserProfilePath: fakeUserProfile);
            Assert.NotEqual(HostPathPolicyDecision.Allowed, eval.Decision);
        }

        HostPathPolicyEvaluation allowedEval = HostPathMappingPolicy.EvaluateHostWriteDestination(
            Path.Combine(fakeUserProfile, "Downloads", "safe.txt"),
            dataRootPath: fakeDataRoot,
            updatesStagingRootPath: fakeUpdatesRoot,
            callerUserProfilePath: fakeUserProfile);
        Assert.Equal(HostPathPolicyDecision.Allowed, allowedEval.Decision);
    }

    [Fact]
    public async Task CliExecAndCpEdgeCasesParsingUacRetryRunNoAttachAndSkillContentAsync()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        string currentUserSidString = PipeSecurityHelper.GetCurrentUserSid();
        var currentUserSid = new SecurityIdentifier(currentUserSidString);

        // 1. Streaming ElevationRequired UAC retry on exec: denies once -> elevates -> streams frames -> revokes lease on close!
        string streamUacPipe = $"Sandvisor.ExecStreamUac.{Guid.NewGuid():N}";
        bool leaseGranted = false;
        List<string> observedCommands = [];

        using var serverCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        serverCts.CancelAfter(TimeSpan.FromSeconds(15));
        Task serverTask = RunScriptedStreamingExecPipeAsync(
            streamUacPipe,
            currentUserSid,
            expectedConnections: 3, // ExecCommand(denied) -> ExecCommand(streamed) -> RevokeAdminSession
            async (server, req) =>
            {
                observedCommands.Add(req.Command);
                if (req.Command == IpcCommandNames.RevokeAdminSession)
                {
                    leaseGranted = false;
                    await IpcFraming.SendAsync(server, new IpcResponse(req.RequestId, Success: true), SandvisorIpcJsonContext.Default.IpcResponse, serverCts.Token);
                    return;
                }

                if (!leaseGranted)
                {
                    await IpcFraming.SendAsync(
                        server,
                        new IpcResponse(req.RequestId, Success: false, ErrorMessage: "Admin required.", ErrorCode: IpcErrorCodes.ElevationRequired),
                        SandvisorIpcJsonContext.Default.IpcResponse,
                        serverCts.Token);
                    return;
                }

                await IpcFraming.SendAsync(server, new IpcResponse(req.RequestId, Success: true), SandvisorIpcJsonContext.Default.IpcResponse, serverCts.Token);
                await IpcFraming.SendAsync(
                    server,
                    new ExecStreamFrame(ExecStreamFrameTypes.Started, ExecutionId: "exec-uac-1", GuestPid: 1234, WorkingDirectory: @"C:\Users\admin", UserContext: "standard"),
                    SandvisorIpcJsonContext.Default.ExecStreamFrame,
                    serverCts.Token);
                await IpcFraming.SendAsync(
                    server,
                    new ExecStreamFrame(ExecStreamFrameTypes.Stdout, DataBase64: Convert.ToBase64String(Encoding.UTF8.GetBytes("UAC_OK\n"))),
                    SandvisorIpcJsonContext.Default.ExecStreamFrame,
                    serverCts.Token);
                await IpcFraming.SendAsync(
                    server,
                    new ExecStreamFrame(ExecStreamFrameTypes.Exited, ExecutionId: "exec-uac-1", ExitCode: 0, Status: ExecJobStatuses.Completed, DurationMs: 12),
                    SandvisorIpcJsonContext.Default.ExecStreamFrame,
                    serverCts.Token);
            },
            serverCts.Token);

        (int uacExit, string uacOut, string uacErr) = await InvokeCliAsync(
            ["exec", "maint-tpl1", "--elevate", "--json", "--", "whoami"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: streamUacPipe,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null,
                elevationRequester: (_, _) =>
                {
                    leaseGranted = true;
                    return Task.FromResult(new ElevationRequestResult(ElevationRequestStatus.Granted));
                }));
        await serverTask;

        Assert.Equal(0, uacExit);
        Assert.True(string.IsNullOrWhiteSpace(uacErr), uacErr);
        Assert.Contains("UAC_OK", uacOut, StringComparison.Ordinal);
        Assert.Equal([IpcCommandNames.ExecCommand, IpcCommandNames.ExecCommand, IpcCommandNames.RevokeAdminSession], observedCommands);

        // 2. run --mode ephemeral --no-attach accepts zero target paths; without --no-attach still requires a target (exit 2).
        CliRuntimeEnvironment MakeOfflineEnv(StringWriter o, StringWriter e) => new(
            pipeName: $"Sandvisor.Offline.{Guid.NewGuid():N}",
            stdout: o,
            stderr: e,
            isInteractiveOverride: false,
            isElevatedOverride: false,
            sessionIdOverride: 1,
            getEnvironmentVariable: static _ => null);

        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["run", "--mode", "ephemeral", "--json"], MakeOfflineEnv)).ExitCode);

        string runNoAttachPipe = $"Sandvisor.RunNoAttach.{Guid.NewGuid():N}";
        string? observedTargetPath = "unset";
        IReadOnlyList<TargetDeliveryEntry>? observedTargetEntries = null;
        Task runNoAttachServer = RunScriptedStreamingExecPipeAsync(
            runNoAttachPipe,
            currentUserSid,
            expectedConnections: 1,
            async (server, req) =>
            {
                Assert.Equal(IpcCommandNames.LaunchSandbox, req.Command);
                observedTargetPath = req.Launch?.TargetPath;
                observedTargetEntries = req.Launch?.TargetEntries;
                await IpcFraming.SendAsync(
                    server,
                    new IpcResponse(
                        req.RequestId,
                        Success: true,
                        LaunchedSandbox: new RunningSandboxInfo(
                            SandboxId: "eph-headless-1",
                            ComputeSystemId: Guid.NewGuid().ToString("D"),
                            Name: "Headless Ephemeral",
                            LifecycleMode: LifecycleMode.Ephemeral,
                            State: SandboxInstanceState.Running,
                            ActiveWindowCount: 0,
                            ActiveProcessCount: 0,
                            LocalRdpTunnelPort: 0,
                            BorderAccentHex: "#0066CC",
                            GuestUsername: SandvisorConstants.DefaultGuestUsername,
                            ProtectedPasswordBase64: string.Empty,
                            StartedAtUtc: DateTimeOffset.UtcNow,
                            TemplateId: "tpl-1",
                            GuestUserProfilePath: @"C:\Users\admin",
                            CopiedGuestPaths: [],
                            ActiveExecCount: 0)),
                    SandvisorIpcJsonContext.Default.IpcResponse,
                    serverCts.Token);
            },
            serverCts.Token);

        (int runExit, string runOut, string runErr) = await InvokeCliAsync(
            ["run", "--mode", "ephemeral", "--no-attach", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: runNoAttachPipe,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null));
        await runNoAttachServer;

        Assert.Equal(0, runExit);
        Assert.True(string.IsNullOrWhiteSpace(runErr), runErr);
        Assert.True(string.IsNullOrEmpty(observedTargetPath));
        Assert.True(observedTargetEntries is null || observedTargetEntries.Count == 0);
        Assert.Contains("\"guestUserProfilePath\": \"C:\\\\Users\\\\admin\"", runOut, StringComparison.Ordinal);

        // 3. CLI argument validation edge cases for exec, sandbox job wait, and cp.
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["exec", "sbx-1", "--detach", "--stdin", "--", "whoami"], MakeOfflineEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["exec", "sbx-1", "--detach", "--json", "--output-encoding", "base64", "--", "whoami"], MakeOfflineEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["exec", "--ephemeral", "--detach", "--", "whoami"], MakeOfflineEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["exec", "sbx-1", "--output-encoding", "base64", "--", "whoami"], MakeOfflineEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["exec", "--ephemeral", "--start", "--", "whoami"], MakeOfflineEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["exec", "sbx-1", "--shell", "bash", "--", "whoami"], MakeOfflineEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["exec", "sbx-1", "--"], MakeOfflineEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["sandbox", "job", "wait", "sbx-1", "exec-1", "--timeout", "901"], MakeOfflineEnv)).ExitCode);

        // Pre-dash global parse failure must NOT treat a guest '--json' flag after '--' as CLI '--json'!
        (int badToExit, _, string badToErr) = await InvokeCliAsync(["exec", "sbx-1", "--timeout", "bad", "--", "mytool", "--json"], MakeOfflineEnv);
        Assert.Equal(CliExitCodes.UsageError, badToExit);
        Assert.DoesNotContain("\"schemaVersion\"", badToErr, StringComparison.Ordinal);

        // sandbox job status on a historically timed-out job exits 0 (while reporting timedOut: true).
        string jobStatusPipe = $"Sandvisor.JobStatusTimedOut.{Guid.NewGuid():N}";
        Task jobStatusServer = RunScriptedStreamingExecPipeAsync(
            jobStatusPipe,
            currentUserSid,
            expectedConnections: 1,
            async (server, req) =>
            {
                Assert.Equal(IpcCommandNames.ExecJobControl, req.Command);
                await IpcFraming.SendAsync(
                    server,
                    new IpcResponse(
                        req.RequestId,
                        Success: true,
                        ExecJobControl: new ExecJobControlResponse(
                            SandboxId: "sbx-1",
                            SandboxName: "Box 1",
                            Action: ExecJobActions.Status,
                            Job: new ExecJobInfo(
                                ExecutionId: "exec-old-to",
                                CommandDisplay: "sleep",
                                Status: ExecJobStatuses.TimedOut,
                                GuestPid: 42,
                                ExitCode: null,
                                TimedOut: true,
                                Canceled: false,
                                StartedAtUtc: DateTimeOffset.UtcNow.AddSeconds(-10),
                                CompletedAtUtc: DateTimeOffset.UtcNow,
                                DurationMs: 5000,
                                WorkingDirectory: @"C:\Users\admin",
                                UserContext: "standard",
                                StdoutBase64: string.Empty,
                                StderrBase64: string.Empty,
                                StdoutBytes: 0,
                                StderrBytes: 0,
                                StdoutTruncated: false,
                                StderrTruncated: false),
                            TimedOut: false)),
                    SandvisorIpcJsonContext.Default.IpcResponse,
                    serverCts.Token);
            },
            serverCts.Token);

        (int statusToExit, string statusToOut, string statusToErr) = await InvokeCliAsync(
            ["sandbox", "job", "status", "sbx-1", "exec-old-to", "--json"],
            (o, e) => new CliRuntimeEnvironment(
                pipeName: jobStatusPipe,
                stdout: o,
                stderr: e,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                getEnvironmentVariable: static _ => null));
        await jobStatusServer;
        Assert.Equal(0, statusToExit);
        Assert.True(string.IsNullOrWhiteSpace(statusToErr), statusToErr);
        using (JsonDocument stDoc = JsonDocument.Parse(statusToOut))
        {
            Assert.True(stDoc.RootElement.GetProperty("data").GetProperty("timedOut").GetBoolean());
            Assert.Equal(ExecJobStatuses.TimedOut, stDoc.RootElement.GetProperty("data").GetProperty("status").GetString());
        }

        // cp rejects host-to-host and sandbox-to-sandbox (drive letters like C:\foo are recognized as host paths, not sandbox names!).
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["cp", @"C:\a.txt", @"D:\b.txt"], MakeOfflineEnv)).ExitCode);
        Assert.Equal(CliExitCodes.UsageError, (await InvokeCliAsync(["cp", @"sbx-1:C:\a.txt", @"sbx-2:C:\b.txt"], MakeOfflineEnv)).ExitCode);

        // 4. Embedded AI skill bundle documents exec, sandbox job, cp, --ephemeral, and prompt-injection warning.
        (int skillExit, string skillBundle, string skillErr) = await InvokeCliAsync(["skill", "show", "--bundle"], MakeOfflineEnv);
        Assert.Equal(0, skillExit);
        Assert.True(string.IsNullOrWhiteSpace(skillErr), skillErr);
        Assert.Contains("sandvisor-cli exec", skillBundle, StringComparison.Ordinal);
        Assert.Contains("sandvisor-cli cp", skillBundle, StringComparison.Ordinal);
        Assert.Contains("sandbox job wait", skillBundle, StringComparison.Ordinal);
        Assert.Contains("--ephemeral", skillBundle, StringComparison.Ordinal);
        Assert.Contains("Prompt Injection Defense", skillBundle, StringComparison.Ordinal);
    }

    private static async Task WaitUntilProcessExitedAsync(int pid, TimeSpan timeout, CancellationToken ct)
    {
        Stopwatch sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            try
            {
                using Process proc = Process.GetProcessById(pid);
                if (proc.HasExited)
                {
                    return;
                }
            }
            catch (ArgumentException)
            {
                return;
            }
            catch (InvalidOperationException)
            {
                return;
            }

            await Task.Delay(100, ct);
        }

        try
        {
            using Process proc = Process.GetProcessById(pid);
            if (!proc.HasExited)
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (InvalidOperationException)
                {
                }

                Assert.Fail($"Grandchild process PID {pid} was still alive after exec timeout Job Object termination.");
            }
        }
        catch (ArgumentException)
        {
        }
    }

    private static async Task RunScriptedStreamingExecPipeAsync(
        string pipeName,
        SecurityIdentifier allowedUserSid,
        int expectedConnections,
        Func<NamedPipeServerStream, IpcRequest, Task> handler,
        CancellationToken cancellationToken)
    {
        for (int i = 0; i < expectedConnections; i++)
        {
            var pipeSecurity = new PipeSecurity();
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                allowedUserSid,
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));

            await using NamedPipeServerStream server = NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                inBufferSize: 4096,
                outBufferSize: 4096,
                pipeSecurity);

            await server.WaitForConnectionAsync(cancellationToken);
            IpcRequest? request = await IpcFraming.ReceiveAsync(
                server,
                SandvisorIpcJsonContext.Default.IpcRequest,
                cancellationToken);
            Assert.NotNull(request);

            await handler(server, request);
            await server.FlushAsync(cancellationToken);
            server.WaitForPipeDrain();
        }
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> InvokeCliAsync(
        string[] args,
        Func<StringWriter, StringWriter, CliRuntimeEnvironment> envFactory)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        CliRuntimeEnvironment env = envFactory(stdout, stderr);
        int exitCode = await CliProgram.RunAsync(args, env, TestContext.Current.CancellationToken);
        return (exitCode, stdout.ToString(), stderr.ToString());
    }

    private static void CreateNtfsJunction(string junctionPath, string targetDirectory)
    {
        using Process? process = Process.Start(new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe"),
            Arguments = $"/c mklink /J \"{junctionPath}\" \"{targetDirectory}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        });
        Assert.NotNull(process);
        process.WaitForExit(10_000);
        Assert.Equal(0, process.ExitCode);
    }

    private static void TryDeleteJunction(string junctionPath)
    {
        try
        {
            if (Directory.Exists(junctionPath))
            {
                Directory.Delete(junctionPath, recursive: false);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private async Task<FullExecStackFixture> CreateFullExecStackFixtureAsync(string prefix, CancellationToken ct)
    {
        string root = Path.Combine(_tempRoot, prefix);
        string dataRoot = Path.Combine(root, "data");
        string guestProfileDir = Path.Combine(root, "guest-profile");
        string guestInfraDir = Path.Combine(root, "guest-infra");
        Directory.CreateDirectory(dataRoot);
        Directory.CreateDirectory(guestProfileDir);
        Directory.CreateDirectory(guestInfraDir);

        string fakeAgentExe = Path.Combine(guestInfraDir, "Sandvisor.GuestAgent.exe");
        await File.WriteAllBytesAsync(fakeAgentExe, [0x4D, 0x5A], ct);

        // Authenticated loopback GuestControlServer (with real GuestSessionKeyStore).
        var authListener = new TcpListener(IPAddress.Loopback, 0);
        var telemetryCollector = new KernelTelemetryCollector(enableEtwSession: false);
        var keyStore = new GuestSessionKeyStore(enableVolatileRegistryPersistence: false);
        var authGuestServer = new GuestControlServer(
            authListener,
            ensureUserProfileForPathOverride: static _ => new GuestProfileEnsureResult(GuestProfileEnsureStatus.NotALocalUser),
            resolveGuestUserProfilePathOverride: () => guestProfileDir,
            sessionKeyStore: keyStore,
            telemetryCollector: telemetryCollector,
            ownsTelemetryCollector: false);
        authGuestServer.Start();
        int authPort = Assert.NotNull(authGuestServer.LocalListenPort);

        // Unauthenticated loopback GuestControlServer (no GuestSessionKeyStore -> K_vm bootstrap returns null -> fail-closed).
        var unauthListener = new TcpListener(IPAddress.Loopback, 0);
        var unauthGuestServer = new GuestControlServer(
            unauthListener,
            ensureUserProfileForPathOverride: static _ => new GuestProfileEnsureResult(GuestProfileEnsureStatus.NotALocalUser),
            resolveGuestUserProfilePathOverride: () => guestProfileDir,
            sessionKeyStore: null);
        unauthGuestServer.Start();
        int unauthPort = Assert.NotNull(unauthGuestServer.LocalListenPort);

        Guid authVmId = Guid.NewGuid();
        Guid unauthVmId = Guid.NewGuid();

        var guestControlClient = new GuestControlClient(
            logger: NullLogger<GuestControlClient>.Instance,
            customStreamConnector: async (vmId, token) =>
            {
                int targetPort = vmId == authVmId ? authPort : unauthPort;
                var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, targetPort, token);
                return tcp.GetStream();
            });

        // Bootstrap K_vm once over loopback just like SandboxRuntimeCoordinator does during VM boot.
        byte[]? sessionKey = await guestControlClient.TryBootstrapSessionKeyAsync(authVmId, ct);
        Assert.NotNull(sessionKey);

        var configStore = new SandvisorConfigStore(dataRoot);
        var vhdxManager = new VhdxManager();
        var baseImageBuilder = new BaseImageBuilder(vhdxManager);
        var hcsComputeManager = new HcsComputeManager();
        var hcnNetworkManager = new HcnNetworkManager();
        var warmStandbyPool = new WarmStandbyPool(configStore, hcsComputeManager, hcnNetworkManager, vhdxManager);

        var orchestrator = new SandboxOrchestrator(
            configStore,
            hcsComputeManager,
            hcnNetworkManager,
            vhdxManager,
            baseImageBuilder,
            warmStandbyPool,
            templateProvisioningHook: null,
            logger: NullLogger<SandboxOrchestrator>.Instance,
            ownsDependencies: true,
            hostPrerequisiteProbe: FakeHostPrerequisiteProbe.CreateReady(),
            guestControlClient: guestControlClient);
        await orchestrator.InitializeAsync(ct);

        string plaintextPass = "TEST_GUEST_PASSWORD_NO_LEAK_123!";
        string protectedPass = BaseImageBuilder.ProtectPassword(plaintextPass);

        Directory.CreateDirectory(configStore.BaseImagesDirectory);
        string baseVhdx = Path.Combine(configStore.BaseImagesDirectory, "base-1.vhdx");
        vhdxManager.CreateDynamicBaseVhdx(baseVhdx, TestVhdxVirtualSizeBytes, TestVhdxBlockSizeBytes);
        File.SetAttributes(baseVhdx, FileAttributes.ReadOnly);
        var baseImage = new BaseImageRecord(
            Id: "base-1",
            Name: "Win11 Base",
            EditionName: "Windows 11 Pro",
            VhdxPath: baseVhdx,
            VirtualSizeBytes: (long)TestVhdxVirtualSizeBytes,
            FileSizeBytes: new FileInfo(baseVhdx).Length,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: protectedPass,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            GuestEnvironmentVersion: GuestEnvironmentCompatibility.CurrentBaseImageFormatVersion);
        await configStore.UpsertBaseImageAsync(baseImage, ct);

        Directory.CreateDirectory(configStore.TemplatesDirectory);
        string tplVhdx = Path.Combine(configStore.TemplatesDirectory, "tpl-1.vhdx");
        vhdxManager.CreateDifferencingVhdx(tplVhdx, baseVhdx);
        File.SetAttributes(tplVhdx, FileAttributes.ReadOnly);
        var template = new SoftwareTemplateRecord(
            Id: "tpl-1",
            Name: "Dev Tpl",
            Description: "Exec test template",
            BaseImageId: baseImage.Id,
            VhdxPath: tplVhdx,
            InstalledSoftware: [],
            IsSealedReadOnly: true,
            CreatedAtUtc: DateTimeOffset.UtcNow,
            UpdatedAtUtc: DateTimeOffset.UtcNow,
            TemplateEnvironmentVersion: GuestEnvironmentCompatibility.CurrentTemplateEnvironmentVersion,
            GuestUsername: SandvisorConstants.DefaultGuestUsername,
            ProtectedPasswordBase64: protectedPass,
            GuestAgentExecutablePath: fakeAgentExe);
        await configStore.UpsertTemplateAsync(template, ct);

        string currentUserSid = PipeSecurityHelper.GetCurrentUserSid();
        string sandboxId = "sbx-exec-e2e";
        string unauthSandboxId = "sbx-exec-nokey";
        string dummyVhdx = Path.Combine(dataRoot, "sandboxes", $"{sandboxId}.vhdx");
        Directory.CreateDirectory(Path.GetDirectoryName(dummyVhdx)!);
        await File.WriteAllBytesAsync(dummyVhdx, [0x01], ct);

        var loopTunnel1 = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(new MemoryStream()), authorizedUserSid: currentUserSid);
        _ = loopTunnel1.Start();
        var authSession = new ActiveSandboxSession(
            sandboxId: sandboxId,
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: authVmId,
            name: "Exec E2E Box",
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: dummyVhdx,
            vmgsPath: Path.ChangeExtension(dummyVhdx, ".vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: loopTunnel1,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0066CC",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: protectedPass,
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: false,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow,
            guestAgentExecutablePath: fakeAgentExe,
            baseImage: baseImage,
            template: template,
            guestUserProfilePath: guestProfileDir);
        orchestrator.RegisterRunningSessionForTesting(authSession);

        var loopTunnel2 = new LoopbackHvSocketTunnel(static _ => Task.FromResult<Stream>(new MemoryStream()), authorizedUserSid: currentUserSid);
        _ = loopTunnel2.Start();
        var unauthSession = new ActiveSandboxSession(
            sandboxId: unauthSandboxId,
            computeSystemId: Guid.NewGuid().ToString("D"),
            runtimeVmId: unauthVmId,
            name: "NoKey Box",
            templateId: template.Id,
            lifecycleMode: LifecycleMode.Persistent,
            vhdxPath: dummyVhdx,
            vmgsPath: Path.ChangeExtension(dummyVhdx, ".vmgs"),
            systemHandle: new SafeHcsSystemHandle(),
            rdpTunnel: loopTunnel2,
            networkEndpoint: null,
            effectiveNetwork: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
            borderAccentHex: "#0066CC",
            guestUsername: SandvisorConstants.DefaultGuestUsername,
            protectedPasswordBase64: protectedPass,
            ownerSid: currentUserSid,
            isTemplateMaintenance: false,
            maintenanceTemplateId: null,
            hasPlan9Device: false,
            canSaveVmState: false,
            initialProfileMounts: null,
            initialExtraShares: null,
            initialState: SandboxInstanceState.Running,
            startedAtUtc: DateTimeOffset.UtcNow,
            guestAgentExecutablePath: fakeAgentExe,
            baseImage: baseImage,
            template: template,
            guestUserProfilePath: guestProfileDir);
        orchestrator.RegisterRunningSessionForTesting(unauthSession);

        string pipeName = $"Sandvisor.ExecE2E.{Guid.NewGuid():N}";
        var ipcServer = new NamedPipeIpcServer(orchestrator, pipeName, allowedUserSid: new SecurityIdentifier(currentUserSid));
        ipcServer.Start();

        return new FullExecStackFixture(
            pipeName,
            sandboxId,
            unauthSandboxId,
            authVmId,
            guestProfileDir,
            guestInfraDir,
            plaintextPass,
            telemetryCollector,
            guestControlClient,
            authGuestServer,
            unauthGuestServer,
            ipcServer,
            orchestrator,
            configStore,
            root);
    }

    private sealed class FullExecStackFixture(
        string pipeName,
        string sandboxId,
        string unauthenticatedSandboxId,
        Guid runtimeVmId,
        string guestProfileDir,
        string guestInfraDir,
        string plaintextPasswordMarker,
        KernelTelemetryCollector telemetryCollector,
        GuestControlClient guestControlClient,
        GuestControlServer authGuestServer,
        GuestControlServer unauthGuestServer,
        NamedPipeIpcServer ipcServer,
        SandboxOrchestrator orchestrator,
        SandvisorConfigStore configStore,
        string rootDir) : IAsyncDisposable
    {
        public string SandboxId => sandboxId;

        public string UnauthenticatedSandboxId => unauthenticatedSandboxId;

        public Guid RuntimeVmId => runtimeVmId;

        public string GuestProfileDir => guestProfileDir;

        public string GuestInfraDir => guestInfraDir;

        public string PlaintextPasswordMarker => plaintextPasswordMarker;

        public KernelTelemetryCollector TelemetryCollector => telemetryCollector;

        public GuestControlClient GuestControlClient => guestControlClient;

        public SandboxOrchestrator Orchestrator => orchestrator;

        public Task<SandboxProfile> SeedStoppedSandboxAsync(string id, string name, string ownerSid, CancellationToken ct)
        {
            var profile = new SandboxProfile(
                Id: id,
                Name: name,
                TemplateId: "tpl-1",
                LifecycleMode: LifecycleMode.Persistent,
                ActiveVhdxPath: Path.Combine(rootDir, $"{id}.vhdx"),
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(),
                Gpu: new GpuSettings(GpuMode.Disabled),
                Network: new NetworkProfileConfig(NetworkIsolationMode.AirGapped),
                Redirection: new DeviceRedirectionSettings(),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: "#0066CC",
                PinnedOnHome: false,
                CreatedAtUtc: DateTimeOffset.UtcNow,
                LastUsedAtUtc: DateTimeOffset.UtcNow,
                OwnerSid: ownerSid);
            return configStore.UpsertSandboxAsync(profile, ct);
        }

        public async Task<(int ExitCode, string Stdout, string Stderr)> InvokeCliAsync(
            string[] args,
            byte[]? rawStdinBytes = null)
        {
            using var stdout = new StringWriter();
            using var stderr = new StringWriter();
            using MemoryStream? rawStdin = rawStdinBytes is null ? null : new MemoryStream(rawStdinBytes, writable: false);
            var env = new CliRuntimeEnvironment(
                pipeName: pipeName,
                stdout: stdout,
                stderr: stderr,
                isInteractiveOverride: false,
                isElevatedOverride: false,
                sessionIdOverride: 1,
                userProfileDirectory: Path.Combine(rootDir, "cli-profile"),
                currentDirectory: rootDir,
                getEnvironmentVariable: static _ => null,
                rawStdin: rawStdin,
                isInputRedirectedOverride: rawStdin is not null);
            int exitCode = await CliProgram.RunAsync(args, env, TestContext.Current.CancellationToken);
            return (exitCode, stdout.ToString(), stderr.ToString());
        }

        public async ValueTask DisposeAsync()
        {
            await ipcServer.DisposeAsync();
            await orchestrator.DisposeAsync();
            await authGuestServer.DisposeAsync();
            await unauthGuestServer.DisposeAsync();
            telemetryCollector.Dispose();
        }
    }
}
