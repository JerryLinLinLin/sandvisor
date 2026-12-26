using System.Collections.Concurrent;
using System.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

internal readonly record struct AdminLeaseGrantResult(
    bool Success,
    string? ErrorCode,
    string? ErrorMessage,
    string? TargetUserSid = null);

internal delegate bool ProcessIdentityInspector(int processId, out CallerIdentityInfo? identity);

internal sealed class AdminSessionLeaseManager
{
    private sealed class AdminLease
    {
        private long _lastUsedUtcTicks;

        public AdminLease(
            int processId,
            string userSid,
            long processCreationTimeUtcTicks,
            DateTimeOffset grantedAtUtc)
        {
            ProcessId = processId;
            UserSid = userSid;
            ProcessCreationTimeUtcTicks = processCreationTimeUtcTicks;
            _lastUsedUtcTicks = grantedAtUtc.UtcTicks;
        }

        public int ProcessId { get; }

        public string UserSid { get; }

        public long ProcessCreationTimeUtcTicks { get; }

        public DateTimeOffset LastUsedUtc => new(Volatile.Read(ref _lastUsedUtcTicks), TimeSpan.Zero);

        public void Touch(DateTimeOffset utcNow)
        {
            Volatile.Write(ref _lastUsedUtcTicks, utcNow.UtcTicks);
        }
    }

    internal static readonly TimeSpan LeaseIdleTimeout = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan s_leasePruneInterval = TimeSpan.FromMinutes(5);

    private const string ServiceExecutableName = "Sandvisor.Service.exe";

    private static readonly HashSet<string> s_signedLeaseTargetExecutables = new(
        ["Sandvisor.App.exe", "sandvisor.exe", "sandvisor-cli.exe"],
        StringComparer.OrdinalIgnoreCase);

    private static readonly HashSet<string> s_unsignedDevLeaseTargetExecutables = new(
        ["Sandvisor.App.exe", "sandvisor.exe", "sandvisor-cli.exe", "Sandvisor.Tests.exe", "testhost.exe", "dotnet.exe"],
        StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<int, AdminLease> _leases = new();
    private readonly ProcessIdentityInspector _processInspector;
    private readonly Func<DateTimeOffset> _utcNowProvider;
    private readonly string? _serviceImagePath;
    private readonly string? _serviceSignerThumbprint;
    private readonly bool _selfSignatureVerificationFailed;
    private readonly Func<string, string?>? _signerThumbprintResolver;
    private long _lastPruneTimestamp;

    public AdminSessionLeaseManager(
        ProcessIdentityInspector? processInspector = null,
        Func<DateTimeOffset>? utcNowProvider = null,
        string? serviceImagePath = null,
        string? serviceSignerThumbprint = null,
        bool useExplicitSignerThumbprint = false,
        Func<string, string?>? signerThumbprintResolver = null)
    {
        _processInspector = processInspector ?? ProcessTokenHelper.TryInspectProcessIdentity;
        _utcNowProvider = utcNowProvider ?? (() => DateTimeOffset.UtcNow);
        _serviceImagePath = string.IsNullOrWhiteSpace(serviceImagePath)
            ? Environment.ProcessPath
            : serviceImagePath;
        _signerThumbprintResolver = signerThumbprintResolver;

        if (useExplicitSignerThumbprint)
        {
            _serviceSignerThumbprint = serviceSignerThumbprint;
        }
        else if (!string.IsNullOrWhiteSpace(_serviceImagePath)
            && IsSandvisorServiceBinary(_serviceImagePath))
        {
            if (signerThumbprintResolver is not null)
            {
                _serviceSignerThumbprint = signerThumbprintResolver(_serviceImagePath);
            }
            else
            {
                BinarySignatureState selfState = AuthenticodeVerifier.GetBinarySignatureState(
                    _serviceImagePath,
                    out string? selfThumbprint);
                if (selfState == BinarySignatureState.VerifiedSigned)
                {
                    _serviceSignerThumbprint = selfThumbprint;
                }
                else if (selfState == BinarySignatureState.VerificationError)
                {
                    _selfSignatureVerificationFailed = true;
                }
            }
        }
    }

    public AdminLeaseGrantResult GrantLease(CallerIdentityInfo grantingCaller, int targetPid)
    {
        ArgumentNullException.ThrowIfNull(grantingCaller);

        if (!grantingCaller.IsElevatedAdmin)
        {
            return new AdminLeaseGrantResult(
                Success: false,
                ErrorCode: IpcErrorCodes.ElevationRequired,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.ElevationRequired"));
        }

        if (targetPid <= 0)
        {
            return new AdminLeaseGrantResult(
                Success: false,
                ErrorCode: IpcErrorCodes.AccessDenied,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"));
        }

        if (!_processInspector(targetPid, out CallerIdentityInfo? targetInfo) || targetInfo is null)
        {
            return new AdminLeaseGrantResult(
                Success: false,
                ErrorCode: IpcErrorCodes.AccessDenied,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"));
        }

        if (string.IsNullOrWhiteSpace(targetInfo.Sid)
            || targetInfo.ProcessCreationTimeUtcTicks <= 0
            || targetInfo.SessionId < 0)
        {
            return new AdminLeaseGrantResult(
                Success: false,
                ErrorCode: IpcErrorCodes.AccessDenied,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"));
        }

        if (grantingCaller.SessionId >= 0 && targetInfo.SessionId != grantingCaller.SessionId)
        {
            return new AdminLeaseGrantResult(
                Success: false,
                ErrorCode: IpcErrorCodes.AccessDenied,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"));
        }

        (bool gateAllowed, _) = AuthenticodeVerifier.EvaluateClientAccess(
            targetInfo.ProcessImagePath,
            _serviceImagePath,
            _serviceSignerThumbprint,
            s_signedLeaseTargetExecutables,
            _signerThumbprintResolver,
            _selfSignatureVerificationFailed);

        if (!gateAllowed)
        {
            return new AdminLeaseGrantResult(
                Success: false,
                ErrorCode: IpcErrorCodes.UnauthorizedClient,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.UnauthorizedClient"));
        }

        if (string.IsNullOrEmpty(_serviceSignerThumbprint)
            && !IsAllowedUnsignedLeaseTarget(targetInfo.ProcessImagePath))
        {
            return new AdminLeaseGrantResult(
                Success: false,
                ErrorCode: IpcErrorCodes.UnauthorizedClient,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.UnauthorizedClient"));
        }

        string targetUserSid = targetInfo.Sid.Trim();
        DateTimeOffset now = _utcNowProvider();
        PruneExpiredLeasesIfDue(now);
        _leases[targetPid] = new AdminLease(
            targetPid,
            targetUserSid,
            targetInfo.ProcessCreationTimeUtcTicks,
            now);

        return new AdminLeaseGrantResult(
            Success: true,
            ErrorCode: null,
            ErrorMessage: null,
            TargetUserSid: targetUserSid);
    }

    public bool RevokeLease(CallerIdentityInfo caller, int? targetPid = null)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (targetPid is int explicitPid && explicitPid > 0 && explicitPid != caller.ProcessId)
        {
            if (!IsEffectiveAdmin(caller))
            {
                return false;
            }

            _leases.TryRemove(explicitPid, out _);
            return true;
        }

        if (caller.ProcessId > 0)
        {
            _leases.TryRemove(caller.ProcessId, out _);
        }

        return true;
    }

    public bool HasActiveAdminLease(CallerIdentityInfo caller, bool touchLease = true)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (caller.ProcessId <= 0 || caller.ProcessCreationTimeUtcTicks <= 0)
        {
            return false;
        }

        if (!_leases.TryGetValue(caller.ProcessId, out AdminLease? lease))
        {
            return false;
        }

        if (!string.Equals(lease.UserSid, caller.Sid, StringComparison.OrdinalIgnoreCase)
            || lease.ProcessCreationTimeUtcTicks != caller.ProcessCreationTimeUtcTicks)
        {
            _leases.TryRemove(new KeyValuePair<int, AdminLease>(caller.ProcessId, lease));
            return false;
        }

        DateTimeOffset now = _utcNowProvider();
        PruneExpiredLeasesIfDue(now);
        if (now - lease.LastUsedUtc >= LeaseIdleTimeout)
        {
            _leases.TryRemove(new KeyValuePair<int, AdminLease>(caller.ProcessId, lease));
            return false;
        }

        if (touchLease)
        {
            lease.Touch(now);
        }

        return true;
    }

    public bool IsEffectiveAdmin(CallerIdentityInfo caller, bool touchLease = true)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return caller.IsElevatedAdmin || HasActiveAdminLease(caller, touchLease);
    }

    internal static bool IsSandvisorServiceBinary(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        string fileName = Path.GetFileName(imagePath);
        return string.Equals(fileName, ServiceExecutableName, StringComparison.OrdinalIgnoreCase);
    }

    private void PruneExpiredLeasesIfDue(DateTimeOffset now)
    {
        if (_leases.IsEmpty)
        {
            return;
        }

        long nowTs = Stopwatch.GetTimestamp();
        long lastTs = Volatile.Read(ref _lastPruneTimestamp);
        if (lastTs != 0 && Stopwatch.GetElapsedTime(lastTs, nowTs) < s_leasePruneInterval)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _lastPruneTimestamp, nowTs, lastTs) != lastTs)
        {
            return;
        }

        foreach (KeyValuePair<int, AdminLease> entry in _leases)
        {
            if (now - entry.Value.LastUsedUtc >= LeaseIdleTimeout)
            {
                _leases.TryRemove(entry);
            }
        }
    }

    private static bool IsAllowedUnsignedLeaseTarget(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return false;
        }

        string fileName = Path.GetFileName(imagePath);
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return false;
        }

        if (s_unsignedDevLeaseTargetExecutables.Contains(fileName))
        {
            return true;
        }

        string? currentHostPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(currentHostPath))
        {
            string currentHostName = Path.GetFileName(currentHostPath);
            if (!string.Equals(currentHostName, ServiceExecutableName, StringComparison.OrdinalIgnoreCase)
                && string.Equals(fileName, currentHostName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
