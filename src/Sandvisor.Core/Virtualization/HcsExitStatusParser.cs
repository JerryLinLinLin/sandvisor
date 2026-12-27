using System.Text.Json;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Virtualization;

public enum HcsVmExitClassification
{
    Unknown = 0,
    ClientStopped = 1,
    GuestCrash = 2,
    Abnormal = 3,
    GuestReset = 4,
    GuestShutdown = 5,
}

public readonly record struct HcsVmExitInfo(
    HcsVmExitClassification Classification,
    int? Status,
    string? ExitType,
    string? WorkerExitType,
    string? WorkerExitDetail,
    string? Initiator);

/// <summary>
/// Parses HCS <c>HcsEventSystemExited</c> (<c>SystemExitStatus</c>) JSON payloads with strict
/// classification precedence so guest crashes and forced stops are never misclassified as clean reboots.
/// </summary>
public static class HcsExitStatusParser
{
    public static HcsVmExitInfo Parse(string? exitEventData)
    {
        if (string.IsNullOrWhiteSpace(exitEventData))
        {
            return new HcsVmExitInfo(HcsVmExitClassification.Unknown, null, null, null, null, null);
        }

        HcsSystemExitStatus? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize(
                exitEventData,
                HcsJsonContext.Default.HcsSystemExitStatus);
        }
        catch (JsonException)
        {
            return new HcsVmExitInfo(HcsVmExitClassification.Unknown, null, null, null, null, null);
        }

        if (parsed is null)
        {
            return new HcsVmExitInfo(HcsVmExitClassification.Unknown, null, null, null, null, null);
        }

        string? exitType = NormalizeToken(parsed.ExitType);
        string? workerType = null;
        string? workerDetail = null;
        string? initiator = null;

        bool isClientStopped = string.Equals(exitType, "ForcedExit", StringComparison.OrdinalIgnoreCase);
        bool isGuestCrash = false;
        bool isAbnormal = false;
        bool isGuestReset = false;
        bool isGuestShutdown = false;

        IReadOnlyList<HcsAttributionRecord>? attributions = parsed.Attribution;
        if (attributions is { Count: > 0 })
        {
            for (int i = 0; i < attributions.Count; i++)
            {
                HcsAttributionRecord record = attributions[i];

                if (HasNonNullJsonElement(record.GuestCrash) || HasNonNullJsonElement(record.TripleFault))
                {
                    isGuestCrash = true;
                }

                if (HasNonNullJsonElement(record.VirtualDeviceFailure))
                {
                    isAbnormal = true;
                }

                if (record.OperationFailure is not null
                    && string.Equals(NormalizeToken(record.OperationFailure.Detail), "GuestCrash", StringComparison.OrdinalIgnoreCase))
                {
                    isGuestCrash = true;
                }

                if (record.SystemExit is not null)
                {
                    string? sysInit = NormalizeToken(record.SystemExit.Initiator);
                    string? sysDetail = NormalizeToken(record.SystemExit.Detail);
                    initiator ??= sysInit;

                    if (string.Equals(sysInit, "Client", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(sysDetail, "Terminate", StringComparison.OrdinalIgnoreCase))
                    {
                        isClientStopped = true;
                    }
                    else if (string.Equals(sysDetail, "UnexpectedExit", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(sysDetail, "HcsApiFatalError", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(sysDetail, "ServiceStop", StringComparison.OrdinalIgnoreCase))
                    {
                        isAbnormal = true;
                    }
                }

                if (record.WorkerExit is not null)
                {
                    string? wType = NormalizeToken(record.WorkerExit.Type);
                    string? wDetail = NormalizeToken(record.WorkerExit.Detail);
                    string? wInit = NormalizeToken(record.WorkerExit.Initiator);

                    workerType ??= wType;
                    workerDetail ??= wDetail;
                    initiator ??= wInit;

                    if (string.Equals(wInit, "Client", StringComparison.OrdinalIgnoreCase))
                    {
                        isClientStopped = true;
                    }

                    if (IsGuestCrashDetail(wType) || IsGuestCrashDetail(wDetail))
                    {
                        isGuestCrash = true;
                    }

                    if (IsAbnormalWorkerType(wType) || IsAbnormalWorkerDetail(wDetail))
                    {
                        isAbnormal = true;
                    }

                    if (string.Equals(wType, "StoppedOnReset", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(wDetail, "Reset", StringComparison.OrdinalIgnoreCase))
                    {
                        isGuestReset = true;
                    }

                    if (string.Equals(wType, "Stopped", StringComparison.OrdinalIgnoreCase)
                        || string.Equals(wDetail, "PowerOff", StringComparison.OrdinalIgnoreCase))
                    {
                        isGuestShutdown = true;
                    }
                }
            }
        }

        if (string.Equals(exitType, "UnexpectedExit", StringComparison.OrdinalIgnoreCase))
        {
            isAbnormal = true;
        }
        else if (string.Equals(exitType, "GracefulExit", StringComparison.OrdinalIgnoreCase))
        {
            isGuestShutdown = true;
        }

        // Strict classification precedence:
        // 1. ClientStopped -> 2. GuestCrash -> 3. Abnormal -> 4. GuestReset -> 5. GuestShutdown -> 6. Unknown.
        HcsVmExitClassification classification;
        if (isClientStopped)
        {
            classification = HcsVmExitClassification.ClientStopped;
        }
        else if (isGuestCrash)
        {
            classification = HcsVmExitClassification.GuestCrash;
        }
        else if (isAbnormal)
        {
            classification = HcsVmExitClassification.Abnormal;
        }
        else if (isGuestReset)
        {
            classification = HcsVmExitClassification.GuestReset;
        }
        else if (isGuestShutdown)
        {
            classification = HcsVmExitClassification.GuestShutdown;
        }
        else
        {
            classification = HcsVmExitClassification.Unknown;
        }

        return new HcsVmExitInfo(
            classification,
            parsed.Status.HasValue ? unchecked((int)parsed.Status.Value) : null,
            exitType,
            workerType,
            workerDetail,
            initiator);
    }

    public static HcsVmExitClassification Classify(string? exitEventData) => Parse(exitEventData).Classification;

    private static string? NormalizeToken(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        return value.Trim();
    }

    private static bool HasNonNullJsonElement(JsonElement? element) =>
        element.HasValue && element.Value.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined);

    private static bool IsGuestCrashDetail(string? detail) =>
        string.Equals(detail, "GuestCrash", StringComparison.OrdinalIgnoreCase)
        || string.Equals(detail, "TripleFault", StringComparison.OrdinalIgnoreCase)
        || string.Equals(detail, "GuestFirmwareCrash", StringComparison.OrdinalIgnoreCase);

    private static bool IsAbnormalWorkerType(string? type) =>
        string.Equals(type, "UnrecoverableError", StringComparison.OrdinalIgnoreCase)
        || string.Equals(type, "UnexpectedStop", StringComparison.OrdinalIgnoreCase)
        || string.Equals(type, "ResetFailed", StringComparison.OrdinalIgnoreCase)
        || string.Equals(type, "InitializationFailed", StringComparison.OrdinalIgnoreCase);

    private static bool IsAbnormalWorkerDetail(string? detail)
    {
        if (string.IsNullOrEmpty(detail))
        {
            return false;
        }

        return detail.StartsWith("DeviceFatal", StringComparison.OrdinalIgnoreCase)
            || string.Equals(detail, "EmulatorError", StringComparison.OrdinalIgnoreCase)
            || string.Equals(detail, "VidTerminate", StringComparison.OrdinalIgnoreCase)
            || string.Equals(detail, "ProcessUnexpectedExit", StringComparison.OrdinalIgnoreCase)
            || string.Equals(detail, "PowerOffCritical", StringComparison.OrdinalIgnoreCase);
    }
}
