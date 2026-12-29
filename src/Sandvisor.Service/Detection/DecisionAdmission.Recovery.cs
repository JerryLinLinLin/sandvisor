using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Sandvisor.Core.Interop;

namespace Sandvisor.Service.Detection;

internal sealed record AdmissionCharge(string Owner, int Calls, bool Final);

[JsonSerializable(typeof(AdmissionCharge[]))]
internal sealed partial class AdmissionJsonContext : JsonSerializerContext;

/// <summary>
/// A single service owns the data root. Write before returning a reservation,
/// so even an abrupt exit cannot turn a charged request into new capacity.
/// The file contains neither model credentials nor any sandbox observations.
/// </summary>
internal sealed partial class DecisionAdmission
{
    private const int MaxLedgerBytes = 16 * 1024;
    private readonly string? _chargeFile;
    private bool _recovered;
    private long? _unreadableAt;

    private static string FingerprintOwner(string id) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(id.ToUpperInvariant())));

    // Called under _gate. No wall clock or guest timestamp can mint capacity.
    // Recover only the rate charges, never dead in-flight concurrency slots.
    // A stale image can overcount for one minute after service startup.
    private bool RecoverCharges(long now)
    {
        if (_chargeFile is null || _recovered)
        {
            return true;
        }

        if (_unreadableAt is long firstFailure)
        {
            _recovered = now - firstFailure >= s_windowTicks;
            return _recovered;
        }

        try
        {
            if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(_chargeFile, out bool exists,
                out bool directory, out bool reparse, out string? resolved, out _)
                || directory || reparse || (exists && !StringComparer.OrdinalIgnoreCase.Equals(resolved, _chargeFile)))
            {
                throw new IOException("The decision admission file is unavailable.");
            }

            if (exists)
            {
                using FileStream stream = File.Open(_chargeFile, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (stream.Length is <= 0 or > MaxLedgerBytes)
                {
                    throw new InvalidDataException("Invalid decision admission file size.");
                }

                AdmissionCharge[]? charges = JsonSerializer.Deserialize(stream, AdmissionJsonContext.Default.AdmissionChargeArray);
                if (charges is null || charges.Length > s_live.GlobalCallsPerMinute + s_final.GlobalCallsPerMinute
                    || charges.Any(static charge => charge is not { Owner.Length: 64, Calls: 1 or 2 }
                        || (charge.Final && charge.Calls != 1) || !charge.Owner.All(char.IsAsciiHexDigitUpper)))
                {
                    throw new InvalidDataException("Invalid decision admission entry.");
                }

                foreach (AdmissionCharge charge in charges)
                {
                    _charges.Add(Lease.Recover(this, charge, now));
                }
            }

            _recovered = true;
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException
            or Win32Exception or JsonException)
        {
            // A torn or missing-format ledger must not create a restart burst.
            _unreadableAt = now;
            return false;
        }
    }

    private bool TrySaveCharges()
    {
        if (_chargeFile is null)
        {
            return true;
        }

        AdmissionCharge[] charges = [.. _charges.Select(static c => new AdmissionCharge(c.OwnerKey, c.Calls, c.IsFinal))];
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(charges, AdmissionJsonContext.Default.AdmissionChargeArray);
        try
        {
            _ = SafeHostFileAccess.WriteLocalFileAtomicallyNoReparse(_chargeFile, bytes, overwrite: true, target =>
            {
                if (!StringComparer.OrdinalIgnoreCase.Equals(target, _chargeFile))
                {
                    throw new UnauthorizedAccessException("Unexpected decision admission file location.");
                }
            });
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception)
        {
            // Local collection continues when a remote call cannot be charged.
            return false;
        }
    }
}
