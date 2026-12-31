using System.Buffers.Binary;
using System.Globalization;
using Sandvisor.GuestAgent.Services;

namespace Sandvisor.GuestAgent.Hooks;

/// <summary>The arguments of one hooked <c>NtDuplicateObject</c> call.</summary>
/// <param name="SourcePid">Process the handle was taken from, or 0 when the hook could not identify it.</param>
/// <param name="SourceHandle">Handle value, sign-extended so that pseudo handles are negative.</param>
/// <param name="TargetPid">Process that received the copy, or 0 when unknown.</param>
/// <param name="DesiredAccess">Requested rights.</param>
/// <param name="Options">DUPLICATE_* flags.</param>
/// <param name="RaisesOwnHandle">
/// The source handle belongs to the caller, and the copy has rights that it lacked: any at all if it had none, or more
/// over a process or thread. The record then also names that process, if the hook could tell. <see langword="false"/>
/// proves nothing: the hook does not look at handles of other processes, and another thread can hide the change.
/// </param>
internal readonly record struct HandleCopyRecord(
    int SourcePid,
    long SourceHandle,
    int TargetPid,
    uint DesiredAccess,
    uint Options,
    bool RaisesOwnHandle)
{
    private const uint DuplicateSameAccess = 0x0002u;
    private const uint DuplicateSameAttributes = 0x0004u;
    private const byte LastRequiredSlot = 4;
    private const byte RaisesOwnHandleSlot = 6;

    /// <summary>-1 and -2 name the source process and its thread themselves.</summary>
    public bool IsPseudoHandle => SourceHandle < 0;

    public bool KeepsSourceAccess => (Options & DuplicateSameAccess) != 0u;

    /// <summary>The copy carries no rights and leaves the source as it was.</summary>
    public bool IsHarmless =>
        DesiredAccess == 0u && (Options & ~DuplicateSameAttributes) == 0u && !IsPseudoHandle;

    public string Describe(uint status) => string.Create(
        CultureInfo.InvariantCulture,
        $"Api=NtDuplicateObject, SourcePid={SourcePid}, SourceHandle=0x{SourceHandle:X}, TargetPid={TargetPid}, DesiredAccess=0x{DesiredAccess:X8}, Options=0x{Options:X}, ReturnStatus=0x{status:X8}");

    /// <summary>
    /// Asks by name for rights that would give control over a process. Windows can grant them even when the source
    /// handle does not have them, and the record does not show what kind of object the handle is for.
    /// </summary>
    public bool NamesControlRights =>
        (DesiredAccess & KernelTelemetryCollector.ProcessInvasiveTamperAccessMask) != 0u
        && !KeepsSourceAccess
        && !IsPseudoHandle;

    public static bool TryParse(ReadOnlySpan<byte> tlv, bool isWow64, out HandleCopyRecord record)
    {
        int sourcePid = 0;
        long sourceHandle = 0L;
        int targetPid = 0;
        uint desiredAccess = 0u;
        uint options = 0u;
        bool raisesOwnHandle = false;
        int seenSlots = 0;
        record = default;

        while (!tlv.IsEmpty)
        {
            if (tlv.Length < 2)
            {
                return false;
            }

            byte slot = tlv[0];
            var wireType = (SvTlvWireType)tlv[1];
            int valueLength = wireType switch
            {
                SvTlvWireType.U32 => sizeof(uint),
                SvTlvWireType.Ptr => sizeof(ulong),
                SvTlvWireType.HandlePid => sizeof(ulong) + sizeof(uint),
                _ => 0,
            };
            if (valueLength == 0 || tlv.Length < 2 + valueLength)
            {
                return false;
            }

            ReadOnlySpan<byte> value = tlv.Slice(2, valueLength);
            switch (slot, wireType)
            {
                case (0, SvTlvWireType.HandlePid):
                    sourcePid = BinaryPrimitives.ReadInt32LittleEndian(value[sizeof(ulong)..]);
                    break;
                case (1, SvTlvWireType.Ptr):
                    sourceHandle = isWow64
                        ? BinaryPrimitives.ReadInt32LittleEndian(value)
                        : BinaryPrimitives.ReadInt64LittleEndian(value);
                    break;
                case (2, SvTlvWireType.HandlePid):
                    targetPid = BinaryPrimitives.ReadInt32LittleEndian(value[sizeof(ulong)..]);
                    break;
                case (3, SvTlvWireType.U32):
                    desiredAccess = BinaryPrimitives.ReadUInt32LittleEndian(value);
                    break;
                case (4, SvTlvWireType.U32):
                    options = BinaryPrimitives.ReadUInt32LittleEndian(value);
                    break;
                case (RaisesOwnHandleSlot, SvTlvWireType.U32):
                    raisesOwnHandle = BinaryPrimitives.ReadUInt32LittleEndian(value) != 0u;
                    break;
                case ( > LastRequiredSlot, _):
                    break;
                default:
                    return false;
            }

            if (slot <= LastRequiredSlot)
            {
                seenSlots |= 1 << slot;
            }

            tlv = tlv[(2 + valueLength)..];
        }

        if (seenSlots != (1 << (LastRequiredSlot + 1)) - 1)
        {
            return false;
        }

        record = new HandleCopyRecord(sourcePid, sourceHandle, targetPid, desiredAccess, options, raisesOwnHandle);
        return true;
    }
}
