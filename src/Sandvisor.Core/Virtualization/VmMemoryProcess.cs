using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Virtualization;

/// <summary>
/// Reads how much host memory a virtual machine holds. HCS properties do not contain this number for
/// our VMs, so it comes from the VM's <c>vmmem</c> process, which runs as the account of that VM.
/// </summary>
public static class VmMemoryProcess
{
    private const string ProcessName = "vmmem";

    /// <summary>
    /// Returns the committed memory of the VM in MB, or <see langword="null"/> when its process is not
    /// found or its owner cannot be read (this needs LocalSystem or an elevated administrator).
    /// </summary>
    /// <remarks>
    /// The working set is no substitute: Windows can empty it while the VM is paused, and the memory then
    /// still exists in compressed form or in the page file.
    /// </remarks>
    public static int? TryGetCommittedMb(Guid runtimeVmId)
    {
        string vmSid = GetVmSid(runtimeVmId);
        int? committedMb = null;

        foreach (Process process in Process.GetProcessesByName(ProcessName))
        {
            using (process)
            {
                if (committedMb is null && IsOwnedBy(process.Id, vmSid))
                {
                    committedMb = (int)(process.PrivateMemorySize64 / (1024 * 1024));
                }
            }
        }

        return committedMb;
    }

    private static bool IsOwnedBy(int processId, string sid)
    {
        try
        {
            return string.Equals(ProcessTokenHelper.GetProcessUserSid(processId), sid, StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            // The process ended or belongs to a VM that this caller may not open.
            return false;
        }
    }

    // NT VIRTUAL MACHINE\<id>: S-1-5-83-1 followed by the GUID bytes as four little-endian 32-bit values.
    private static string GetVmSid(Guid runtimeVmId)
    {
        Span<byte> id = stackalloc byte[16];
        runtimeVmId.TryWriteBytes(id);

        return string.Create(
            CultureInfo.InvariantCulture,
            $"S-1-5-83-1-{BinaryPrimitives.ReadUInt32LittleEndian(id)}-{BinaryPrimitives.ReadUInt32LittleEndian(id[4..])}-{BinaryPrimitives.ReadUInt32LittleEndian(id[8..])}-{BinaryPrimitives.ReadUInt32LittleEndian(id[12..])}");
    }
}
