namespace Sandvisor.Core.Storage;

/// <summary>
/// Process-wide serialization gate for host-side VHDX attachments (<c>VirtDisk.Attach</c>).
/// Differencing VHDXs share identical GPT disk and partition GUIDs with their parents, so
/// concurrent host-side attachments trigger Windows <c>partmgr.sys</c> disk signature collisions.
/// Do NOT acquire this gate around read-only ISO CD-ROM mounts (<c>MountIsoAsync</c>).
/// </summary>
public static class HostVhdxAttachGate
{
    public sealed class Lease : IDisposable
    {
        private int _released;

        internal Lease()
        {
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                s_gate.Release();
            }
        }
    }

    private static readonly SemaphoreSlim s_gate = new(1, 1);

    public static async Task<Lease> AcquireAsync(CancellationToken cancellationToken = default)
    {
        await s_gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new Lease();
    }
}
