namespace Sandvisor.Service.Detection;

/// <summary>
/// Whether a process is the browser that owns a credential or cookie store it touched.
/// </summary>
internal enum BrowserStoreOwnership : byte
{
    /// <summary>The process is known, or already known not to be that browser.</summary>
    NotOwner = 0,

    /// <summary>The process is that browser, running from where the browser is installed.</summary>
    Owner = 1,

    /// <summary>
    /// The process record or signature verdict that decides the question has not arrived yet.
    /// Rules treat this as <see cref="NotOwner"/>; only the resulting match may wait for the answer.
    /// </summary>
    Unknown = 2,
}
