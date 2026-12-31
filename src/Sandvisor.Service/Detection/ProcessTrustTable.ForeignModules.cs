using System.Diagnostics;
using System.Text.Json.Serialization;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Follows the check of every library that a process loads from outside the folders of Windows and of installed
/// programs. Other parts of the table act on a library that is known to be bad. An exception for what a program does
/// to itself needs more: proof that no library is still unchecked, or was made so large that it never will be.
/// </summary>
/// <remarks>
/// Installed programs are left out because their own libraries can exceed the size that the guest inspects, as the
/// main library of Firefox does. Planting a library there needs administrator rights.
/// </remarks>
internal sealed partial class ProcessTrustTable
{
    /// <summary>A full list counts as a failed check, because nothing more can be remembered about the process.</summary>
    private const int MaxForeignModulesPerProcess = 32;

    /// <summary>The Windows library through which .NET programs and PowerShell use WMI.</summary>
    internal const string WmiClientLibraryName = "WMINet_Utils.dll";

    internal enum ModuleCheck : byte
    {
        Pending,
        Passed,
        Failed,
    }

    internal sealed class ForeignModule
    {
        public string NormalizedPath = string.Empty;
        public ModuleCheck Check;

        [JsonIgnore]
        public long LoadedTimestamp;
    }

    /// <summary>
    /// Only the system folders of Windows are left out. Users can write to some of the others, such as Temp. A library
    /// named like the one that Windows has for WMI is checked everywhere but in the folder of a .NET Framework version,
    /// because calls are judged by it. Users can write to some folders below that one and below System32.
    /// </summary>
    private static bool IsForeignModulePath(string normalizedPath)
    {
        const string FrameworkFolders = @"C:\WINDOWS\MICROSOFT.NET\FRAMEWORK";
        const int SeparatorsInFrameworkPath = 5;
        return normalizedPath.EndsWith(@"\" + WmiClientLibraryName, StringComparison.OrdinalIgnoreCase)
            ? !normalizedPath.StartsWith(FrameworkFolders, StringComparison.Ordinal)
                || normalizedPath.AsSpan().Count('\\') != SeparatorsInFrameworkPath
            : normalizedPath.Length > 0
                && !TrustDampingPolicy.IsProtectedWindowsSystemDirectory(normalizedPath)
                && !TrustDampingPolicy.IsInProgramFiles(normalizedPath);
    }

    private ForeignModule? RecordForeignModuleLocked(ProcessTrustRecord process, string normalizedPath)
    {
        if (!IsForeignModulePath(normalizedPath))
        {
            return null;
        }

        process.ForeignModules ??= [];
        ForeignModule? module = process.ForeignModules.Find(known => known.NormalizedPath == normalizedPath);
        if (module is null && process.ForeignModules.Count < MaxForeignModulesPerProcess)
        {
            module = new ForeignModule { NormalizedPath = normalizedPath, LoadedTimestamp = _timestampProvider() };
            process.ForeignModules.Add(module);
        }

        return module;
    }

    /// <summary>
    /// A file that could not be judged is as bad as an unsigned one here. The guest checks a library once per
    /// process, so a failed check stays.
    /// </summary>
    private void RecordForeignModuleVerdictLocked(
        ProcessTrustRecord process,
        string normalizedPath,
        HostAuthenticodeVerificationResult verification)
    {
        if (RecordForeignModuleLocked(process, normalizedPath) is { Check: not ModuleCheck.Failed } module)
        {
            module.Check = verification is { SignatureValid: true, Anomalies: HostAuthenticodeAnomalies.None }
                ? ModuleCheck.Passed
                : ModuleCheck.Failed;
        }
    }

    private ModuleCheck GetForeignModuleCheckLocked(ProcessTrustRecord process)
    {
        if (process.ForeignModules is not { Count: > 0 } modules)
        {
            return ModuleCheck.Passed;
        }

        long now = _timestampProvider();
        if (modules.Count >= MaxForeignModulesPerProcess
            || modules.Exists(module => module.Check == ModuleCheck.Failed
                || (module.Check == ModuleCheck.Pending
                    && Stopwatch.GetElapsedTime(module.LoadedTimestamp, now) >= VerdictWaitLimit)))
        {
            return ModuleCheck.Failed;
        }

        return modules.Exists(static module => module.Check == ModuleCheck.Pending) ? ModuleCheck.Pending : ModuleCheck.Passed;
    }
}
