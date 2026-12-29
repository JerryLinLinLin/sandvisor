using System.Globalization;
using System.Text;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    private enum RoleFact
    {
        Image,
        DocumentRead,
        ProgramBinaryWrite,
        UninstallValue,
        AutorunValue,
        ParentWrite,
        ParentSetContext,
        ParentResume,
    }

    private readonly record struct RoleSample(DateTimeOffset At, int Caller);

    // Owned by a single generation. Clearing the live profiles on loss or restart also
    // invalidates these samples. Neither names nor directory digests are checkpointed.
    private sealed class RoleSamples
    {
        public Dictionary<RoleFact, RoleSample> First { get; } = [];
        public List<DateTimeOffset>? ReaderTimes { get; set; }
    }

    private const int MaxRoleChars = 400;
    private const int ChildStartSeconds = 5;
    private const int MaxReaderTimes = 8;
    private const long DocumentStartTicks = 30 * TimeSpan.TicksPerSecond;
    private readonly HashSet<(string Image, string Parent, RoleFact Fact)> _roleFacts = [];

    private static string ImageHint(TelemetryProcessRecord process)
    {
        // Even an exact match is just an unverified name. Never consult command lines,
        // event ProcessName labels, publisher claims or rule-engine classifications.
        if (process.ImageName is not { Length: > 0 and <= 32 } name
            || (process.ImagePath is { Length: > 0 } path
                && (!LaunchObservation.IsDeliveryPath(path)
                    || !path.AsSpan(path.LastIndexOf('\\') + 1).Equals(name, StringComparison.OrdinalIgnoreCase))))
        {
            return "unknown";
        }

        return name.ToUpperInvariant() switch
        {
            "WINWORD.EXE" or "EXCEL.EXE" or "POWERPNT.EXE" or "ACRORD32.EXE" or "ACROBAT.EXE"
                or "SOFFICE.BIN" or "SUMATRAPDF.EXE" => "document-reader",
            "CMD.EXE" or "POWERSHELL.EXE" or "PWSH.EXE" or "CSCRIPT.EXE" or "WSCRIPT.EXE"
                or "MSHTA.EXE" => "interpreter",
            "MSEDGE.EXE" or "CHROME.EXE" or "FIREFOX.EXE" => "browser",
            "OUTLOOK.EXE" or "TEAMS.EXE" or "MS-TEAMS.EXE" or "THUNDERBIRD.EXE" => "messaging",
            "MSIEXEC.EXE" or "SETUP.EXE" or "INSTALL.EXE" => "installer",
            "7Z.EXE" or "7ZG.EXE" or "WINRAR.EXE" => "archiver",
            _ => "unknown",
        };
    }

    private static Guid ImageDirectory(string? path)
    {
        if (path is null || !LaunchObservation.IsDeliveryPath(path))
        {
            return Guid.Empty;
        }

        int end = path.LastIndexOf('\\');
        return end > 2 ? Fingerprint(path[..end]) : Guid.Empty;
    }

    private void RememberImageHint(ProcessProfile profile, int parent)
    {
        if (profile.ImageHint != "unknown" && Resolves(profile, profile.Start))
        {
            RememberRoleFact(profile, parent, RoleFact.Image);
        }
    }

    private void RememberRoleFact(ProcessProfile profile, int parent, RoleFact fact)
    {
        string parentHint = parent == 0 ? "unknown" : _processes[parent].ImageHint;
        if (_roleFacts.Add((profile.ImageHint, parentHint, fact)))
        {
            NoveltyRevision++;
        }
    }

    private void ObserveRoleFile(int actor, TelemetryFileEvent file, string action)
    {
        if (file.Sequence <= 0 || action is not ("read" or "write" or "create" or "rename")
            || (file.SizeBytes <= 0 && action is "read" or "write")
            || ValidatedDrivePath(file.Path, MaxPathChars) is not { } path)
        {
            return;
        }

        ReadOnlySpan<char> extension = Path.GetExtension(path.AsSpan());
        Span<char> suffix = stackalloc char[5];
        bool binary = action != "read" && (extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase))
            && (path.AsSpan(3).StartsWith(@"Program Files\", StringComparison.OrdinalIgnoreCase)
                || path.AsSpan(3).StartsWith(@"Program Files (x86)\", StringComparison.OrdinalIgnoreCase));
        if (action is "create" or "rename")
        {
            if (binary && action == "create")
            {
                _binaryCreates++;
            }
            else if (binary)
            {
                _binaryRenames++;
            }

            return;
        }

        if (binary)
        {
            _binaryWrites++;
        }

        if (!_processes.TryGetValue(actor, out ProcessProfile profile))
        {
            return;
        }

        if (action == "read" && IsUserDocumentLocation(path)
            && extension.Length is 4 or 5 && extension.ToUpperInvariant(suffix) == extension.Length
            && suffix[..extension.Length] is ".PDF" or ".DOC" or ".DOCX" or ".DOCM" or ".RTF"
                or ".XLS" or ".XLSX" or ".XLSM" or ".PPT" or ".PPTX" or ".PPTM" or ".ODT" or ".ODS")
        {
            ObserveRoleSample(profile, RoleFact.DocumentRead, file.TimestampUtc);
            if (profile.ImageHint == "document-reader" && Resolves(profile, file.TimestampUtc))
            {
                // Newer reads may precede a different child. Preserve a small event-time
                // window in addition to the initial sample, independent of arrival order.
                List<DateTimeOffset> times = profile.Samples.ReaderTimes ??= [];
                int index = times.BinarySearch(file.TimestampUtc);
                if (index < 0)
                {
                    times.Insert(~index, file.TimestampUtc);
                    if (times.Count > MaxReaderTimes)
                    {
                        times.RemoveAt(0);
                    }
                }
            }
        }
        else if (binary)
        {
            ObserveRoleSample(profile, RoleFact.ProgramBinaryWrite, file.TimestampUtc);
        }
    }

    // Match a profile root, not a folder named Documents somewhere in an application tree.
    private static bool IsUserDocumentLocation(string path)
    {
        const string Users = @"Users\";
        if (!path.AsSpan(3).StartsWith(Users, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        ReadOnlySpan<char> profile = path.AsSpan(3 + Users.Length);
        int separator = profile.IndexOf('\\');
        if (separator <= 0)
        {
            return false;
        }

        ReadOnlySpan<char> relative = profile[(separator + 1)..];
        return relative.StartsWith(@"Documents\", StringComparison.OrdinalIgnoreCase)
            || relative.StartsWith(@"Desktop\", StringComparison.OrdinalIgnoreCase)
            || relative.StartsWith(@"Pictures\", StringComparison.OrdinalIgnoreCase)
            || relative.StartsWith(@"Downloads\", StringComparison.OrdinalIgnoreCase);
    }

    private bool ReaderPrecededStart(ProcessProfile parent, DateTimeOffset start)
    {
        if (parent.ImageHint != "document-reader" || parent.Samples.ReaderTimes is not { } times)
        {
            return false;
        }

        foreach (DateTimeOffset at in times)
        {
            if (start.UtcTicks - at.UtcTicks is > 0 and <= DocumentStartTicks && Resolves(parent, at))
            {
                return true;
            }
        }

        return false;
    }

    private void ObserveRoleRegistry(int actor, TelemetryRegistryEvent reg, string target)
    {
        if (reg.Action != "SetValue" || reg.Sequence <= 0
            || reg.KeyPath is not { Length: > 5 and <= MaxPathChars } path
            || !(path.StartsWith(@"HKLM\", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith(@"HKCU\", StringComparison.OrdinalIgnoreCase))
            || path.EndsWith('\\') || path.Contains('\0', StringComparison.Ordinal))
        {
            return;
        }

        bool known = _processes.TryGetValue(actor, out ProcessProfile profile);
        if (known && target == "autorun" && (path.AsSpan(4).Equals(@"\Software\Microsoft\Windows\CurrentVersion\Run",
                StringComparison.OrdinalIgnoreCase)
            || path.AsSpan(4).Equals(@"\Software\Microsoft\Windows\CurrentVersion\RunOnce",
                StringComparison.OrdinalIgnoreCase)))
        {
            ObserveRoleSample(profile, RoleFact.AutorunValue, reg.TimestampUtc);
        }
        else if (reg.ValueName is { Length: <= 32 } value
            && (value.Equals("DisplayName", StringComparison.OrdinalIgnoreCase)
                || value.Equals("UninstallString", StringComparison.OrdinalIgnoreCase)
                || value.Equals("InstallLocation", StringComparison.OrdinalIgnoreCase)))
        {
            ReadOnlySpan<char> key = path.AsSpan(4, path.LastIndexOf('\\') - 4);
            if (key.Equals(@"\Software\Microsoft\Windows\CurrentVersion\Uninstall", StringComparison.OrdinalIgnoreCase)
                || key.Equals(@"\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                    StringComparison.OrdinalIgnoreCase))
            {
                _uninstallWrites++;
                if (known)
                {
                    ObserveRoleSample(profile, RoleFact.UninstallValue, reg.TimestampUtc);
                }
            }
        }
    }

    // Called only after the hook contract, typed destination, success and both
    // lifetimes have been checked. No thread identity or code provenance is inferred.
    private void ObserveChildCall(int actor, ProcessProfile child, TelemetryApiEvent api)
    {
        RoleFact? fact = api.ApiName switch
        {
            "WriteProcessMemory" or "NtWriteVirtualMemory" => RoleFact.ParentWrite,
            "NtSetContextThread" => RoleFact.ParentSetContext,
            "NtResumeThread" => RoleFact.ParentResume,
            _ => null,
        };
        if (fact is { } observed && api.Sequence > 0 && ParentActor(child) == actor
            && (api.TimestampUtc - child.Start).Ticks is >= 0 and <= ChildStartSeconds * TimeSpan.TicksPerSecond)
        {
            ObserveRoleSample(child, observed, api.TimestampUtc, actor);
        }
    }

    private void ObserveRoleSample(ProcessProfile profile, RoleFact fact, DateTimeOffset at, int caller = 0)
    {
        Dictionary<RoleFact, RoleSample> samples = profile.Samples.First;
        if ((samples.TryGetValue(fact, out RoleSample earlier) && earlier.At <= at) || !Resolves(profile, at))
        {
            return;
        }

        samples[fact] = new(at, caller);
        RememberRoleFact(profile, ParentActor(profile), fact);
    }

    private bool HasRoleSample(ProcessProfile profile, RoleFact fact, int caller = 0) =>
        profile.Samples.First.TryGetValue(fact, out RoleSample sample)
        && sample.Caller == caller && Resolves(profile, sample.At)
        && (caller == 0 || Resolves(_processes[caller], sample.At));

    private void AppendProcessRoles(StringBuilder output, int available = MaxRoleChars)
    {
        const string Header = "Guest image hints unverified. Product and intent unknown. Samples omitted=0\n";
        const string NoSample = "role_samples_omitted=1\n";
        int limit = Math.Min(available, MaxRoleChars);
        // A narrower fallback already carries trimmed=1 in the surrounding prompt.
        if (limit < NoSample.Length)
        {
            return;
        }

        var lines = new List<(int Priority, string Text)>();
        foreach ((int actor, ProcessProfile profile) in _processes)
        {
            if (!Resolves(profile, profile.Start))
            {
                continue;
            }

            int parent = ParentActor(profile);
            var line = new StringBuilder();
            line.Append(CultureInfo.InvariantCulture, $"p{actor} image_hint={profile.ImageHint}");
            int priority = profile.ImageHint == "unknown" ? 0 : 1;
            if (parent != 0)
            {
                ProcessProfile source = _processes[parent];
                line.Append(CultureInfo.InvariantCulture, $" parent=p{parent}({source.ImageHint})");
                if (source.ImageDirectory != Guid.Empty && source.ImageDirectory == profile.ImageDirectory)
                {
                    line.Append(" same-image-dir");
                    priority = 2;
                }

                // A near-in-time read is context only. Keep the child's actual
                // effects ahead of this observation when the role budget is full.
                if (ReaderPrecededStart(source, profile.Start))
                {
                    line.Append(" parent-doc-read-before-start");
                    priority = profile.ImageHint == "interpreter" ? 3 : 2;
                }

                bool write = HasRoleSample(profile, RoleFact.ParentWrite, parent);
                bool context = HasRoleSample(profile, RoleFact.ParentSetContext, parent);
                bool resume = HasRoleSample(profile, RoleFact.ParentResume, parent);
                if (write || context || resume)
                {
                    line.Append(CultureInfo.InvariantCulture, $" parent-ok-first-{ChildStartSeconds}s");
                    line.Append(write ? " memory-write" : "");
                    line.Append(context ? " set-thread-context" : "");
                    line.Append(resume ? " resume-thread" : "");
                    priority = Math.Max(priority, 4);
                }
            }

            if (HasRoleSample(profile, RoleFact.DocumentRead))
            {
                line.Append(" document-read");
                priority = Math.Max(priority, 2);
            }

            if (HasRoleSample(profile, RoleFact.ProgramBinaryWrite))
            {
                line.Append(" ProgramFiles-exe/dll-write");
                priority = Math.Max(priority, 3);
            }

            if (HasRoleSample(profile, RoleFact.UninstallValue))
            {
                line.Append(" uninstall-value-set");
                priority = Math.Max(priority, 3);
            }

            if (HasRoleSample(profile, RoleFact.AutorunValue))
            {
                line.Append(" autorun-value-set");
                priority = Math.Max(priority, 4);
            }

            if (priority > 0)
            {
                lines.Add((priority, line.Append('\n').ToString()));
            }
        }

        int start = output.Length;
        bool omitted = false;
        foreach ((_, string text) in lines.OrderByDescending(static item => item.Priority))
        {
            if (output.Length - start + (output.Length == start ? Header.Length : 0) + text.Length > limit)
            {
                omitted = true;
                continue;
            }

            if (output.Length == start)
            {
                output.Append(Header);
            }

            output.Append(text);
        }

        if (omitted)
        {
            if (output.Length == start)
            {
                output.Append(NoSample);
            }
            else
            {
                output[start + Header.Length - 2] = '1';
            }
        }
    }
}
