using System.ComponentModel;
using System.Security;
using System.Security.AccessControl;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Service.Detection;

internal sealed record RuleSource(string Id, OpenRuleSet Rules, bool Bundled = false);

/// <summary>Service lifetime snapshot. Invalid explicit configuration never falls back to defaults.</summary>
internal sealed record DetectionProfile(IReadOnlyList<RuleSource> Sources, bool Invalid = false)
{
    internal bool CaptureBehaviorSlices { get; init; }
    internal bool CaptureSocketEvidence { get; init; }
    internal bool CaptureFileReads { get; init; }
    internal bool MarkRepeatedInfo { get; init; }

    internal BehaviorRuleSummary EmptySummary() => Invalid
        ? new("unavailable", true, false, [], [])
        : new(Sources.Count == 0 ? "off" : "waiting", false, false, [], [])
        {
            MarkRepeatedInfo = MarkRepeatedInfo && Sources.Count > 0,
        };

    private const int MaxSettingsBytes = 32 * 1024;
    private const string Settings = "engines.json";

    private static DetectionProfile Defaults() =>
        new([Bundle("community"), Bundle("system"), Bundle("monitoring")]);

    internal static RuleSource Bundle(string id, bool enableAll = false)
    {
        id = id.ToLowerInvariant();
        string resource = id switch
        {
            "monitoring" => "Sandvisor.Monitoring.json",
            "community" => "Sandvisor.Community.json",
            "hooks" => "Sandvisor.Hooks.json",
            "system" => "Sandvisor.System.json",
            _ => throw new InvalidDataException(),
        };
        using var stream = typeof(DetectionProfile).Assembly.GetManifestResourceStream(resource)
            ?? throw new InvalidDataException();
        Require(stream.Length is > 0 and <= OpenRuleSet.MaxBytes);
        byte[] bytes = new byte[stream.Length];
        stream.ReadExactly(bytes);
        return new(id, enableAll ? OpenRuleSet.ParseWithAllRules(bytes) : OpenRuleSet.Parse(bytes), Bundled: true);
    }

    internal static DetectionProfile Load(string dataRoot)
    {
        try
        {
            string root = Path.TrimEndingDirectorySeparator(SafeHostFileAccess.ValidateCallerHostPathSyntax(dataRoot));
            Require(root.Length > 3 && new DriveInfo(root[..3]).DriveType != DriveType.Network);
            var service = ProcessTokenHelper.InspectProcessIdentity(Environment.ProcessId);
            using var rootLock = PinDirectory(service, root);
            if (rootLock is null)
            {
                return Defaults();
            }

            string folder = Path.Combine(root, "detection");
            using var folderLock = PinDirectory(service, folder);
            if (folderLock is null)
            {
                return Defaults();
            }

            string settings = Path.Combine(folder, Settings);
            // A restart may find a cursor directory but no external configuration.
            // Embedded resources require no file reads from that directory.
            bool external = Present(settings, directory: false);
            if (external)
            {
                VerifyAccess(service, rootLock, directory: true);
                VerifyAccess(service, folderLock, directory: true);
            }
            if (!external)
            {
                return Defaults();
            }
            ReadOnlyMemory<byte> bytes = Read(service, settings, MaxSettingsBytes);
            if (bytes.Span.StartsWith("\uFEFF"u8))
            {
                bytes = bytes[3..];
            }
            using var doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 4, AllowDuplicateProperties = false });
            var config = doc.RootElement;
            bool hasReadOption = config.TryGetProperty("captureFileReads", out var reads);
            bool hasRepeatOption = config.TryGetProperty("markRepeatedInfo", out var repeats);
            bool hasSliceOption = config.TryGetProperty("captureBehaviorSlices", out var slices);
            bool hasSocketOption = config.TryGetProperty("captureSocketEvidence", out var sockets);
            bool hasFullOption = config.TryGetProperty("enableAllBundledRules", out var full);
            bool enableAll = hasFullOption && full.GetBoolean();
            int expected = 2 + (hasReadOption ? 1 : 0) + (hasRepeatOption ? 1 : 0)
                + (hasSliceOption ? 1 : 0) + (hasFullOption ? 1 : 0) + (hasSocketOption ? 1 : 0);
            Require(config.GetPropertyCount() == expected && config.GetProperty("version").GetInt32() == 1);
            var items = config.GetProperty("sources");
            Require(items.GetArrayLength() <= OpenRuleSet.MaxSources);
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var sources = new List<RuleSource>(items.GetArrayLength());
            foreach (var item in items.EnumerateArray())
            {
                bool bundled = item.TryGetProperty("bundle", out _);
                string id = Text(item, bundled ? "bundle" : "id");
                Require(id.Length <= 64 && Identifier(id) && ids.Add(id));
                Require(item.GetPropertyCount() == (bundled ? 1 : 2));
                if (bundled)
                {
                    sources.Add(Bundle(id, enableAll));
                    continue;
                }

                string file = Text(item, "file");
                Require(OpenRuleFileName.IsValid(file));
                byte[] json = Read(service, Path.Combine(folder, file), OpenRuleSet.MaxBytes);
                sources.Add(new(id, OpenRuleSet.Parse(json)));
            }
            OpenRuleSet.ValidateSelection(sources.Select(static s => s.Rules));
            return new(sources.AsReadOnly())
            {
                CaptureBehaviorSlices = hasSliceOption && slices.GetBoolean(),
                CaptureSocketEvidence = hasSocketOption && sockets.GetBoolean(),
                CaptureFileReads = hasReadOption && reads.GetBoolean(),
                MarkRepeatedInfo = hasRepeatOption && repeats.GetBoolean(),
            };
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException
            or ArgumentException or InvalidOperationException or JsonException or FormatException or KeyNotFoundException
            or Win32Exception or OverflowException or NotSupportedException or SecurityException)
        {
            // No exception text, host path or portion of a rejected profile leaves this boundary.
            return new([], Invalid: true);
        }
    }

    private static string Text(JsonElement item, string property) =>
        item.GetProperty(property).GetString() is { Length: > 0 } value ? value : throw new InvalidDataException();

    // A single conservative leaf name prevents traversal, absolute paths and alternate streams.
    private static bool Identifier(string value) => char.IsAsciiLetterOrDigit(value[0])
        && value.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

    private static bool Present(string path, bool directory)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            Require((attributes & FileAttributes.ReparsePoint) == 0
                && ((attributes & FileAttributes.Directory) != 0) == directory);
            return true;
        }
        catch (IOException ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            // Only a missing profile gets the defaults. Missing source files fail in Read.
            return false;
        }
    }

    private static SafeFileHandle? PinDirectory(CallerIdentityInfo service, string path)
    {
        if (!Present(path, directory: true))
        {
            return null;
        }
        var (handle, actual) = SafeHostFileAccess.OpenDirectoryHandleLockedNoReparseAsCaller(
            service, path, requireWriteAccess: false);
        try
        {
            Require(path.Equals(actual, StringComparison.OrdinalIgnoreCase)
                && (File.GetAttributes(handle) & FileAttributes.ReparsePoint) == 0);
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static byte[] Read(CallerIdentityInfo service, string path, int limit)
    {
        var (handle, _, length) = SafeHostFileAccess.OpenFileHandleExclusiveWriteLockedNoReparseAsCaller(service, path);
        using (handle)
        {
            VerifyAccess(service, handle, directory: false);
            Require(length > 0 && length <= limit);
            byte[] bytes = new byte[(int)length];
            Require(RandomAccess.Read(handle, bytes, 0) == bytes.Length);
            return bytes;
        }
    }

    // Query the exact pinned object, including inherited grants, in one operation.
    private sealed class ProfileSecurity(SafeFileHandle handle, bool directory)
        : ObjectSecurity<FileSystemRights>(directory, ResourceType.FileObject, handle,
            AccessControlSections.Owner | AccessControlSections.Access)
    {
    }

    private static bool IsAdministrator(string? sid) => sid is "S-1-5-18" or "S-1-5-32-544";

    private static void VerifyAccess(CallerIdentityInfo service, SafeFileHandle handle, bool directory)
    {
        if (!service.IsElevatedAdmin)
        {
            // Development consoles may also load their own files.
            string sid = SafeHostFileAccess.GetHandleOwnerSid(handle);
            Require(IsAdministrator(sid) || sid == service.Sid);
            return;
        }

        var security = new ProfileSecurity(handle, directory);
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        Require(IsAdministrator(descriptor.Owner?.Value));
        var acl = descriptor.DiscretionaryAcl ?? throw new InvalidDataException();
        const int readOnly = (int)(FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize);
        foreach (GenericAce entry in acl)
        {
            // Reject unrecognized ACEs and grants even if a separate deny might
            // counter them. Directory create/delete rights can replace a source.
            if (entry is not CommonAce ace || ace.IsCallback)
            {
                throw new InvalidDataException();
            }
            Require(ace.AceQualifier == AceQualifier.AccessDenied
                || (ace.AceQualifier == AceQualifier.AccessAllowed
                    && (IsAdministrator(ace.SecurityIdentifier.Value) || (ace.AccessMask & ~readOnly) == 0)));
        }
    }

    private static void Require(bool valid)
    {
        if (!valid)
        {
            throw new InvalidDataException();
        }
    }
}
