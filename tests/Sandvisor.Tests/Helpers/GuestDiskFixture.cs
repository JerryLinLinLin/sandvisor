using System.Text;

namespace Sandvisor.Tests.Helpers;

/// <summary>
/// Builds a folder that looks like the system drive of a stopped guest: real registry hives written by Windows,
/// program files, and shortcut files.
/// </summary>
internal sealed class GuestDiskFixture
{
    public const string UserName = "guest";

    private const string UninstallKey = @"Microsoft\Windows\CurrentVersion\Uninstall";

    private readonly List<(string SubKeyPath, Dictionary<string, string> Values)> _machineKeys = [];
    private readonly List<(string SubKeyPath, Dictionary<string, string> Values)> _userKeys = [];

    public GuestDiskFixture(string volumeRoot)
    {
        VolumeRoot = volumeRoot;
        Directory.CreateDirectory(volumeRoot);
    }

    public string VolumeRoot { get; }

    public string SoftwareHivePath => GetHostPath(@"C:\Windows\System32\config\SOFTWARE");

    public string UserHivePath => GetHostPath($@"C:\Users\{UserName}\NTUSER.DAT");

    public string GetHostPath(string guestPath) => Path.Combine(VolumeRoot, guestPath[@"C:\".Length..]);

    public void AddFile(string guestPath)
    {
        string hostPath = GetHostPath(guestPath);
        Directory.CreateDirectory(Path.GetDirectoryName(hostPath)!);
        File.WriteAllText(hostPath, "content");
    }

    public void AddMachineProgram(string keyName, params (string Name, string Value)[] values) =>
        _machineKeys.Add(($@"{UninstallKey}\{keyName}", ToDictionary(values)));

    public void Add32BitProgram(string keyName, params (string Name, string Value)[] values) =>
        _machineKeys.Add(($@"WOW6432Node\{UninstallKey}\{keyName}", ToDictionary(values)));

    public void AddUserProgram(string keyName, params (string Name, string Value)[] values) =>
        _userKeys.Add(($@"Software\{UninstallKey}\{keyName}", ToDictionary(values)));

    public void WriteHives()
    {
        TestHiveWriter.CreateCustomHive(SoftwareHivePath, _machineKeys);
        TestHiveWriter.CreateCustomHive(UserHivePath, _userKeys);
    }

    /// <summary>
    /// Writes a shortcut the way Windows does. <paramref name="ansiTargetBytes"/> stands for a target stored only in
    /// the code page of a non-English guest.
    /// </summary>
    public void AddShortcut(
        string guestShortcutPath,
        string? target,
        string? relativePath = null,
        string? workingDirectory = null,
        byte[]? ansiTargetBytes = null)
    {
        byte[]? targetBytes = ansiTargetBytes ?? (target is null ? null : Encoding.ASCII.GetBytes(target));
        uint flags = 0x80u
            | (targetBytes is null ? 0u : 0x02u)
            | (relativePath is null ? 0u : 0x08u)
            | (workingDirectory is null ? 0u : 0x10u);

        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.Unicode);
        writer.Write(0x4Cu);
        writer.Write(new Guid("00021401-0000-0000-C000-000000000046").ToByteArray());
        writer.Write(flags);
        writer.Write(new byte[0x4C - 0x18]);
        if (targetBytes is not null)
        {
            const uint LinkInfoHeaderSize = 28u;
            uint suffixOffset = LinkInfoHeaderSize + (uint)targetBytes.Length + 1u;
            writer.Write(suffixOffset + 1u);
            writer.Write(LinkInfoHeaderSize);
            writer.Write(1u);
            writer.Write(0u);
            writer.Write(LinkInfoHeaderSize);
            writer.Write(0u);
            writer.Write(suffixOffset);
            writer.Write(targetBytes);
            writer.Write((byte)0);
            writer.Write((byte)0);
        }

        foreach (string? text in new[] { relativePath, workingDirectory })
        {
            if (text is not null)
            {
                writer.Write((ushort)text.Length);
                writer.Write(Encoding.Unicode.GetBytes(text));
            }
        }

        writer.Write(0u);
        writer.Flush();

        string hostPath = GetHostPath(guestShortcutPath);
        Directory.CreateDirectory(Path.GetDirectoryName(hostPath)!);
        File.WriteAllBytes(hostPath, stream.ToArray());
    }

    private static Dictionary<string, string> ToDictionary((string Name, string Value)[] values) =>
        values.ToDictionary(static pair => pair.Name, static pair => pair.Value);
}
