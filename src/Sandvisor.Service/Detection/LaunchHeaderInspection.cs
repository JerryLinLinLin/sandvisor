using System.Buffers.Binary;
using Sandvisor.Core.Detection;

namespace Sandvisor.Service.Detection;

/// <summary>Fixed markers only. Never resolve a shortcut or parse document objects on the host.</summary>
internal static class LaunchHeaderInspection
{
    internal static LaunchSuffixHint SuffixFor(string path) => Path.GetExtension(path).ToUpperInvariant() switch
    {
        ".EXE" or ".DLL" or ".SCR" or ".SYS" or ".CPL" or ".OCX" => LaunchSuffixHint.Executable,
        ".PS1" or ".PSM1" => LaunchSuffixHint.PowerShell,
        ".BAT" or ".CMD" => LaunchSuffixHint.Batch,
        ".JS" => LaunchSuffixHint.JavaScript,
        ".VBS" => LaunchSuffixHint.VisualBasicScript,
        ".WSF" => LaunchSuffixHint.WindowsScript,
        ".HTA" => LaunchSuffixHint.HtmlApplication,
        ".PDF" => LaunchSuffixHint.Pdf,
        ".DOCX" or ".XLSX" or ".PPTX" or ".DOTX" or ".XLTX" or ".POTX" or ".PPSX" =>
            LaunchSuffixHint.OfficeOpenXml,
        ".DOCM" or ".XLSM" or ".PPTM" or ".DOTM" or ".XLTM" or ".POTM" or ".PPSM" =>
            LaunchSuffixHint.OfficeMacroEnabled,
        ".DOC" or ".XLS" or ".PPT" => LaunchSuffixHint.LegacyOffice,
        ".RTF" => LaunchSuffixHint.RichText,
        ".MSI" or ".MSP" or ".MST" => LaunchSuffixHint.InstallerDatabase,
        ".LNK" => LaunchSuffixHint.ShellLink,
        ".ZIP" => LaunchSuffixHint.Zip,
        ".CAB" => LaunchSuffixHint.Cabinet,
        ".7Z" => LaunchSuffixHint.SevenZip,
        ".RAR" => LaunchSuffixHint.Rar,
        _ => LaunchSuffixHint.Unknown,
    };

    internal static LaunchStaticEvidence Identify(LaunchSuffixHint suffix, ReadOnlySpan<byte> prefix)
    {
        LaunchHeaderKind header = prefix switch
        {
            [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, ..] => LaunchHeaderKind.CompoundFile,
            [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, ..] => LaunchHeaderKind.SevenZip,
            [0x4c, 0, 0, 0, 1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46, ..] =>
                LaunchHeaderKind.ShellLink,
            _ when prefix.StartsWith("%PDF-"u8) => LaunchHeaderKind.Pdf,
            _ when prefix.StartsWith(@"{\rtf"u8) => LaunchHeaderKind.RichText,
            _ when prefix.StartsWith("PK\x03\x04"u8) || prefix.StartsWith("PK\x05\x06"u8) => LaunchHeaderKind.Zip,
            _ when prefix.StartsWith("MSCF"u8) => LaunchHeaderKind.Cabinet,
            _ when prefix.StartsWith("Rar!\x1a\x07\0"u8) || prefix.StartsWith("Rar!\x1a\x07\x01\0"u8) =>
                LaunchHeaderKind.Rar,
            _ when IsScript(suffix) && IsTextPrefix(prefix) => LaunchHeaderKind.TextPrefix,
            _ => LaunchHeaderKind.Unknown,
        };

        return new(suffix, header, header == LaunchHeaderKind.Unknown
            ? LaunchInspectionStatus.Unsupported : LaunchInspectionStatus.HeaderOnly);
    }

    private static bool IsScript(LaunchSuffixHint suffix) => suffix is LaunchSuffixHint.PowerShell
        or LaunchSuffixHint.Batch or LaunchSuffixHint.JavaScript or LaunchSuffixHint.VisualBasicScript
        or LaunchSuffixHint.WindowsScript or LaunchSuffixHint.HtmlApplication;

    private static bool IsTextPrefix(ReadOnlySpan<byte> prefix)
    {
        bool wide = prefix is [0xff, 0xfe, ..];
        int start = wide ? 2 : 0;
        if (prefix.Length <= start || (wide && prefix.Length % 2 != 0))
        {
            return false;
        }

        for (int index = start; index < prefix.Length; index += wide ? 2 : 1)
        {
            int symbol = wide ? BinaryPrimitives.ReadUInt16LittleEndian(prefix[index..]) : prefix[index];
            if (symbol is < 32 and not (9 or 10 or 13) or 127)
            {
                return false;
            }
        }

        return true;
    }
}
