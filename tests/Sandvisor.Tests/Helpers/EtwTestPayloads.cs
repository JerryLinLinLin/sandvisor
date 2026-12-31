using System.Text;

namespace Sandvisor.Tests.Helpers;

/// <summary>
/// Builds the user-data payloads that Windows ETW providers emit, so tests can drive the real event handlers.
/// </summary>
internal static class EtwTestPayloads
{
    // Microsoft-Windows-Services event 105: ExecutionPhase, CurrentState, StartType, PID, ServiceName, ImageName.
    public static byte[] ServiceStart(int servicePid, string serviceName, string imageName) =>
        Build(writer =>
        {
            writer.Write(0u);
            writer.Write(4u);
            writer.Write(3u);
            writer.Write(servicePid);
            WriteUnicodeZ(writer, serviceName);
            WriteUnicodeZ(writer, imageName);
        });

    // Microsoft-Windows-Services event 201: ServiceName, NewStartType, ClientProcessStartKey, ClientProcessId.
    public static byte[] ServiceStartTypeChanged(string serviceName, ulong clientStartKey, int clientPid) =>
        Build(writer =>
        {
            WriteUnicodeZ(writer, serviceName);
            writer.Write(3u);
            writer.Write(clientStartKey);
            writer.Write(clientPid);
        });

    // Microsoft-Windows-Kernel-Audit-API-Calls event 5: TargetProcessId, DesiredAccess, ReturnCode.
    public static byte[] OpenProcess(int targetPid, uint desiredAccess, uint returnCode = 0u) =>
        Build(writer =>
        {
            writer.Write(targetPid);
            writer.Write(desiredAccess);
            writer.Write(returnCode);
        });

    // Microsoft-Windows-Kernel-Audit-API-Calls event 6: TargetProcessId, TargetThreadId, DesiredAccess, ReturnCode.
    public static byte[] OpenThread(int targetPid, int targetThreadId, uint desiredAccess, uint returnCode = 0u) =>
        Build(writer =>
        {
            writer.Write(targetPid);
            writer.Write(targetThreadId);
            writer.Write(desiredAccess);
            writer.Write(returnCode);
        });

    // Microsoft-Windows-Kernel-File event 30 (CreateNewFile), version 1: Irp, FileObject, IssuingThreadId,
    // CreateOptions, CreateAttributes, ShareAccess, FileName.
    public static byte[] CreateNewFile(ulong fileObject, string path) =>
        Build(writer =>
        {
            writer.Write(0ul);
            writer.Write(fileObject);
            writer.Write(4u);
            writer.Write(0x0200_0060u);
            writer.Write(0u);
            writer.Write(0u);
            WriteUnicodeZ(writer, path);
        });

    // Microsoft-Windows-Kernel-File event 16 (Write), version 1: ByteOffset, Irp, FileObject, FileKey,
    // IssuingThreadId, IOSize, IOFlags, ExtraFlags.
    public static byte[] WriteFile(ulong fileObject, uint size) =>
        Build(writer =>
        {
            writer.Write(0ul);
            writer.Write(0ul);
            writer.Write(fileObject);
            writer.Write(fileObject + 1ul);
            writer.Write(4u);
            writer.Write(size);
            writer.Write(0u);
            writer.Write(0u);
        });

    // Microsoft-Windows-Kernel-File events 26 (DeletePath), 27 (RenamePath) and 28 (SetLinkPath), version 1: Irp,
    // FileObject, FileKey, ExtraInformation, IssuingThreadId, InfoClass, FilePath.
    public static byte[] ChangeFileName(ulong fileObject, string path) =>
        Build(writer =>
        {
            writer.Write(0ul);
            writer.Write(fileObject);
            writer.Write(fileObject + 1ul);
            writer.Write(0ul);
            writer.Write(4u);
            writer.Write(0u);
            WriteUnicodeZ(writer, path);
        });

    // Microsoft-Windows-Kernel-Registry events 1 and 2: BaseObject, KeyObject, Status, Disposition, BaseName, RelativeName.
    // A disposition of 1 stands for a key that did not exist, 2 for one that did.
    public static byte[] OpenKey(string keyPath, uint status = 0u, uint disposition = 1u) =>
        Build(writer =>
        {
            writer.Write(0ul);
            writer.Write(0x1000ul);
            writer.Write(status);
            writer.Write(disposition);
            WriteUnicodeZ(writer, string.Empty);
            WriteUnicodeZ(writer, keyPath);
        });

    // Microsoft-Windows-Kernel-Registry event 5: KeyObject, Status, Type, DataSize, KeyName, ValueName, CapturedDataSize.
    public static byte[] SetValueKey(
        string keyPath, string valueName, uint status = 0u, uint type = 4u, uint sizeBytes = 4u) =>
        Build(writer =>
        {
            writer.Write(0x1000ul);
            writer.Write(status);
            writer.Write(type);
            writer.Write(sizeBytes);
            WriteUnicodeZ(writer, keyPath);
            WriteUnicodeZ(writer, valueName);
            writer.Write((ushort)0);
        });

    // Microsoft-Windows-Kernel-Registry event 6 (DeleteValueKey): KeyObject, Status, KeyName, ValueName.
    public static byte[] DeleteValueKey(string keyPath, string valueName) =>
        Build(writer =>
        {
            writer.Write(0x1000ul);
            writer.Write(0u);
            WriteUnicodeZ(writer, keyPath);
            WriteUnicodeZ(writer, valueName);
        });

    // Microsoft-Windows-Kernel-Registry events 3 (DeleteKey) and 15 (SetSecurityKey): KeyObject, Status, KeyName.
    public static byte[] ChangeKey(string keyPath, uint status = 0u) =>
        Build(writer =>
        {
            writer.Write(0x1000ul);
            writer.Write(status);
            WriteUnicodeZ(writer, keyPath);
        });

    // Microsoft-Windows-PowerShell event 4104: MessageNumber, MessageTotal, ScriptBlockText, ScriptBlockId, Path.
    public static byte[] ScriptBlock(string text, string scriptBlockId, int messageNumber = 1, int messageTotal = 1) =>
        Build(writer =>
        {
            writer.Write(messageNumber);
            writer.Write(messageTotal);
            WriteUnicodeZ(writer, text);
            WriteUnicodeZ(writer, scriptBlockId);
            WriteUnicodeZ(writer, string.Empty);
        });

    private static byte[] Build(Action<BinaryWriter> write)
    {
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, Encoding.Unicode, leaveOpen: true))
        {
            write(writer);
        }

        return stream.ToArray();
    }

    private static void WriteUnicodeZ(BinaryWriter writer, string text)
    {
        writer.Write(Encoding.Unicode.GetBytes(text));
        writer.Write((ushort)0);
    }
}
