using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;

namespace Sandvisor.Service.Orchestration;

// COM-style interfaces of the bundled 7-Zip library (7z.dll). Names, identifiers and method order follow the
// 7-Zip headers IProgress.h, IStream.h, IPassword.h and IArchive.h. Callbacks return HRESULTs directly so a
// managed exception never crosses into native code.

/// <summary>The part of the native <c>PROPVARIANT</c> union that 7-Zip properties use.</summary>
[StructLayout(LayoutKind.Explicit, Size = 24)]
internal struct SevenZipPropVariant
{
    private const ushort VtBstr = 8;
    private const ushort VtBool = 11;
    private const ushort VtUI4 = 19;
    private const ushort VtUI8 = 21;
    private const ushort VtFileTime = 64;
    private const short VariantTrue = -1;

    [FieldOffset(0)]
    private ushort _type;

    [FieldOffset(8)]
    private nint _pointer;

    [FieldOffset(8)]
    private ulong _uint64;

    [FieldOffset(8)]
    private uint _uint32;

    [FieldOffset(8)]
    private short _boolean;

    public static SevenZipPropVariant FromBoolean(bool value) =>
        new() { _type = VtBool, _boolean = value ? VariantTrue : (short)0 };

    public static SevenZipPropVariant FromUInt32(uint value) => new() { _type = VtUI4, _uint32 = value };

    public static SevenZipPropVariant FromUInt64(ulong value) => new() { _type = VtUI8, _uint64 = value };

    public static SevenZipPropVariant FromFileTime(DateTimeOffset value) =>
        new() { _type = VtFileTime, _uint64 = (ulong)value.ToFileTime() };

    /// <summary>Allocates a <c>BSTR</c>. The receiver of the value frees it.</summary>
    public static SevenZipPropVariant FromString(string value) =>
        new() { _type = VtBstr, _pointer = Marshal.StringToBSTR(value) };

    /// <summary>Frees the <c>BSTR</c> when this side still owns the value.</summary>
    public void FreeString()
    {
        if (_type == VtBstr)
        {
            Marshal.FreeBSTR(_pointer);
            this = default;
        }
    }
}

/// <summary>Values of the 7-Zip <c>kpid*</c> enumeration (PropID.h).</summary>
internal enum SevenZipPropertyId : uint
{
    Path = 3,
    IsDirectory = 6,
    Size = 7,
    LastWriteTime = 12,
}

[GeneratedComInterface]
[Guid("23170F69-40C1-278A-0000-000000050000")]
internal unsafe partial interface ISevenZipProgress
{
    [PreserveSig]
    int SetTotal(ulong total);

    [PreserveSig]
    int SetCompleted(ulong* completed);
}

[GeneratedComInterface]
[Guid("23170F69-40C1-278A-0000-000300010000")]
internal unsafe partial interface ISevenZipSequentialInStream
{
    [PreserveSig]
    int Read(byte* data, uint size, uint* processedSize);
}

[GeneratedComInterface]
[Guid("23170F69-40C1-278A-0000-000300020000")]
internal unsafe partial interface ISevenZipSequentialOutStream
{
    [PreserveSig]
    int Write(byte* data, uint size, uint* processedSize);
}

[GeneratedComInterface]
[Guid("23170F69-40C1-278A-0000-000300040000")]
internal unsafe partial interface ISevenZipOutStream : ISevenZipSequentialOutStream
{
    [PreserveSig]
    int Seek(long offset, uint seekOrigin, ulong* newPosition);

    [PreserveSig]
    int SetSize(ulong newSize);
}

[GeneratedComInterface]
[Guid("23170F69-40C1-278A-0000-000500110000")]
internal unsafe partial interface ISevenZipPasswordProvider
{
    [PreserveSig]
    int CryptoGetTextPassword2(int* passwordIsDefined, nint* password);
}

[GeneratedComInterface]
[Guid("23170F69-40C1-278A-0000-000600030000")]
internal unsafe partial interface ISevenZipSetProperties
{
    [PreserveSig]
    int SetProperties(char** names, SevenZipPropVariant* values, uint count);
}

[GeneratedComInterface]
[Guid("23170F69-40C1-278A-0000-000600800000")]
internal unsafe partial interface ISevenZipUpdateCallback : ISevenZipProgress
{
    [PreserveSig]
    int GetUpdateItemInfo(uint index, int* newData, int* newProperties, uint* indexInArchive);

    [PreserveSig]
    int GetProperty(uint index, uint propertyId, SevenZipPropVariant* value);

    [PreserveSig]
    int GetStream(uint index, out ISevenZipSequentialInStream? stream);

    [PreserveSig]
    int SetOperationResult(int operationResult);
}

[GeneratedComInterface]
[Guid("23170F69-40C1-278A-0000-000600A00000")]
internal unsafe partial interface ISevenZipOutArchive
{
    [PreserveSig]
    int UpdateItems(ISevenZipSequentialOutStream outStream, uint itemCount, ISevenZipUpdateCallback callback);

    [PreserveSig]
    int GetFileTimeType(uint* type);
}
