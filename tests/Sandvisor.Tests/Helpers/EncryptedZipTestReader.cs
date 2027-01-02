using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace Sandvisor.Tests.Helpers;

/// <summary>
/// Opens a password-protected ZIP without 7-Zip, so tests check the archive format and not only that 7-Zip can
/// read its own output. Every entry must be encrypted with ZipCrypto.
/// </summary>
internal static class EncryptedZipTestReader
{
    private const uint EndOfCentralDirectorySignature = 0x06054B50;
    private const uint CentralDirectorySignature = 0x02014B50;
    private const int EndOfCentralDirectoryBytes = 22;
    private const int CentralDirectoryHeaderBytes = 46;
    private const int LocalHeaderBytes = 30;
    private const int EncryptionHeaderBytes = 12;
    private const ushort EncryptedFlag = 0x0001;
    private const ushort DescriptorFlag = 0x0008;
    private const ushort Utf8Flag = 0x0800;
    private const ushort DeflateMethod = 8;

    private static readonly uint[] s_crcTable = CreateCrcTable();

    /// <summary>Decrypts all entries and returns them as an ordinary in-memory archive.</summary>
    public static ZipArchive OpenDecrypted(string path, string password)
    {
        ReadOnlySpan<byte> zip = File.ReadAllBytes(path);
        ReadOnlySpan<byte> end = zip[^EndOfCentralDirectoryBytes..];
        if (BinaryPrimitives.ReadUInt32LittleEndian(end) != EndOfCentralDirectorySignature)
        {
            throw new InvalidDataException("The ZIP has no end of central directory record.");
        }

        int entryCount = BinaryPrimitives.ReadUInt16LittleEndian(end[10..]);
        int position = BinaryPrimitives.ReadInt32LittleEndian(end[16..]);
        var plainZip = new MemoryStream();
        using (var writer = new ZipArchive(plainZip, ZipArchiveMode.Create, leaveOpen: true))
        {
            for (int i = 0; i < entryCount; i++)
            {
                ReadOnlySpan<byte> header = zip[position..];
                if (BinaryPrimitives.ReadUInt32LittleEndian(header) != CentralDirectorySignature)
                {
                    throw new InvalidDataException("The ZIP central directory is damaged.");
                }

                ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(header[8..]);
                ushort method = BinaryPrimitives.ReadUInt16LittleEndian(header[10..]);
                ushort dosTime = BinaryPrimitives.ReadUInt16LittleEndian(header[12..]);
                uint crc = BinaryPrimitives.ReadUInt32LittleEndian(header[16..]);
                int compressedBytes = BinaryPrimitives.ReadInt32LittleEndian(header[20..]);
                int nameBytes = BinaryPrimitives.ReadUInt16LittleEndian(header[28..]);
                int extraBytes = BinaryPrimitives.ReadUInt16LittleEndian(header[30..]);
                int commentBytes = BinaryPrimitives.ReadUInt16LittleEndian(header[32..]);
                int localOffset = BinaryPrimitives.ReadInt32LittleEndian(header[42..]);
                ReadOnlySpan<byte> rawName = header.Slice(CentralDirectoryHeaderBytes, nameBytes);
                if (rawName.ContainsAnyExceptInRange((byte)0, (byte)0x7F) && (flags & Utf8Flag) == 0)
                {
                    throw new InvalidDataException("A non-ASCII entry name is not marked as UTF-8.");
                }

                string name = Encoding.UTF8.GetString(rawName);
                if ((flags & EncryptedFlag) == 0 || method != DeflateMethod)
                {
                    throw new InvalidDataException($"Entry '{name}' is not encrypted with ZipCrypto.");
                }

                ReadOnlySpan<byte> local = zip[localOffset..];
                int dataOffset = LocalHeaderBytes
                    + BinaryPrimitives.ReadUInt16LittleEndian(local[26..])
                    + BinaryPrimitives.ReadUInt16LittleEndian(local[28..]);
                byte[] data = Decrypt(local.Slice(dataOffset, compressedBytes), password, out byte checkByte);
                byte expectedCheckByte = (flags & DescriptorFlag) != 0 ? (byte)(dosTime >> 8) : (byte)(crc >> 24);
                if (checkByte != expectedCheckByte)
                {
                    throw new InvalidDataException($"The password does not open entry '{name}'.");
                }

                using var content = new MemoryStream();
                using (var inflater = new DeflateStream(new MemoryStream(data), CompressionMode.Decompress))
                {
                    inflater.CopyTo(content);
                }

                if (ComputeCrc(content.GetBuffer().AsSpan(0, (int)content.Length)) != crc)
                {
                    throw new InvalidDataException($"Entry '{name}' has a wrong checksum.");
                }

                using Stream target = writer.CreateEntry(name).Open();
                content.Position = 0;
                content.CopyTo(target);
                position += CentralDirectoryHeaderBytes + nameBytes + extraBytes + commentBytes;
            }
        }

        plainZip.Position = 0;
        return new ZipArchive(plainZip, ZipArchiveMode.Read);
    }

    private static byte[] Decrypt(ReadOnlySpan<byte> encrypted, string password, out byte checkByte)
    {
        uint key0 = 0x12345678;
        uint key1 = 0x23456789;
        uint key2 = 0x34567890;

        void UpdateKeys(byte value)
        {
            key0 = UpdateCrc(key0, value);
            key1 = ((key1 + (key0 & 0xFF)) * 134775813) + 1;
            key2 = UpdateCrc(key2, (byte)(key1 >> 24));
        }

        foreach (char c in password)
        {
            UpdateKeys((byte)c);
        }

        byte[] plain = new byte[encrypted.Length];
        for (int i = 0; i < encrypted.Length; i++)
        {
            uint temp = (key2 | 2) & 0xFFFF;
            plain[i] = (byte)(encrypted[i] ^ (byte)((temp * (temp ^ 1)) >> 8));
            UpdateKeys(plain[i]);
        }

        checkByte = plain[EncryptionHeaderBytes - 1];
        return plain[EncryptionHeaderBytes..];
    }

    private static uint ComputeCrc(ReadOnlySpan<byte> data)
    {
        uint crc = uint.MaxValue;
        foreach (byte value in data)
        {
            crc = UpdateCrc(crc, value);
        }

        return ~crc;
    }

    private static uint UpdateCrc(uint crc, byte value) => s_crcTable[(crc ^ value) & 0xFF] ^ (crc >> 8);

    private static uint[] CreateCrcTable()
    {
        uint[] table = new uint[256];
        for (uint i = 0; i < table.Length; i++)
        {
            uint entry = i;
            for (int bit = 0; bit < 8; bit++)
            {
                entry = (entry & 1) != 0 ? (entry >> 1) ^ 0xEDB88320 : entry >> 1;
            }

            table[i] = entry;
        }

        return table;
    }
}
