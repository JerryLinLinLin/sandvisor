using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.GuestAgent.WinFsp;

public sealed partial class Plan9WinFspHost
{
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetVolumeInfoCallback(nint fileSystem, WinFspNative.FspFsctlVolumeInfo* volumeInfo)
    {
        if (volumeInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9VolumeInfo info = host.RunCallbackSync(host.GetVolumeInfoAsync);
            volumeInfo->TotalSize = info.TotalSize;
            volumeInfo->FreeSize = info.FreeSize;

            int labelChars = Math.Min(info.VolumeLabel.Length, 32);
            volumeInfo->VolumeLabelLength = (ushort)(labelChars * sizeof(char));
            for (int i = 0; i < labelChars; i++)
            {
                volumeInfo->VolumeLabel[i] = info.VolumeLabel[i];
            }

            return WinFspNative.StatusSuccess;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetSecurityByNameCallback(
        nint fileSystem,
        char* fileNamePtr,
        uint* fileAttributes,
        nint securityDescriptor,
        nuint* securityDescriptorSize)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null || fileNamePtr is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            string fileName = new(fileNamePtr);
            Plan9SecurityByNameResult result = host.RunCallbackSync(
                ct => host.GetSecurityByNameAsync(fileName, ct));

            if (result.Status != WinFspNative.StatusSuccess)
            {
                return result.Status;
            }

            if (fileAttributes is not null)
            {
                *fileAttributes = result.FileAttributes;
            }

            return CopySecurityDescriptor(
                result.SecurityDescriptor,
                securityDescriptor,
                securityDescriptorSize,
                StatusBufferOverflow);
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int CreateCallback(
        nint fileSystem,
        char* fileNamePtr,
        uint createOptions,
        uint grantedAccess,
        uint fileAttributes,
        nint securityDescriptor,
        ulong allocationSize,
        nint* fileContext,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        _ = grantedAccess;
        _ = securityDescriptor;
        _ = allocationSize;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null || fileNamePtr is null || fileContext is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *fileContext = nint.Zero;

        try
        {
            string fileName = new(fileNamePtr);
            Plan9OpenResult result = host.RunCallbackSync(
                ct => host.CreateHandleAsync(fileName, createOptions, fileAttributes, ct));

            if (result.Status != WinFspNative.StatusSuccess || result.Handle is null)
            {
                return result.Status;
            }

            *fileContext = host.RegisterOpenHandle(result.Handle);
            *fileInfo = result.FileInfo.ToNative();
            return WinFspNative.StatusSuccess;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int OpenCallback(
        nint fileSystem,
        char* fileNamePtr,
        uint createOptions,
        uint grantedAccess,
        nint* fileContext,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null || fileNamePtr is null || fileContext is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *fileContext = nint.Zero;

        try
        {
            string fileName = new(fileNamePtr);
            Plan9OpenResult result = host.RunCallbackSync(
                ct => host.OpenHandleAsync(fileName, createOptions, grantedAccess, ct));

            if (result.Status != WinFspNative.StatusSuccess || result.Handle is null)
            {
                return result.Status;
            }

            *fileContext = host.RegisterOpenHandle(result.Handle);
            *fileInfo = result.FileInfo.ToNative();
            return WinFspNative.StatusSuccess;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int OverwriteCallback(
        nint fileSystem,
        nint fileContext,
        uint fileAttributes,
        byte replaceFileAttributes,
        ulong allocationSize,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        _ = allocationSize;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.OverwriteHandleAsync(handle, fileAttributes, replaceFileAttributes != 0, ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void CleanupCallback(nint fileSystem, nint fileContext, char* fileNamePtr, uint flags)
    {
        if ((flags & WinFspNative.FspCleanupDelete) == 0)
        {
            return;
        }

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || host.ReadOnly || handle.Deleted)
        {
            return;
        }

        try
        {
            string[] segments;
            if (fileNamePtr is not null && TryParsePathSegments(new string(fileNamePtr), out string[] parsed) && parsed.Length > 0)
            {
                segments = parsed;
            }
            else
            {
                segments = handle.GetSegmentsSnapshot();
            }

            if (segments.Length == 0)
            {
                return;
            }

            int status = host.RunCallbackSync(ct => host.DeletePathAsync(segments, handle.IsDirectory, ct));
            if (status == WinFspNative.StatusSuccess)
            {
                handle.Deleted = true;
            }
            else
            {
                handle.PendingDeleteOnClose = true;
            }
        }
        catch (Exception)
        {
            handle.PendingDeleteOnClose = true;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void CloseCallback(nint fileSystem, nint fileContext)
    {
        if (fileContext == nint.Zero)
        {
            return;
        }

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is not null && host._openHandles.TryRemove(fileContext, out Plan9OpenHandle? handle))
        {
            try
            {
                host.RunCallbackSync(_ => host.CloseHandleAsync(handle));
            }
            catch (Exception)
            {
                // Unmanaged callback must never throw across native boundary.
            }
            finally
            {
                GCHandle gcHandle = GCHandle.FromIntPtr(fileContext);
                if (gcHandle.IsAllocated)
                {
                    gcHandle.Free();
                }
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int ReadCallback(
        nint fileSystem,
        nint fileContext,
        nint buffer,
        ulong offset,
        uint length,
        uint* bytesTransferred)
    {
        if (bytesTransferred is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *bytesTransferred = 0;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (length == 0)
        {
            return WinFspNative.StatusSuccess;
        }

        if (buffer == nint.Zero)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        int requestedLength = checked((int)length);
        byte[] rented = ArrayPool<byte>.Shared.Rent(requestedLength);
        try
        {
            Plan9ReadResult result = host.RunCallbackSync(
                ct => host.ReadHandleAsync(handle, rented.AsMemory(0, requestedLength), offset, ct));

            if (result.Status == WinFspNative.StatusSuccess && result.BytesRead > 0)
            {
                Marshal.Copy(rented, 0, buffer, checked((int)result.BytesRead));
                *bytesTransferred = result.BytesRead;
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int WriteCallback(
        nint fileSystem,
        nint fileContext,
        nint buffer,
        ulong offset,
        uint length,
        byte writeToEndOfFile,
        byte constrainedIo,
        uint* bytesTransferred,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        if (bytesTransferred is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *bytesTransferred = 0;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (host.ReadOnly)
        {
            return WinFspNative.StatusMediaWriteProtected;
        }

        int writeLength = checked((int)length);
        byte[] rented = writeLength > 0 ? ArrayPool<byte>.Shared.Rent(writeLength) : [];
        try
        {
            if (writeLength > 0)
            {
                if (buffer == nint.Zero)
                {
                    return WinFspNative.StatusInvalidParameter;
                }

                Marshal.Copy(buffer, rented, 0, writeLength);
            }

            Plan9WriteResult result = host.RunCallbackSync(
                ct => host.WriteHandleAsync(
                    handle,
                    rented.AsMemory(0, writeLength),
                    offset,
                    writeToEndOfFile != 0,
                    constrainedIo != 0,
                    ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *bytesTransferred = result.BytesWritten;
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
        finally
        {
            if (rented.Length > 0)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int FlushCallback(nint fileSystem, nint fileContext, WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (fileContext == nint.Zero)
        {
            try
            {
                host.RunCallbackSync(host.FlushAllOpenFilesAsync);
                return WinFspNative.StatusSuccess;
            }
            catch (Exception ex)
            {
                return MapExceptionToNtStatus(ex, host);
            }
        }

        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (handle is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.FlushHandleAsync(handle, ct));

            if (result.Status == WinFspNative.StatusSuccess && fileInfo is not null)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetFileInfoCallback(nint fileSystem, nint fileContext, WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.GetFileInfoAsync(handle, ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int SetBasicInfoCallback(
        nint fileSystem,
        nint fileContext,
        uint fileAttributes,
        ulong creationTime,
        ulong lastAccessTime,
        ulong lastWriteTime,
        ulong changeTime,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.SetBasicInfoAsync(
                    handle,
                    fileAttributes,
                    creationTime,
                    lastAccessTime,
                    lastWriteTime,
                    changeTime,
                    ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int SetFileSizeCallback(
        nint fileSystem,
        nint fileContext,
        ulong newSize,
        byte setAllocationSize,
        WinFspNative.FspFsctlFileInfo* fileInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9FileInfoResult result = host.RunCallbackSync(
                ct => host.SetFileSizeAsync(handle, newSize, setAllocationSize != 0, ct));

            if (result.Status == WinFspNative.StatusSuccess)
            {
                *fileInfo = result.FileInfo.ToNative();
            }

            return result.Status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int CanDeleteCallback(nint fileSystem, nint fileContext, char* fileNamePtr)
    {
        _ = fileNamePtr;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            return host.RunCallbackSync(ct => host.CanDeleteHandleAsync(handle, ct));
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int RenameCallback(
        nint fileSystem,
        nint fileContext,
        char* fileNamePtr,
        char* newFileNamePtr,
        byte replaceIfExists)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null || fileNamePtr is null || newFileNamePtr is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            Plan9OpenHandle? handle = GetOpenHandle(fileContext);
            string oldPath = new(fileNamePtr);
            string newPath = new(newFileNamePtr);

            return host.RunCallbackSync(
                ct => host.RenamePathAsync(handle, oldPath, newPath, replaceIfExists != 0, ct));
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetSecurityCallback(
        nint fileSystem,
        nint fileContext,
        nint securityDescriptor,
        nuint* securityDescriptorSize)
    {
        _ = fileContext;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        try
        {
            byte[] descriptor = GetSecurityDescriptorBytes(host.ReadOnly);
            return CopySecurityDescriptor(
                descriptor,
                securityDescriptor,
                securityDescriptorSize,
                StatusBufferOverflow);
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int SetSecurityCallback(
        nint fileSystem,
        nint fileContext,
        uint securityInformation,
        nint modificationDescriptor)
    {
        _ = fileContext;
        _ = securityInformation;
        _ = modificationDescriptor;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        if (host is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        return host.ReadOnly ? WinFspNative.StatusMediaWriteProtected : WinFspNative.StatusSuccess;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int ReadDirectoryCallback(
        nint fileSystem,
        nint fileContext,
        char* patternPtr,
        char* markerPtr,
        nint buffer,
        uint length,
        uint* bytesTransferred)
    {
        _ = patternPtr;

        if (bytesTransferred is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        *bytesTransferred = 0;

        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || buffer == nint.Zero)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (!handle.IsDirectory)
        {
            return WinFspNative.StatusNotADirectory;
        }

        try
        {
            string? marker = markerPtr is not null ? new string(markerPtr) : null;
            (int status, uint transferred) = host.RunCallbackSync(
                ct => host.ReadDirectoryIntoNativeBufferAsync(handle, marker, buffer, length, ct));
            *bytesTransferred = transferred;
            return status;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int GetDirInfoByNameCallback(
        nint fileSystem,
        nint fileContext,
        char* fileNamePtr,
        WinFspNative.FspFsctlDirInfoHeader* dirInfo)
    {
        Plan9WinFspHost? host = GetHostFromFileSystem(fileSystem);
        Plan9OpenHandle? handle = GetOpenHandle(fileContext);
        if (host is null || handle is null || fileNamePtr is null || dirInfo is null)
        {
            return WinFspNative.StatusInvalidParameter;
        }

        if (!handle.IsDirectory)
        {
            return WinFspNative.StatusNotADirectory;
        }

        try
        {
            string fileName = new(fileNamePtr);
            Plan9DirInfoByNameResult result = host.RunCallbackSync(
                ct => host.GetDirInfoByNameAsync(handle, fileName, ct));

            if (result.Status != WinFspNative.StatusSuccess || string.IsNullOrEmpty(result.Name))
            {
                return result.Status;
            }

            int headerSize = sizeof(WinFspNative.FspFsctlDirInfoHeader);
            int nameBytes = result.Name.Length * sizeof(char);
            int totalSize = headerSize + nameBytes;
            if (result.Name.Length > DefaultMaxComponentLength || totalSize > ushort.MaxValue)
            {
                return WinFspNative.StatusObjectNameInvalid;
            }

            *dirInfo = default;
            dirInfo->Size = (ushort)totalSize;
            dirInfo->FileInfo = result.FileInfo.ToNative();

            char* nameDst = (char*)((byte*)dirInfo + headerSize);
            result.Name.AsSpan().CopyTo(new Span<char>(nameDst, result.Name.Length));
            return WinFspNative.StatusSuccess;
        }
        catch (Exception ex)
        {
            return MapExceptionToNtStatus(ex, host);
        }
    }
}
