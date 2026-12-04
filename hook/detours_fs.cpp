// detours_fs.cpp - files, directories, names of sandboxed handles, NtClose (see detours.h).
#include "detours.h"

using namespace wbd;

// ======================================================================= file system

// A read-only directory open the AppContainer was refused (typically the drive root, which
// cmd's `dir` opens for the volume label): retry against the sandbox mirror directory.
static bool NeedsDeniedFallback(NTSTATUS st, const WbRedirect& r, ACCESS_MASK access, ULONG options, ULONG disp)
{
    const ACCESS_MASK writes = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                               FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    return st == (NTSTATUS)0xC0000022 /*ACCESS_DENIED*/ && WbFsActive() && !r.redirect &&
           (options & FILE_DIRECTORY_FILE) && !(access & writes) && disp == FILE_OPEN;
}

// Soft delete: files inside the sandbox are never really deleted by the program - they are
// hidden behind a deletion marker and their content stays in the session as evidence (droppers
// that delete their payloads after use, ransomware deleting originals, ...). Directories hold
// no content and are deleted for real.
static bool SoftDeleteApplies(bool redirected, HANDLE h)
{
    if (!redirected || !WbFsActive())
        return false;
    BY_HANDLE_FILE_INFORMATION fi;
    return !h || !GetFileInformationByHandle(h, &fi) || !(fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
}

// Logs an open of a file or key and records the handle under the name the program used.
WB_HOOK(NTSTATUS, NtCreateFile, (PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                                 PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
                                 ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength))
{
    WbGuard g;  // held across the call: NtCreateFile does not run APCs
    WbRedirect r;
    r.access = DesiredAccess;
    if (g && WbFsActive())
        WbFsPrepare(ObjectAttributes, DesiredAccess, CreateDisposition, CreateOptions, &r);
    // delete-on-close of a sandbox file becomes a soft delete when the handle is closed
    const bool softDoc = r.redirect && !r.toReal && (CreateOptions & FILE_DELETE_ON_CLOSE) && !(CreateOptions & FILE_DIRECTORY_FILE);
    const ULONG options = softDoc ? (CreateOptions & ~FILE_DELETE_ON_CLOSE) : CreateOptions;
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND
                             : O_NtCreateFile(FileHandle, r.access, r.redirect ? &r.oa : ObjectAttributes, IoStatusBlock,
                                              AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
                                              options, EaBuffer, EaLength);
    WbRedirect fallback;
    const WbRedirect* used = &r;
    if (g && NeedsDeniedFallback(st, r, DesiredAccess, CreateOptions, CreateDisposition) &&
        WbFsDeniedDirectoryFallback(ObjectAttributes, &fallback)) {
        NTSTATUS st2 = O_NtCreateFile(FileHandle, DesiredAccess, &fallback.oa, IoStatusBlock, AllocationSize,
                                      FileAttributes, ShareAccess, CreateDisposition, CreateOptions, EaBuffer, EaLength);
        if (NT_SUCCESS(st2))
            st = st2, used = &fallback;
    }
    if (g) {
        if (used->redirect && !used->toReal && NT_SUCCESS(st) && (CreateOptions & FILE_DELETE_ON_CLOSE) && !softDoc)
            WbFsMarkDeleted(used->virt);
        LogOpen("NtCreateFile", WB_CAT_FILE, st, RET_ADDR, FileHandle, DesiredAccess, ObjectAttributes,
                CreateDisposition, CreateOptions, nullptr, *used,
                (softDoc ? WB_H_DELETE_ON_CLOSE : 0) | (used == &fallback ? WB_H_DENIED_REAL : 0));
    }
    return st;
}

WB_HOOK(NTSTATUS, NtOpenFile, (PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                               PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions))
{
    WbGuard g;
    WbRedirect r;
    r.access = DesiredAccess;
    if (g && WbFsActive())
        WbFsPrepare(ObjectAttributes, DesiredAccess, FILE_OPEN, OpenOptions, &r);
    const bool softDoc = r.redirect && !r.toReal && (OpenOptions & FILE_DELETE_ON_CLOSE) && !(OpenOptions & FILE_DIRECTORY_FILE);
    const ULONG options = softDoc ? (OpenOptions & ~FILE_DELETE_ON_CLOSE) : OpenOptions;
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND
                             : O_NtOpenFile(FileHandle, r.access, r.redirect ? &r.oa : ObjectAttributes, IoStatusBlock,
                                            ShareAccess, options);
    WbRedirect fallback;
    const WbRedirect* used = &r;
    if (g && NeedsDeniedFallback(st, r, DesiredAccess, OpenOptions, FILE_OPEN) &&
        WbFsDeniedDirectoryFallback(ObjectAttributes, &fallback)) {
        NTSTATUS st2 = O_NtOpenFile(FileHandle, DesiredAccess, &fallback.oa, IoStatusBlock, ShareAccess, OpenOptions);
        if (NT_SUCCESS(st2))
            st = st2, used = &fallback;
    }
    if (g) {
        if (used->redirect && !used->toReal && NT_SUCCESS(st) && (OpenOptions & FILE_DELETE_ON_CLOSE) && !softDoc)
            WbFsMarkDeleted(used->virt);
        LogOpen("NtOpenFile", WB_CAT_FILE, st, RET_ADDR, FileHandle, DesiredAccess, ObjectAttributes, ~0u,
                OpenOptions, nullptr, *used,
                (softDoc ? WB_H_DELETE_ON_CLOSE : 0) | (used == &fallback ? WB_H_DENIED_REAL : 0));
    }
    return st;
}

static NTSTATUS QueryAttributes(const char* api, NTSTATUS(NTAPI* original)(POBJECT_ATTRIBUTES, PVOID),
                                POBJECT_ATTRIBUTES oa, PVOID info, void* ret, bool full)
{
    WbGuard g;
    WbRedirect r;
    if (g && WbFsActive())
        WbFsPrepare(oa, 0, FILE_OPEN, 0, &r);
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND : original(r.redirect ? &r.oa : oa, info);
    if (g) {
        wchar_t path[600];
        if (r.redirect || r.notFound)
            wcsncpy_s(path, r.virt, _TRUNCATE);
        else
            WbFormatObjectPath(oa, path, _countof(path));
        // Inside a folder the container may not read (C:\, other profiles, ...): answer with the
        // real entry's metadata from the controller, as a normal account would see it.
        WbDirEntry real{};
        if (st == (NTSTATUS)0xC0000022 && WbFsActive() && !r.redirect && wcsncmp(path, L"\\??\\", 4) == 0 && path[5] == L':' &&
            WbFsRealEntry(path, &real)) {
            BYTE out[56] = {};
            *(int64_t*)(out + 0) = real.creation;
            *(int64_t*)(out + 8) = real.access;
            *(int64_t*)(out + 16) = real.write;
            *(int64_t*)(out + 24) = real.change;
            if (full) {  // FILE_NETWORK_OPEN_INFORMATION
                *(int64_t*)(out + 32) = real.allocation;
                *(int64_t*)(out + 40) = real.size;
                *(ULONG*)(out + 48) = real.attributes;
            } else {     // FILE_BASIC_INFORMATION
                *(ULONG*)(out + 32) = real.attributes;
            }
            if (WbSafeCopy(info, out, full ? 56 : 40))
                st = WB_STATUS_SUCCESS;
        }
        WbEv ev;
        ev.Begin(api, WB_CAT_FILE, st, ret);
        ev.AddStr(path);
        if (LooksLikeVmCheck(path))
            ev.Flag(WB_F_SUSPICIOUS, L"vm-artifact", "T1497.001");
        if (const wchar_t* tag = RedirectTag(r, 0))
            ev.Flag(WB_F_MODIFIED, tag);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtQueryAttributesFile, (POBJECT_ATTRIBUTES ObjectAttributes, PVOID FileInformation))
{
    return QueryAttributes("NtQueryAttributesFile", O_NtQueryAttributesFile, ObjectAttributes, FileInformation, RET_ADDR, false);
}

WB_HOOK(NTSTATUS, NtQueryFullAttributesFile, (POBJECT_ATTRIBUTES ObjectAttributes, PVOID FileInformation))
{
    return QueryAttributes("NtQueryFullAttributesFile", O_NtQueryFullAttributesFile, ObjectAttributes, FileInformation, RET_ADDR, true);
}

WB_HOOK(NTSTATUS, NtReadFile, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                               PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key))
{
    NTSTATUS st = O_NtReadFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key);
    if (!(g_cfg.flags & WB_CFG_LOG_READS))
        return st;
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtReadFile", WB_CAT_FILE, st, RET_ADDR);
        AddFileName(ev, FileHandle);
        ev.Add(L" len=%lu", Length);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtWriteFile, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key))
{
    NTSTATUS st = O_NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key);
    WbGuard g;
    if (g) {
        WbEv ev;
        ev.Begin("NtWriteFile", WB_CAT_FILE, st, RET_ADDR);
        uint32_t hflags = 0;
        wchar_t name[400];
        if (WbHandleGet(FileHandle, name, _countof(name), &hflags))
            ev.AddStr(name);
        else
            AddFileName(ev, FileHandle);
        ev.Add(L" len=%lu data=", Length);
        ev.AddHex(Buffer, Length, 16);
        // Shannon entropy of what is written: encrypted / compressed data is close to 8 bits per
        // byte - the controller counts such writes per process (ransomware)
        if (Length >= 512) {
            BYTE sample[4096];
            const ULONG n = Length < sizeof(sample) ? Length : (ULONG)sizeof(sample);
            if (WbSafeCopy(sample, Buffer, n)) {
                ULONG hist[256] = {};
                for (ULONG i = 0; i < n; ++i)
                    ++hist[sample[i]];
                double h = 0;
                for (ULONG c : hist)
                    if (c) {
                        const double p = (double)c / n;
                        h -= p * log2(p);
                    }
                ev.Add(L" entropy=%.2f", h);
            }
        }
        USHORT magic = 0;
        if (Length >= 2 && WbSafeRead((const USHORT*)Buffer, magic) && magic == IMAGE_DOS_SIGNATURE)
            ev.Flag(WB_F_SUSPICIOUS, L"PE file written", "T1105");
        if (hflags & WB_H_REDIRECTED)
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
        if (hflags & WB_H_IMAGE_SECTION)
            ev.Flag(WB_F_SUSPICIOUS, L"file changed after an image section was created from it (process herpaderping?)", "T1055");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtDeleteFile, (POBJECT_ATTRIBUTES ObjectAttributes))
{
    WbGuard g;
    WbRedirect r;
    if (g && WbFsActive())
        WbFsPrepare(ObjectAttributes, DELETE, FILE_OPEN, 0, &r);
    const bool soft = g && r.redirect && !r.toReal && SoftDeleteApplies(true, nullptr) &&
                      !(GetFileAttributesW(r.target) != INVALID_FILE_ATTRIBUTES &&
                        (GetFileAttributesW(r.target) & FILE_ATTRIBUTE_DIRECTORY));
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND
                  : soft     ? WB_STATUS_SUCCESS
                             : O_NtDeleteFile(r.redirect ? &r.oa : ObjectAttributes);
    if (g) {
        if (r.redirect && !r.toReal && NT_SUCCESS(st))
            WbFsMarkDeleted(r.virt);
        wchar_t path[600];
        if (r.redirect || r.notFound)
            wcsncpy_s(path, r.virt, _TRUNCATE);
        else
            WbFormatObjectPath(ObjectAttributes, path, _countof(path));
        WbEv ev;
        ev.Begin("NtDeleteFile", WB_CAT_FILE, st, RET_ADDR);
        ev.AddStr(path);
        if (const wchar_t* tag = RedirectTag(r, 0))
            ev.Flag(WB_F_MODIFIED, tag);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtSetInformationFile, (HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
                                         ULONG Length, ULONG FileInformationClass))
{
    const ULONG c = FileInformationClass;
    const bool rename = c == WB_FileRenameInformation || c == WB_FileRenameInformationEx;
    const bool dispo = c == WB_FileDispositionInformation || c == WB_FileDispositionInformationEx;
    if (!rename && !dispo && c != WB_FileBasicInformation)
        return O_NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length, c);

    WbGuard g;
    if (!g)
        return O_NtSetInformationFile(FileHandle, IoStatusBlock, FileInformation, Length, c);

    wchar_t source[600] = L"";
    uint32_t hflags = 0;
    if (!WbHandleGet(FileHandle, source, _countof(source), &hflags))
        WbResolveHandle(FileHandle, source, _countof(source));
    const bool redirected = (hflags & WB_H_REDIRECTED) != 0;
    const BYTE* info = (const BYTE*)FileInformation;

    // ---- rename: rewrite the destination into the sandbox
    wchar_t targetVirt[600] = L"";
    PVOID useInfo = FileInformation;
    ULONG useLen = Length;
    alignas(8) BYTE rewritten[2048];
    if (rename && Length >= offsetof(WB_FILE_RENAME_INFORMATION, FileName)) {
        WB_FILE_RENAME_INFORMATION hdr{};
        WbSafeCopy(&hdr, info, offsetof(WB_FILE_RENAME_INFORMATION, FileName));
        wchar_t name[500];
        WbSafeCopyWide((const wchar_t*)(info + offsetof(WB_FILE_RENAME_INFORMATION, FileName)),
                       hdr.FileNameLength / sizeof(wchar_t), name, _countof(name));
        if (hdr.RootDirectory) {
            wchar_t root[400];
            if (!WbHandleGet(hdr.RootDirectory, root, _countof(root)))
                WbResolveHandle(hdr.RootDirectory, root, _countof(root));
            _snwprintf_s(targetVirt, _TRUNCATE, L"%ls\\%ls", root, name);
        } else {
            wcsncpy_s(targetVirt, name, _TRUNCATE);
        }
        wchar_t sb[700];
        if (redirected && WbFsTranslate(targetVirt, sb, _countof(sb))) {
            const size_t bytes = wcslen(sb) * sizeof(wchar_t);
            const size_t total = offsetof(WB_FILE_RENAME_INFORMATION, FileName) + bytes;
            if (total <= sizeof(rewritten)) {
                auto* ri = (WB_FILE_RENAME_INFORMATION*)rewritten;
                ri->Flags = hdr.Flags;
                ri->RootDirectory = nullptr;
                ri->FileNameLength = (ULONG)bytes;
                memcpy(ri->FileName, sb, bytes);
                useInfo = rewritten;
                useLen = (ULONG)total;
                // make sure the destination directory exists in the sandbox
                wchar_t dir[700];
                wcsncpy_s(dir, sb, _TRUNCATE);
                if (wchar_t* slash = wcsrchr(dir, L'\\')) {
                    *slash = 0;
                    wchar_t w[720];
                    _snwprintf_s(w, _TRUNCATE, L"\\\\?\\%ls", dir + 4);
                    for (wchar_t* p = w + 7; *p; ++p)
                        if (*p == L'\\') { *p = 0; CreateDirectoryW(w, nullptr); *p = L'\\'; }
                    CreateDirectoryW(w, nullptr);
                }
            }
        }
    }

    // soft delete of a sandbox file: report success, keep the content, hide it with a marker
    bool softDelete = false;
    if (dispo) {
        BOOLEAN del = FALSE;
        ULONG dflags = 0;
        if (c == WB_FileDispositionInformation)
            WbSafeRead((const BOOLEAN*)info, del);
        else if (WbSafeRead((const ULONG*)info, dflags))
            del = (dflags & 1) != 0;
        softDelete = del && SoftDeleteApplies(redirected, FileHandle);
    }
    NTSTATUS st;
    if (softDelete) {
        st = WB_STATUS_SUCCESS;
        IO_STATUS_BLOCK iosb{};
        WbSafeCopy(IoStatusBlock, &iosb, sizeof(iosb));
    } else {
        st = O_NtSetInformationFile(FileHandle, IoStatusBlock, useInfo, useLen, c);
    }

    WbEv ev;
    if (rename) {
        if (NT_SUCCESS(st) && redirected) {
            WbFsMarkDeleted(source);
            WbFsUnmarkDeleted(targetVirt);
            WbHandleSet(FileHandle, targetVirt, WB_H_REDIRECTED);
        }
        ev.Begin("NtSetInformationFile.Rename", WB_CAT_FILE, st, RET_ADDR);
        ev.Add(L"%ls -> %ls", source, targetVirt);
    } else if (c == WB_FileBasicInformation) {
        LARGE_INTEGER created{}, written{};
        WbSafeRead((const LARGE_INTEGER*)(info + 0), created);
        WbSafeRead((const LARGE_INTEGER*)(info + 16), written);
        auto set = [](LONGLONG v) { return v != 0 && v != -1; };
        if (!set(created.QuadPart) && !set(written.QuadPart))
            return st;  // attribute-only changes are noise
        ev.Begin("NtSetInformationFile.Basic", WB_CAT_FILE, st, RET_ADDR);
        ev.AddStr(source);
        ev.Flag(WB_F_SUSPICIOUS, L"timestamps changed", "T1070.006");
    } else {
        BOOLEAN del = FALSE;
        ULONG flags = 0;
        if (c == WB_FileDispositionInformation)
            WbSafeRead((const BOOLEAN*)info, del);
        else if (WbSafeRead((const ULONG*)info, flags))
            del = (flags & 1) != 0;
        if (!del)
            return st;
        if (NT_SUCCESS(st) && redirected)
            WbFsMarkDeleted(source);
        if (softDelete)  // remembered for the ghosting check in NtCreateSection
            WbHandleSet(FileHandle, source, hflags | WB_H_SOFT_DELETED);
        ev.Begin("NtSetInformationFile.Delete", WB_CAT_FILE, st, RET_ADDR);
        ev.AddStr(source);
        if (softDelete)
            ev.Add(L" [content preserved]");
        if (WbContainsI(source, g_selfImage))
            ev.Flag(WB_F_SUSPICIOUS, L"deletes its own executable", "T1070.004");
    }
    if (redirected)
        ev.Flag(WB_F_MODIFIED, L"sandboxed");
    ev.Send();
    return st;
}


// ======================================================================= names of sandboxed handles
//
// A handle opened through the copy-on-write file system refers to a file in the session
// folder. Programs that ask a handle for its name (GetFinalPathNameByHandle, GetModuleFileName
// of a mapped image, ...) are told the path they opened, not the sandbox path.

// Volume size (GetDiskFreeSpaceEx): at least the hardware profile's disk size.
WB_HOOK(NTSTATUS, NtQueryVolumeInformationFile, (HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FsInformation,
                                                 ULONG Length, ULONG FsInformationClass))
{
    NTSTATUS st = O_NtQueryVolumeInformationFile(FileHandle, IoStatusBlock, FsInformation, Length, FsInformationClass);
    if (NT_SUCCESS(st))
        WbHwFixVolumeSize(FsInformationClass, FsInformation, Length), WbIdFixVolume(FsInformationClass, FsInformation, Length);
    return st;
}

WB_HOOK(NTSTATUS, NtQueryInformationFile, (HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation,
                                           ULONG Length, ULONG FileInformationClass))
{
    NTSTATUS st = O_NtQueryInformationFile(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass);
    const ULONG c = FileInformationClass;
    if (!NT_SUCCESS(st) || (c != 9 /*Name*/ && c != 48 /*NormalizedName*/ && c != 18 /*All*/))
        return st;
    WbGuard g;
    wchar_t virt[600];
    uint32_t hflags = 0;
    if (!g || !WbHandleGet(FileHandle, virt, _countof(virt), &hflags) || !(hflags & WB_H_REDIRECTED))
        return st;
    // FILE_NAME_INFORMATION { ULONG FileNameLength; WCHAR FileName[]; } - path without the volume
    const wchar_t* rel = virt;
    if (wcsncmp(rel, L"\\??\\", 4) == 0 && rel[5] == L':')
        rel += 6;
    const ULONG offset = c == 18 ? 96 : 0;  // FILE_ALL_INFORMATION: NameInformation is the last member
    const ULONG bytes = (ULONG)(wcslen(rel) * sizeof(wchar_t));
    if (Length < offset + 4 + bytes)
        return st;
    BYTE* p = (BYTE*)FileInformation + offset;
    const ULONG_PTR info = offset + 4 + bytes;
    if (WbSafeCopy(p, &bytes, 4) && WbSafeCopy(p + 4, rel, bytes))
        WbSafeCopy(&IoStatusBlock->Information, &info, sizeof(info));
    return st;
}

WB_HOOK(NTSTATUS, NtQueryObject, (HANDLE Handle, ULONG ObjectInformationClass, PVOID ObjectInformation, ULONG Length,
                                  PULONG ReturnLength))
{
    NTSTATUS st = O_NtQueryObject(Handle, ObjectInformationClass, ObjectInformation, Length, ReturnLength);
    if (!NT_SUCCESS(st) || ObjectInformationClass != 1 /*ObjectNameInformation*/ || !ObjectInformation)
        return st;
    WbGuard g;
    wchar_t virt[600], device[700], sandbox[700];
    uint32_t hflags = 0;
    if (!g || !WbHandleGet(Handle, virt, _countof(virt), &hflags) || !(hflags & WB_H_REDIRECTED) ||
        !WbFsTranslate(virt, sandbox, _countof(sandbox)) || wcsncmp(virt, L"\\??\\", 4) != 0 || virt[5] != L':')
        return st;
    // The real name is "<volume device><sandbox path without drive>". When the program's drive
    // is the session's drive, the volume device is simply the prefix in front of that path - no
    // volume table needed (QueryDosDevice may be restricted inside an AppContainer).
    {
        wchar_t real[700];
        if (!WbSafeCopyUS((PCUNICODE_STRING)ObjectInformation, real, _countof(real)))
            return st;
        const wchar_t* sbRel = sandbox + 6;  // "\??\C:" stripped
        const size_t realLen = wcslen(real), relLen = wcslen(sbRel);
        if (towupper(virt[4]) == towupper(sandbox[4]) && realLen > relLen && _wcsicmp(real + realLen - relLen, sbRel) == 0) {
            const size_t prefix = realLen - relLen;
            _snwprintf_s(device, _TRUNCATE, L"%.*ls%ls", (int)prefix, real, virt + 6);
        } else if (!WbFsVirtualDevicePath(virt, device, _countof(device))) {
            return st;
        }
    }
    const size_t bytes = wcslen(device) * sizeof(wchar_t);
    if (Length < sizeof(UNICODE_STRING) + bytes + sizeof(wchar_t))
        return st;
    auto* buf = (wchar_t*)((BYTE*)ObjectInformation + sizeof(UNICODE_STRING));
    UNICODE_STRING us{(USHORT)bytes, (USHORT)(bytes + sizeof(wchar_t)), buf};
    const ULONG total = (ULONG)(sizeof(UNICODE_STRING) + bytes + sizeof(wchar_t));
    if (WbSafeCopy(buf, device, bytes + sizeof(wchar_t)) && WbSafeCopy(ObjectInformation, &us, sizeof(us)) && ReturnLength)
        WbSafeCopy(ReturnLength, &total, sizeof(total));
    return st;
}

// ======================================================================= handle bookkeeping

WB_HOOK(NTSTATUS, NtQueryDirectoryFile, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                         PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
                                         ULONG FileInformationClass, BOOLEAN ReturnSingleEntry, PUNICODE_STRING FileName,
                                         BOOLEAN RestartScan))
{
    if (!ApcRoutine) {  // APC completion cannot be emulated: those calls go to the system
        WbGuard g;
        NTSTATUS st;
        if (g && WbFsQueryDirectory(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass,
                                    ReturnSingleEntry != 0, FileName, RestartScan != 0, &st)) {
            if (Event)
                SetEvent(Event);
            return st;
        }
    }
    return O_NtQueryDirectoryFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, FileInformation, Length,
                                  FileInformationClass, ReturnSingleEntry, FileName, RestartScan);
}

WB_HOOK(NTSTATUS, NtQueryDirectoryFileEx, (HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                           PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
                                           ULONG FileInformationClass, ULONG QueryFlags, PUNICODE_STRING FileName))
{
    if (!ApcRoutine && !(QueryFlags & WB_SL_INDEX_SPECIFIED)) {
        WbGuard g;
        NTSTATUS st;
        if (g && WbFsQueryDirectory(FileHandle, IoStatusBlock, FileInformation, Length, FileInformationClass,
                                    (QueryFlags & WB_SL_RETURN_SINGLE_ENTRY) != 0, FileName,
                                    (QueryFlags & WB_SL_RESTART_SCAN) != 0, &st)) {
            if (Event)
                SetEvent(Event);
            return st;
        }
    }
    return O_NtQueryDirectoryFileEx(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, FileInformation, Length,
                                    FileInformationClass, QueryFlags, FileName);
}

WB_HOOK(NTSTATUS, NtClose, (HANDLE Handle))
{
    wchar_t softDelete[600];
    softDelete[0] = 0;
    {
        // Only the program's own closes: the merge engine closes its handles under its lock.
        WbGuard g;
        if (g) {
            WbFsDirectoryClosed(Handle);
            uint32_t hflags = 0;
            if (WbHandleGet(Handle, softDelete, _countof(softDelete), &hflags) && !(hflags & WB_H_DELETE_ON_CLOSE))
                softDelete[0] = 0;
        }
    }
    WbHandleDel(Handle);  // before closing: afterwards the value may be reused by another thread
    const NTSTATUS st = O_NtClose(Handle);
    if (softDelete[0]) {
        WbGuard g;
        if (g) {
            WbFsMarkDeleted(softDelete);
            WbEv ev;
            ev.Begin("NtClose.DeleteOnClose", WB_CAT_FILE, st, RET_ADDR);
            ev.AddStr(softDelete);
            ev.Add(L" [content preserved]");
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
            ev.Send();
        }
    }
    return st;
}


// ======================================================================= installation table

const WbDetourDef g_fsDetours[] = {
    WB_DEF(NtCreateFile),
    WB_DEF(NtOpenFile),
    WB_DEF(NtQueryAttributesFile),
    WB_DEF(NtQueryFullAttributesFile),
    WB_DEF(NtReadFile),
    WB_DEF(NtWriteFile),
    WB_DEF(NtDeleteFile),
    WB_DEF(NtSetInformationFile),
    WB_DEF(NtQueryVolumeInformationFile),
    WB_DEF(NtQueryInformationFile),
    WB_DEF(NtQueryObject),
    WB_DEF(NtQueryDirectoryFile),
    WB_DEF(NtQueryDirectoryFileEx),
    WB_DEF(NtClose),
};
const size_t g_fsDetourCount = _countof(g_fsDetours);
