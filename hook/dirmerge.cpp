// dirmerge.cpp - merged directory listings for the copy-on-write file system.
//
// A program that lists a real directory must also see what it created inside the sandbox and
// must not see what it deleted. For such directories we enumerate the real directory, the
// sandbox mirror and the deletion markers ourselves (with our own handles, in the information
// class the program asked for), merge the records and serve them from a per-handle cursor.
// The program's own handle is never queried, so its native cursor stays untouched.
#include "sensor.h"
#include <wchar.h>

namespace {

// Layout of the directory information classes we can merge: where the name lives.
struct ClassLayout {
    ULONG cls;
    ULONG nameLengthOffset;
    ULONG nameOffset;
};
const ClassLayout kLayouts[] = {
    {1, 60, 64},    // FileDirectoryInformation
    {2, 60, 68},    // FileFullDirectoryInformation
    {3, 60, 94},    // FileBothDirectoryInformation
    {12, 8, 12},    // FileNamesInformation
    {37, 60, 104},  // FileIdBothDirectoryInformation
    {38, 60, 80},   // FileIdFullDirectoryInformation
};

const ClassLayout* LayoutFor(ULONG cls)
{
    for (const ClassLayout& l : kLayouts)
        if (l.cls == cls)
            return &l;
    return nullptr;
}

constexpr size_t kRecordBytes = 8 * 1024 * 1024;   // reserved per merged listing
constexpr ULONG  kMaxRecords = 64 * 1024;
constexpr int    kMaxStates = 32;

struct Listing {
    HANDLE  handle = nullptr;   // the program's directory handle
    bool    decided = false;    // merge decision made for this handle
    bool    merge = false;
    ULONG   cls = 0;
    BYTE*   records = nullptr;  // packed records, each 8-byte aligned
    size_t  used = 0;
    ULONG*  offsets = nullptr;  // start of each record in `records`
    ULONG   count = 0;
    ULONG   cursor = 0;
    wchar_t virt[600];
    wchar_t sandbox[700];
    wchar_t deleted[700];
};

Listing g_lists[kMaxStates];
SRWLOCK g_lock = SRWLOCK_INIT;

inline ULONG Align8(ULONG v) { return (v + 7) & ~7u; }

void FreeListing(Listing& l)
{
    if (l.records)
        VirtualFree(l.records, 0, MEM_RELEASE);
    if (l.offsets)
        VirtualFree(l.offsets, 0, MEM_RELEASE);
    l = Listing{};
}

HANDLE OpenDir(const wchar_t* ntPath)
{
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, ntPath);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
    IO_STATUS_BLOCK iosb;
    HANDLE h = nullptr;
    NTSTATUS st = NtOpenFile(&h, FILE_LIST_DIRECTORY | SYNCHRONIZE, &oa, &iosb,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT);
    return NT_SUCCESS(st) ? h : nullptr;
}

bool Exists(const wchar_t* ntPath)
{
    HANDLE h = OpenDir(ntPath);
    if (h)
        NtClose(h);
    return h != nullptr;
}

// Visits every record of a directory in the given class. fn(record, name, nameChars).
template <class Fn>
void Enumerate(HANDLE dir, ULONG cls, const ClassLayout& lay, PUNICODE_STRING pattern, Fn fn)
{
    const ULONG cap = 64 * 1024;
    auto* buf = (BYTE*)VirtualAlloc(nullptr, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf)
        return;
    bool first = true;
    for (;;) {
        IO_STATUS_BLOCK iosb{};
        NTSTATUS st = NtQueryDirectoryFile(dir, nullptr, nullptr, nullptr, &iosb, buf, cap, cls, FALSE,
                                           first ? pattern : nullptr, first);
        first = false;
        if (!NT_SUCCESS(st))
            break;
        for (BYTE* p = buf;;) {
            const ULONG next = *(ULONG*)p;
            const ULONG nameBytes = *(ULONG*)(p + lay.nameLengthOffset);
            fn(p, (const wchar_t*)(p + lay.nameOffset), nameBytes / sizeof(wchar_t),
               next ? next : lay.nameOffset + nameBytes);
            if (!next)
                break;
            p += next;
        }
    }
    VirtualFree(buf, 0, MEM_RELEASE);
}

bool NameEq(const wchar_t* a, size_t an, const wchar_t* b, size_t bn)
{
    return an == bn && _wcsnicmp(a, b, an) == 0;
}

const wchar_t* RecordName(const Listing& l, ULONG i, size_t* chars)
{
    const ClassLayout* lay = LayoutFor(l.cls);
    const BYTE* r = l.records + l.offsets[i];
    *chars = *(const ULONG*)(r + lay->nameLengthOffset) / sizeof(wchar_t);
    return (const wchar_t*)(r + lay->nameOffset);
}

bool Append(Listing& l, const BYTE* record, ULONG size)
{
    const ULONG aligned = Align8(size);
    if (l.count >= kMaxRecords || l.used + aligned > kRecordBytes)
        return false;
    memcpy(l.records + l.used, record, size);
    *(ULONG*)(l.records + l.used) = 0;  // NextEntryOffset is rewritten when serving
    l.offsets[l.count++] = (ULONG)l.used;
    l.used += aligned;
    return true;
}

// (Re)builds the merged record list for the given class and pattern.
bool Build(Listing& l, ULONG cls, PUNICODE_STRING pattern)
{
    const ClassLayout* lay = LayoutFor(cls);
    if (!lay)
        return false;
    if (!l.records) {
        l.records = (BYTE*)VirtualAlloc(nullptr, kRecordBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        l.offsets = (ULONG*)VirtualAlloc(nullptr, kMaxRecords * sizeof(ULONG), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!l.records || !l.offsets)
            return false;
    }
    l.cls = cls;
    l.used = 0;
    l.count = 0;
    l.cursor = 0;

    HANDLE real = OpenDir(l.virt);      // may not exist: directory created inside the sandbox
    HANDLE sand = OpenDir(l.sandbox);
    HANDLE del = OpenDir(l.deleted);
    if (!real && !sand) {
        if (del) NtClose(del);
        return false;
    }

    // Sandbox records go into the tail of the buffer first, so real records can be replaced.
    Listing sandboxOnly{};
    sandboxOnly.cls = cls;
    sandboxOnly.records = (BYTE*)VirtualAlloc(nullptr, kRecordBytes / 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    sandboxOnly.offsets = (ULONG*)VirtualAlloc(nullptr, kMaxRecords * sizeof(ULONG), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    bool ok = sandboxOnly.records && sandboxOnly.offsets;
    if (ok && sand)
        Enumerate(sand, cls, *lay, pattern, [&](const BYTE* rec, const wchar_t*, size_t, ULONG size) {
            if (sandboxOnly.count < kMaxRecords && sandboxOnly.used + Align8(size) <= kRecordBytes / 2)
                Append(sandboxOnly, rec, size);
        });
    // a directory that only exists in the sandbox still needs "." and ".." first
    const bool sandboxOnlyDir = !real;

    // deletion markers (names only)
    wchar_t* deletedNames = nullptr;
    size_t deletedUsed = 0;
    const size_t deletedCap = 256 * 1024;  // wchar_t
    if (ok && del) {
        deletedNames = (wchar_t*)VirtualAlloc(nullptr, deletedCap * sizeof(wchar_t), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        const ClassLayout* dirInfo = LayoutFor(1);  // FileDirectoryInformation: has FileAttributes (+56)
        if (deletedNames)
            Enumerate(del, 1, *dirInfo, nullptr, [&](const BYTE* rec, const wchar_t* n, size_t chars, ULONG) {
                // markers are files; directories here only hold markers for deeper paths
                if (*(const ULONG*)(rec + 56) & FILE_ATTRIBUTE_DIRECTORY)
                    return;
                if (deletedUsed + chars + 1 < deletedCap) {
                    wmemcpy(deletedNames + deletedUsed, n, chars);
                    deletedUsed += chars;
                    deletedNames[deletedUsed++] = 0;
                }
            });
    }
    auto isDeleted = [&](const wchar_t* n, size_t chars) {
        for (size_t i = 0; i < deletedUsed;) {
            size_t len = wcslen(deletedNames + i);
            if (NameEq(deletedNames + i, len, n, chars))
                return true;
            i += len + 1;
        }
        return false;
    };
    auto findSandbox = [&](const wchar_t* n, size_t chars) -> int {
        for (ULONG i = 0; i < sandboxOnly.count; ++i) {
            size_t sn;
            const wchar_t* s = RecordName(sandboxOnly, i, &sn);
            if (NameEq(s, sn, n, chars))
                return (int)i;
        }
        return -1;
    };

    // Real entries in their natural order; a sandbox copy replaces its real twin.
    bool* taken = ok ? (bool*)VirtualAlloc(nullptr, kMaxRecords, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) : nullptr;
    if (ok && taken && sandboxOnlyDir) {
        // sandbox-only directory: its own "." / ".." first, then the rest minus soft-deleted entries
        for (int pass = 0; pass < 2; ++pass)
            for (ULONG i = 0; i < sandboxOnly.count; ++i) {
                size_t sn;
                const wchar_t* n = RecordName(sandboxOnly, i, &sn);
                const bool dot = (sn == 1 && n[0] == L'.') || (sn == 2 && n[0] == L'.' && n[1] == L'.');
                if (dot != (pass == 0) || (!dot && isDeleted(n, sn)))
                    continue;
                taken[i] = true;
                Append(l, sandboxOnly.records + sandboxOnly.offsets[i], lay->nameOffset + (ULONG)(sn * sizeof(wchar_t)));
            }
    } else if (ok && taken) {
        Enumerate(real, cls, *lay, pattern, [&](const BYTE* rec, const wchar_t* n, size_t chars, ULONG size) {
            const bool dot = (chars == 1 && n[0] == L'.') || (chars == 2 && n[0] == L'.' && n[1] == L'.');
            if (!dot && isDeleted(n, chars))
                return;
            int s = dot ? -1 : findSandbox(n, chars);
            if (s >= 0) {
                taken[s] = true;
                const BYTE* srec = sandboxOnly.records + sandboxOnly.offsets[s];
                size_t sn;
                RecordName(sandboxOnly, (ULONG)s, &sn);
                Append(l, srec, lay->nameOffset + (ULONG)(sn * sizeof(wchar_t)));
            } else {
                Append(l, rec, size);
            }
        });
        // Then everything that exists only in the sandbox (and was not deleted there).
        for (ULONG i = 0; i < sandboxOnly.count; ++i) {
            size_t sn;
            const wchar_t* n = RecordName(sandboxOnly, i, &sn);
            const bool dot = (sn == 1 && n[0] == L'.') || (sn == 2 && n[0] == L'.' && n[1] == L'.');
            if (!taken[i] && !dot && !isDeleted(n, sn))
                Append(l, sandboxOnly.records + sandboxOnly.offsets[i], lay->nameOffset + (ULONG)(sn * sizeof(wchar_t)));
        }
    }

    if (taken) VirtualFree(taken, 0, MEM_RELEASE);
    if (deletedNames) VirtualFree(deletedNames, 0, MEM_RELEASE);
    if (sandboxOnly.records) VirtualFree(sandboxOnly.records, 0, MEM_RELEASE);
    if (sandboxOnly.offsets) VirtualFree(sandboxOnly.offsets, 0, MEM_RELEASE);
    if (real) NtClose(real);
    if (sand) NtClose(sand);
    if (del) NtClose(del);
    return ok && taken;
}

Listing* Find(HANDLE h, bool create)
{
    for (Listing& l : g_lists)
        if (l.handle == h)
            return &l;
    if (!create)
        return nullptr;
    for (Listing& l : g_lists)
        if (!l.handle) {
            l.handle = h;
            return &l;
        }
    return nullptr;
}

}  // namespace

bool WbFsQueryDirectory(HANDLE dir, PIO_STATUS_BLOCK iosb, PVOID info, ULONG length, ULONG infoClass,
                        bool single, PUNICODE_STRING pattern, bool restart, NTSTATUS* status)
{
    if (!WbFsActive() || !LayoutFor(infoClass))
        return false;

    AcquireSRWLockExclusive(&g_lock);
    if (!Find(dir, false)) {
        // Only synchronous handles can be answered from here: an asynchronous handle may be
        // bound to an I/O completion port that expects a completion packet we cannot post.
        IO_STATUS_BLOCK io{};
        ULONG mode = 0;
        typedef NTSTATUS(NTAPI * Nqif_t)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
        static Nqif_t nqif = (Nqif_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationFile");
        if (!nqif || !NT_SUCCESS(nqif(dir, &io, &mode, sizeof(mode), 16 /*FileModeInformation*/)) ||
            !(mode & (FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT))) {
            ReleaseSRWLockExclusive(&g_lock);
            return false;
        }
    }
    Listing* l = Find(dir, true);
    if (!l) {
        ReleaseSRWLockExclusive(&g_lock);
        return false;
    }
    if (!l->decided) {
        l->decided = true;
        l->merge = false;
        uint32_t flags = 0;
        // l->virt is the path the program asked for (for redirected handles too: the table
        // records the virtual name), so real, sandbox and deletion views can all be derived
        if ((WbHandleGet(dir, l->virt, _countof(l->virt), &flags) || WbResolveHandle(dir, l->virt, _countof(l->virt))) &&
            WbFsTranslate(l->virt, l->sandbox, _countof(l->sandbox))) {
            // deletion markers live in the parallel tree <session>\deleted\...
            wcsncpy_s(l->deleted, l->sandbox, _TRUNCATE);
            if (wchar_t* fs = wcsstr(l->deleted, L"\\fs\\")) {
                wchar_t tail[700];
                wcsncpy_s(tail, fs + 3, _TRUNCATE);
                *fs = 0;
                wcsncat_s(l->deleted, L"\\deleted", _TRUNCATE);
                wcsncat_s(l->deleted, tail, _TRUNCATE);
            }
            l->merge = Exists(l->sandbox) || Exists(l->deleted);
        }
        if (l->merge && !Build(*l, infoClass, pattern))
            l->merge = false;
        if (!l->merge) {
            FreeListing(*l);  // plain directory: give the slot back, the system answers
            ReleaseSRWLockExclusive(&g_lock);
            return false;
        }
    } else if (l->merge && (restart || infoClass != l->cls)) {
        if (!Build(*l, infoClass, pattern))
            l->merge = false;
    }
    if (!l->merge) {
        ReleaseSRWLockExclusive(&g_lock);
        return false;
    }

    // Serve records from the cursor.
    BYTE* out = (BYTE*)info;
    ULONG written = 0;
    BYTE* prev = nullptr;
    NTSTATUS st = WB_STATUS_SUCCESS;
    const ClassLayout* lay = LayoutFor(l->cls);
    while (l->cursor < l->count) {
        size_t chars;
        RecordName(*l, l->cursor, &chars);
        const ULONG size = lay->nameOffset + (ULONG)(chars * sizeof(wchar_t));
        const ULONG start = Align8(written);
        if (start + size > length) {
            if (!prev)
                st = WB_STATUS_BUFFER_TOO_SMALL;
            break;
        }
        if (!WbSafeCopy(out + start, l->records + l->offsets[l->cursor], size)) {
            st = (NTSTATUS)0xC0000005;  // STATUS_ACCESS_VIOLATION
            break;
        }
        *(ULONG*)(out + start) = 0;
        if (prev)
            *(ULONG*)prev = (ULONG)(out + start - prev);
        prev = out + start;
        written = start + size;
        ++l->cursor;
        if (single)
            break;
    }
    if (!prev && st == WB_STATUS_SUCCESS)
        st = l->count == 0 ? WB_STATUS_NO_SUCH_FILE : WB_STATUS_NO_MORE_FILES;
    ReleaseSRWLockExclusive(&g_lock);

    IO_STATUS_BLOCK result{};
    result.Status = st;
    result.Information = prev ? written : 0;
    WbSafeCopy(iosb, &result, sizeof(result));
    *status = st;
    return true;
}

void WbFsDirectoryClosed(HANDLE dir)
{
    AcquireSRWLockExclusive(&g_lock);
    if (Listing* l = Find(dir, false))
        FreeListing(*l);
    ReleaseSRWLockExclusive(&g_lock);
}
