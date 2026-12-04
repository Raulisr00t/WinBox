// detours_reg.cpp - registry (see detours.h).
#include "detours.h"

using namespace wbd;

// ======================================================================= registry

static NTSTATUS KeyOpen(const char* api, bool create, PHANDLE KeyHandle, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
                        PULONG disposition, void* ret, NTSTATUS (*call)(POBJECT_ATTRIBUTES, ACCESS_MASK, void*), void* ctx)
{
    WbGuard g;
    WbRedirect r;
    r.access = access;
    if (g && WbRegActive())
        WbRegPrepare(oa, access, create, &r);
    if (g && !create && !r.notFound && WbHwActive()) {  // VM guest keys do not exist on the fake machine
        wchar_t path[600];
        WbFormatObjectPath(oa, path, _countof(path));
        if (WbHwHiddenPath(path)) {
            r.notFound = r.vmHidden = true;
            wcsncpy_s(r.virt, path, _TRUNCATE);
        }
    }
    NTSTATUS st = r.notFound ? STATUS_OBJECT_NAME_NOT_FOUND : call(r.redirect ? &r.oa : oa, r.access, ctx);
    if (g)
        LogOpen(api, WB_CAT_REG, st, ret, KeyHandle, access, oa, ~0u, ~0u, disposition, r);
    return st;
}

WB_HOOK(NTSTATUS, NtCreateKey, (PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                                ULONG TitleIndex, PUNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition))
{
    struct Ctx { PHANDLE h; ULONG ti; PUNICODE_STRING cls; ULONG opts; PULONG disp; } ctx{KeyHandle, TitleIndex, Class, CreateOptions, Disposition};
    return KeyOpen("NtCreateKey", true, KeyHandle, DesiredAccess, ObjectAttributes, Disposition, RET_ADDR,
                   [](POBJECT_ATTRIBUTES oa, ACCESS_MASK a, void* p) {
                       auto* c = (Ctx*)p;
                       return O_NtCreateKey(c->h, a, oa, c->ti, c->cls, c->opts, c->disp);
                   }, &ctx);
}

WB_HOOK(NTSTATUS, NtOpenKey, (PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes))
{
    return KeyOpen("NtOpenKey", false, KeyHandle, DesiredAccess, ObjectAttributes, nullptr, RET_ADDR,
                   [](POBJECT_ATTRIBUTES oa, ACCESS_MASK a, void* p) { return O_NtOpenKey((PHANDLE)p, a, oa); }, KeyHandle);
}

WB_HOOK(NTSTATUS, NtOpenKeyEx, (PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, ULONG OpenOptions))
{
    struct Ctx { PHANDLE h; ULONG opts; } ctx{KeyHandle, OpenOptions};
    return KeyOpen("NtOpenKeyEx", false, KeyHandle, DesiredAccess, ObjectAttributes, nullptr, RET_ADDR,
                   [](POBJECT_ATTRIBUTES oa, ACCESS_MASK a, void* p) {
                       auto* c = (Ctx*)p;
                       return O_NtOpenKeyEx(c->h, a, oa, c->opts);
                   }, &ctx);
}

static void AddKeyValue(WbEv& ev, HANDLE key, PUNICODE_STRING valueName)
{
    wchar_t path[512];
    if (!WbHandleGet(key, path, _countof(path)) && !WbResolveHandle(key, path, _countof(path)))
        _snwprintf_s(path, _TRUNCATE, L"<h:0x%p>", key);
    ev.AddStr(path);
    ev.Add(L" value=\"");
    ev.AddUS(valueName);
    ev.Add(L"\"");
    if (LooksLikePersistence(path))
        ev.Flag(WB_F_SUSPICIOUS, L"persistence key", "T1547");
}

WB_HOOK(NTSTATUS, NtSetValueKey, (HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize))
{
    WbGuard g;
    bool close = false;
    HANDLE target = (g && WbRegActive()) ? WbRegShadowForHandle(KeyHandle, &close) : KeyHandle;
    NTSTATUS st = O_NtSetValueKey(target, ValueName, TitleIndex, Type, Data, DataSize);
    if (close)
        NtClose(target);
    if (g) {
        uint32_t hflags = 0;
        wchar_t tmp[8];
        WbHandleGet(KeyHandle, tmp, _countof(tmp), &hflags);
        WbEv ev;
        ev.Begin("NtSetValueKey", WB_CAT_REG, st, RET_ADDR);
        AddKeyValue(ev, KeyHandle, ValueName);
        ev.Add(L" type=%lu size=%lu data=", Type, DataSize);
        if (Type == REG_SZ || Type == REG_EXPAND_SZ) {
            wchar_t text[200];
            WbSafeCopyWide((const wchar_t*)Data, DataSize / sizeof(wchar_t), text, _countof(text));
            ev.Add(L"\"%ls\"", text);
        } else if (Type == REG_DWORD && DataSize >= 4) {
            DWORD v = 0;
            WbSafeRead((const DWORD*)Data, v);
            ev.Add(L"0x%X", v);
        } else {
            ev.AddHex(Data, DataSize, 16);
        }
        if (close || (hflags & WB_H_REDIRECTED))
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtQueryValueKey, (HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG KeyValueInformationClass,
                                    PVOID KeyValueInformation, ULONG Length, PULONG ResultLength))
{
    WbGuard g;
    bool close = false;
    NTSTATUS st = 0;
    HANDLE target = (g && WbRegActive()) ? WbRegReadTarget(KeyHandle, &close, &st) : KeyHandle;
    if (!st)
        st = O_NtQueryValueKey(target, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    if (close)
        NtClose(target);
    if (NT_SUCCESS(st))
        WbHwFixValue(KeyValueInformationClass, KeyValueInformation, Length);
    if (g) {
        WbEv ev;
        ev.Begin("NtQueryValueKey", WB_CAT_REG, st, RET_ADDR);
        wchar_t path[512];
        if (!WbHandleGet(KeyHandle, path, _countof(path)))
            _snwprintf_s(path, _TRUNCATE, L"<h:0x%p>", KeyHandle);
        ev.AddStr(path);
        ev.Add(L" value=\"");
        ev.AddUS(ValueName);
        ev.Add(L"\"");
        if (LooksLikeVmCheck(path))
            ev.Flag(WB_F_SUSPICIOUS, L"vm-artifact", "T1497.001");
        if (NT_SUCCESS(st))
            WbIdFixValue(path, ValueName, KeyValueInformationClass, KeyValueInformation, Length);
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtEnumerateKey, (HANDLE KeyHandle, ULONG Index, ULONG KeyInformationClass, PVOID KeyInformation,
                                   ULONG Length, PULONG ResultLength))
{
    WbGuard g;
    NTSTATUS st;
    if (g && WbRegActive() &&
        WbRegEnumerateMerged(KeyHandle, Index, KeyInformationClass, KeyInformation, Length, ResultLength, &st))
        return st;
    return O_NtEnumerateKey(KeyHandle, Index, KeyInformationClass, KeyInformation, Length, ResultLength);
}

WB_HOOK(NTSTATUS, NtEnumerateValueKey, (HANDLE KeyHandle, ULONG Index, ULONG KeyValueInformationClass,
                                        PVOID KeyValueInformation, ULONG Length, PULONG ResultLength))
{
    WbGuard g;
    bool close = false;
    NTSTATUS st = 0;
    HANDLE target = (g && WbRegActive()) ? WbRegReadTarget(KeyHandle, &close, &st) : KeyHandle;
    if (!st)
        st = O_NtEnumerateValueKey(target, Index, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    if (close)
        NtClose(target);
    if (NT_SUCCESS(st))
        WbHwFixValue(KeyValueInformationClass, KeyValueInformation, Length);
    return st;
}

WB_HOOK(NTSTATUS, NtDeleteKey, (HANDLE KeyHandle))
{
    WbGuard g;
    bool close = false;
    HANDLE target = (g && WbRegActive()) ? WbRegShadowForHandle(KeyHandle, &close) : KeyHandle;
    NTSTATUS st = O_NtDeleteKey(target);
    if (close)
        NtClose(target);
    if (g) {
        wchar_t path[600] = L"";
        uint32_t hflags = 0;
        if (!WbHandleGet(KeyHandle, path, _countof(path), &hflags))
            WbResolveHandle(KeyHandle, path, _countof(path));
        const bool sandboxed = close || (hflags & WB_H_REDIRECTED);
        if (NT_SUCCESS(st) && sandboxed)
            WbRegMarkDeleted(path);
        WbEv ev;
        ev.Begin("NtDeleteKey", WB_CAT_REG, st, RET_ADDR);
        ev.AddStr(path);
        if (sandboxed)
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
        ev.Send();
    }
    return st;
}

WB_HOOK(NTSTATUS, NtDeleteValueKey, (HANDLE KeyHandle, PUNICODE_STRING ValueName))
{
    WbGuard g;
    bool close = false;
    HANDLE target = (g && WbRegActive()) ? WbRegShadowForHandle(KeyHandle, &close) : KeyHandle;
    NTSTATUS st = O_NtDeleteValueKey(target, ValueName);
    if (close)
        NtClose(target);
    if (g) {
        WbEv ev;
        ev.Begin("NtDeleteValueKey", WB_CAT_REG, st, RET_ADDR);
        AddKeyValue(ev, KeyHandle, ValueName);
        if (close)
            ev.Flag(WB_F_MODIFIED, L"sandboxed");
        ev.Send();
    }
    return st;
}


// ======================================================================= installation table

const WbDetourDef g_regDetours[] = {
    WB_DEF(NtCreateKey),
    WB_DEF(NtOpenKey),
    WB_DEF(NtOpenKeyEx),
    WB_DEF(NtSetValueKey),
    WB_DEF(NtQueryValueKey),
    WB_DEF(NtEnumerateKey),
    WB_DEF(NtEnumerateValueKey),
    WB_DEF(NtDeleteKey),
    WB_DEF(NtDeleteValueKey),
};
const size_t g_regDetourCount = _countof(g_regDetours);
