// perebuild.cpp - turns a PE image dumped from memory back into a file a disassembler loads.
//
// In memory, a PE is laid out by section RVA ("mapped"); on disk by raw file offset. A dump of
// unpacked code is in the mapped layout, with absolute addresses already relocated to where it
// ran and an import table filled with resolved addresses. The rebuilt file:
//   * sections at file offsets again (FileAlignment 0x200), sizes covering their virtual size
//   * ImageBase = where it ran (so the relocated absolute addresses are consistent)
//   * import address table restored from the import name table where that is intact, so IDA /
//     Ghidra show import names
//   * every other import slot resolved against the process' loaded modules: imports.txt lists
//     "rva  module!function" (the address -> name map an analyst needs for packed samples that
//     destroyed their import name table)
#include "perebuild.h"
#include <psapi.h>
#include <map>
#include <string>

namespace {

DWORD Align(DWORD v, DWORD a) { return (v + a - 1) & ~(a - 1); }

// Remote export tables, for naming import slots.
struct Exports {
    uint64_t base = 0, size = 0;
    std::wstring module;
    std::map<uint64_t, std::string> byAddress;
};

bool ReadRemote(HANDLE p, uint64_t at, void* out, size_t n)
{
    SIZE_T got = 0;
    return ReadProcessMemory(p, (LPCVOID)at, out, n, &got) && got == n;
}

std::vector<Exports> LoadExports(HANDLE p)
{
    std::vector<Exports> all;
    HMODULE mods[1024];
    DWORD needed = 0;
    if (!p || !K32EnumProcessModulesEx(p, mods, sizeof(mods), &needed, LIST_MODULES_ALL))
        return all;
    for (DWORD i = 0; i < needed / sizeof(HMODULE) && i < 1024; ++i) {
        Exports e;
        e.base = (uint64_t)mods[i];
        MODULEINFO mi{};
        wchar_t name[MAX_PATH] = L"";
        if (!K32GetModuleInformation(p, mods[i], &mi, sizeof(mi)))
            continue;
        e.size = mi.SizeOfImage;
        K32GetModuleBaseNameW(p, mods[i], name, MAX_PATH);
        e.module = name;
        IMAGE_DOS_HEADER dos{};
        if (!ReadRemote(p, e.base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
            continue;
        BYTE nt[sizeof(IMAGE_NT_HEADERS64)];
        if (!ReadRemote(p, e.base + dos.e_lfanew, nt, sizeof(nt)))
            continue;
        const bool pe64 = ((IMAGE_NT_HEADERS64*)nt)->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        const IMAGE_DATA_DIRECTORY dd = pe64 ? ((IMAGE_NT_HEADERS64*)nt)->OptionalHeader.DataDirectory[0]
                                             : ((IMAGE_NT_HEADERS32*)nt)->OptionalHeader.DataDirectory[0];
        if (!dd.VirtualAddress || dd.Size > (16u << 20))
            continue;
        std::vector<BYTE> ed(dd.Size);
        if (!ReadRemote(p, e.base + dd.VirtualAddress, ed.data(), ed.size()) || ed.size() < sizeof(IMAGE_EXPORT_DIRECTORY))
            continue;
        auto* exp = (IMAGE_EXPORT_DIRECTORY*)ed.data();
        const DWORD n = exp->NumberOfNames < 20000 ? exp->NumberOfNames : 20000;
        std::vector<DWORD> names(n), funcs(exp->NumberOfFunctions < 40000 ? exp->NumberOfFunctions : 40000);
        std::vector<WORD> ords(n);
        if (!ReadRemote(p, e.base + exp->AddressOfNames, names.data(), n * 4) ||
            !ReadRemote(p, e.base + exp->AddressOfNameOrdinals, ords.data(), n * 2) ||
            !ReadRemote(p, e.base + exp->AddressOfFunctions, funcs.data(), funcs.size() * 4))
            continue;
        for (DWORD k = 0; k < n; ++k) {
            if (ords[k] >= funcs.size())
                continue;
            char fn[128] = "";
            ReadRemote(p, e.base + names[k], fn, sizeof(fn) - 1);
            e.byAddress[e.base + funcs[ords[k]]] = fn;
        }
        all.push_back(std::move(e));
    }
    return all;
}

std::wstring NameOf(const std::vector<Exports>& ex, uint64_t a)
{
    for (const auto& e : ex)
        if (a >= e.base && a < e.base + e.size) {
            auto it = e.byAddress.find(a);
            if (it != e.byAddress.end())
                return e.module + L"!" + std::wstring(it->second.begin(), it->second.end());
            wchar_t b[64];
            swprintf_s(b, L"+0x%llx", (unsigned long long)(a - e.base));
            return e.module + b;
        }
    return L"";
}

template <class NT, class Thunk, uint64_t OrdinalFlag>
bool Rebuild(const std::vector<BYTE>& mem, uint64_t base, HANDLE process, std::vector<BYTE>* out, std::wstring* imports)
{
    const auto* dos = (const IMAGE_DOS_HEADER*)mem.data();
    const auto* nt = (const NT*)(mem.data() + dos->e_lfanew);
    const WORD nsec = nt->FileHeader.NumberOfSections;
    const size_t secOff = (size_t)dos->e_lfanew + offsetof(NT, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
    if (nsec == 0 || nsec > 96 || secOff + nsec * sizeof(IMAGE_SECTION_HEADER) > mem.size())
        return false;
    const DWORD fa = 0x200;
    const DWORD headers = Align(nt->OptionalHeader.SizeOfHeaders ? nt->OptionalHeader.SizeOfHeaders : 0x400, fa);
    if (headers > mem.size())
        return false;
    // new layout
    std::vector<IMAGE_SECTION_HEADER> secs(nsec);
    memcpy(secs.data(), mem.data() + secOff, nsec * sizeof(IMAGE_SECTION_HEADER));
    DWORD fileOff = headers;
    for (auto& s : secs) {
        DWORD vsize = s.Misc.VirtualSize ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (s.VirtualAddress >= mem.size())
            vsize = 0;
        else if (s.VirtualAddress + (size_t)vsize > mem.size())
            vsize = (DWORD)(mem.size() - s.VirtualAddress);
        s.PointerToRawData = vsize ? fileOff : 0;
        s.SizeOfRawData = Align(vsize, fa);
        fileOff += s.SizeOfRawData;
    }
    out->assign(fileOff, 0);
    memcpy(out->data(), mem.data(), headers);
    for (const auto& s : secs)
        if (s.SizeOfRawData) {
            const size_t n = s.VirtualAddress + (size_t)s.SizeOfRawData > mem.size() ? mem.size() - s.VirtualAddress : s.SizeOfRawData;
            memcpy(out->data() + s.PointerToRawData, mem.data() + s.VirtualAddress, n);
        }
    memcpy(out->data() + secOff, secs.data(), nsec * sizeof(IMAGE_SECTION_HEADER));
    auto* onT = (NT*)(out->data() + dos->e_lfanew);
    onT->OptionalHeader.FileAlignment = fa;
    onT->OptionalHeader.SizeOfHeaders = headers;
    onT->OptionalHeader.ImageBase = (decltype(onT->OptionalHeader.ImageBase))base;
    onT->OptionalHeader.CheckSum = 0;

    auto rvaToOff = [&](DWORD rva) -> size_t {
        for (const auto& s : secs)
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + s.SizeOfRawData)
                return s.PointerToRawData + (rva - s.VirtualAddress);
        return rva < headers ? rva : (size_t)-1;
    };

    // imports
    const IMAGE_DATA_DIRECTORY id = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    std::vector<Exports> ex;
    bool exLoaded = false;
    size_t restored = 0, resolved = 0;
    for (DWORD d = id.VirtualAddress; id.VirtualAddress && d + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= mem.size() && d < id.VirtualAddress + 0x10000;
         d += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const auto* desc = (const IMAGE_IMPORT_DESCRIPTOR*)(mem.data() + d);
        if (!desc->Name && !desc->FirstThunk)
            break;
        std::string dll;
        for (DWORD c = desc->Name; c && c < mem.size() && mem[c] && dll.size() < 64; ++c)
            dll += (char)mem[c];
        for (DWORD i = 0; i < 4096; ++i) {
            const DWORD iatRva = desc->FirstThunk + i * (DWORD)sizeof(Thunk);
            if (!desc->FirstThunk || iatRva + sizeof(Thunk) > mem.size())
                break;
            const Thunk value = *(const Thunk*)(mem.data() + iatRva);
            if (!value)
                break;
            Thunk name = 0;
            const DWORD intRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk + i * (DWORD)sizeof(Thunk) : 0;
            if (intRva && intRva + sizeof(Thunk) <= mem.size())
                name = *(const Thunk*)(mem.data() + intRva);
            const bool nameOk = name && ((name & OrdinalFlag) || (uint64_t)name + 2 < mem.size());
            const size_t off = rvaToOff(iatRva);
            if (nameOk && off != (size_t)-1 && off + sizeof(Thunk) <= out->size()) {
                *(Thunk*)(out->data() + off) = name;  // back to the unbound form
                ++restored;
            } else {
                if (!exLoaded) {
                    ex = LoadExports(process);
                    exLoaded = true;
                }
                const std::wstring n = NameOf(ex, (uint64_t)value);
                wchar_t line[64];
                swprintf_s(line, L"0x%08x  ", iatRva);
                *imports += line + std::wstring(dll.begin(), dll.end()) + L"  " + (n.empty() ? L"?" : n) + L"\r\n";
                ++resolved;
            }
        }
    }
    wchar_t head[160];
    swprintf_s(head, L"; rebuilt from a memory dump at 0x%llx: %zu import slots restored from names, %zu resolved below\r\n",
               (unsigned long long)base, restored, resolved);
    *imports = head + *imports;
    return true;
}

}  // namespace

bool RebuildPe(const std::vector<BYTE>& mem, uint64_t base, HANDLE process, std::vector<BYTE>* out, std::wstring* imports)
{
    if (mem.size() < 0x400 || mem[0] != 'M' || mem[1] != 'Z')
        return false;
    const DWORD lfanew = *(const DWORD*)(mem.data() + 0x3C);
    if (lfanew + sizeof(IMAGE_NT_HEADERS64) > mem.size() || *(const DWORD*)(mem.data() + lfanew) != IMAGE_NT_SIGNATURE)
        return false;
    const WORD magic = ((const IMAGE_NT_HEADERS32*)(mem.data() + lfanew))->OptionalHeader.Magic;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return Rebuild<IMAGE_NT_HEADERS64, ULONGLONG, IMAGE_ORDINAL_FLAG64>(mem, base, process, out, imports);
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return Rebuild<IMAGE_NT_HEADERS32, DWORD, IMAGE_ORDINAL_FLAG32>(mem, base, process, out, imports);
    return false;
}
