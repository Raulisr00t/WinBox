// evidence.cpp - memory dumps, AMSI content and dropped files.
#include "evidence.h"
#include "perebuild.h"
#include "util.h"
#include <psapi.h>
#include <algorithm>

namespace {

constexpr uint64_t kMaxAllocation = 64ull << 20;   // largest allocation dumped
constexpr uint64_t kMaxBlob = 16ull << 20;         // largest AMSI buffer saved
constexpr uint64_t kMaxTotal = 1ull << 30;         // evidence budget per session
constexpr int      kMaxDumpsPerProcess = 64;

bool IsExec(DWORD p) { return (p & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0; }
bool Readable(const MEMORY_BASIC_INFORMATION& m)
{
    return m.State == MEM_COMMIT && !(m.Protect & (PAGE_NOACCESS | PAGE_GUARD)) && m.Protect != 0;
}

bool LooksPe(const std::vector<BYTE>& d)
{
    if (d.size() < 0x40 || d[0] != 'M' || d[1] != 'Z')
        return false;
    const uint32_t lfanew = *(const uint32_t*)(d.data() + 0x3C);
    return lfanew + 4 <= d.size() && memcmp(d.data() + lfanew, "PE\0\0", 4) == 0;
}

std::wstring Sanitize(std::wstring s, size_t max = 48)
{
    for (wchar_t& c : s)
        if (!(iswalnum(c) || c == L'-' || c == L'_' || c == L'.'))
            c = L'_';
    if (s.size() > max)
        s.resize(max);
    return s;
}

std::wstring Hex(uint64_t v)
{
    wchar_t b[24];
    swprintf_s(b, L"%llx", (unsigned long long)v);
    return b;
}

bool ReadRemote(HANDLE p, uint64_t addr, BYTE* out, size_t size)
{
    SIZE_T got = 0;
    if (ReadProcessMemory(p, (LPCVOID)addr, out, size, &got) && got == size)
        return true;
    // partial: page by page, unreadable pages stay zero
    bool any = false;
    for (size_t off = 0; off < size; off += 0x1000) {
        const size_t n = size - off < 0x1000 ? size - off : 0x1000;
        if (ReadProcessMemory(p, (LPCVOID)(addr + off), out + off, n, &got) && got)
            any = true;
    }
    return any;
}

// "\Device\HarddiskVolume3\x\y.dll" exists?
bool DeviceFileExists(const std::wstring& devicePath)
{
    const std::wstring p = L"\\\\?\\GLOBALROOT" + devicePath;
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// The on-disk image of a module, laid out by section (RVA addressing) straight from the file's
// bytes - not mapped with SEC_IMAGE, because the kernel and loader patch image mappings (function
// override thunks, relocations) and the reference must be exactly what is on disk.
class FileImage {
public:
    explicit FileImage(const std::wstring& devicePath)
    {
        std::string raw;
        if (!ReadWholeFile(L"\\\\?\\GLOBALROOT" + devicePath, &raw) || raw.size() < 0x400)
            return;
        const BYTE* f = (const BYTE*)raw.data();
        const uint32_t lfanew = *(const uint32_t*)(f + 0x3C);
        if (f[0] != 'M' || f[1] != 'Z' || lfanew + sizeof(IMAGE_NT_HEADERS64) > raw.size())
            return;
        // 32-bit images (WoW64 processes) and 64-bit ones
        if (((const IMAGE_NT_HEADERS32*)(f + lfanew))->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC)
            Load<IMAGE_NT_HEADERS32, IMAGE_LOAD_CONFIG_DIRECTORY32, DWORD>(raw, lfanew);
        else
            Load<IMAGE_NT_HEADERS64, IMAGE_LOAD_CONFIG_DIRECTORY64, ULONGLONG>(raw, lfanew);
    }

private:
    template <class NT, class LoadConfig, class Sym>
    void Load(const std::string& raw, uint32_t lfanew)
    {
        const BYTE* f = (const BYTE*)raw.data();
        auto* nt = (const NT*)(f + lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.SizeOfImage > (512u << 20))
            return;
        image_.assign(nt->OptionalHeader.SizeOfImage, 0);
        memcpy(image_.data(), f, std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, std::min(raw.size(), image_.size())));
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const size_t rawOff = sec[i].PointerToRawData, rawLen = sec[i].SizeOfRawData, va = sec[i].VirtualAddress;
            if (rawOff >= raw.size() || va >= image_.size())
                continue;
            const size_t n = std::min({rawLen, raw.size() - rawOff, image_.size() - va});
            memcpy(image_.data() + va, f + rawOff, n);
        }
        view_ = image_.data();
        size_ = image_.size();
        nt = (const NT*)(view_ + lfanew);
        // relocation sites: their contents depend on the load address, not on tampering
        const IMAGE_DATA_DIRECTORY& rd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        if (rd.VirtualAddress && rd.Size && rd.VirtualAddress + rd.Size <= size_) {
            const BYTE* p = view_ + rd.VirtualAddress;
            const BYTE* end = p + rd.Size;
            while (p + sizeof(IMAGE_BASE_RELOCATION) <= end) {
                auto* blk = (const IMAGE_BASE_RELOCATION*)p;
                if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || p + blk->SizeOfBlock > end)
                    break;
                const WORD* e = (const WORD*)(blk + 1);
                const size_t n = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
                for (size_t i = 0; i < n; ++i) {
                    const int type = e[i] >> 12;
                    const uint32_t at = blk->VirtualAddress + (e[i] & 0xFFF);
                    const int width = type == IMAGE_REL_BASED_DIR64 ? 8 : type == IMAGE_REL_BASED_HIGHLOW ? 4
                                    : (type == IMAGE_REL_BASED_HIGH || type == IMAGE_REL_BASED_LOW) ? 2 : 0;
                    for (int k = 0; k < width; ++k)
                        patched_.insert(at + k);
                }
                p += blk->SizeOfBlock;
            }
        }
        LoadDynamicRelocations<NT, LoadConfig, Sym>(nt);
        // Tables that 32-bit images often keep inside executable sections: the export table (our
        // own export hooks rewrite it) and the IAT (the loader binds it). Data, not code.
        for (int d : {IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_DIRECTORY_ENTRY_IAT}) {
            const IMAGE_DATA_DIRECTORY& dd = nt->OptionalHeader.DataDirectory[d];
            if (dd.VirtualAddress && dd.Size)
                dataRanges_.push_back({dd.VirtualAddress, dd.VirtualAddress + dd.Size});
        }
    }

public:
    bool ok() const { return view_ != nullptr; }
    // Sites patched on purpose (the sensor's own patches in system images): 8 bytes each.
    void Exclude(uint32_t rva)
    {
        for (uint32_t k = rva; k < rva + 8; ++k)
            patched_.insert(k);
    }
    // Differing bytes in [rva, rva+len), relocation sites excluded. *first: rva of the first one.
    size_t Diff(uint32_t rva, const BYTE* mem, size_t len, uint32_t* first) const
    {
        if (!view_ || rva + len > size_)
            return 0;
        size_t diffs = 0;
        for (size_t i = 0; i < len; ++i) {
            const uint32_t r = rva + (uint32_t)i;
            if (Patched(r))  // relocation fixup or loader-patched call site
                continue;
            if (mem[i] != view_[r]) {
                if (!diffs && first)
                    *first = r;
                ++diffs;
            }
        }
        return diffs;
    }

private:
    // Dynamic value relocations (load config -> DVRT): sites the loader itself rewrites in
    // code at load time - import call optimisation, indirect-call / switch-table CFG patches.
    // Each site is excluded together with the few bytes of the instruction it patches.
    template <class NT, class LoadConfig, class Sym>
    void LoadDynamicRelocations(const NT* nt)
    {
        const IMAGE_DATA_DIRECTORY& lc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
        if (!lc.VirtualAddress || lc.VirtualAddress + sizeof(LoadConfig) > size_)
            return;
        auto* cfg = (const LoadConfig*)(view_ + lc.VirtualAddress);
        if (cfg->Size < offsetof(LoadConfig, DynamicValueRelocTableSection) + sizeof(WORD) ||
            !cfg->DynamicValueRelocTableSection)
            return;
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        if (cfg->DynamicValueRelocTableSection > nt->FileHeader.NumberOfSections)
            return;
        const uint32_t tableRva = sec[cfg->DynamicValueRelocTableSection - 1].VirtualAddress + cfg->DynamicValueRelocTableOffset;
        if (tableRva + 8 > size_)
            return;
        const BYTE* t = view_ + tableRva;
        const DWORD version = *(const DWORD*)t, total = *(const DWORD*)(t + 4);
        if (version != 1 || tableRva + 8 + total > size_)
            return;  // version 2 headers are rare; skipped
        const BYTE* p = t + 8;
        const BYTE* end = p + total;
        while (p + sizeof(Sym) + 4 <= end) {  // IMAGE_DYNAMIC_RELOCATION32/64 { Symbol; DWORD BaseRelocSize; }
            const ULONGLONG symbol = *(const Sym*)p;
            const DWORD relocSize = *(const DWORD*)(p + sizeof(Sym));
            const BYTE* b = p + sizeof(Sym) + 4;
            const BYTE* bend = b + relocSize;
            if (bend > end)
                break;
            const bool wide = symbol == 3;  // import control transfer: 4-byte entries; others: 2-byte
            while (b + 8 <= bend) {
                const DWORD pageRva = *(const DWORD*)b, blockSize = *(const DWORD*)(b + 4);
                if (blockSize < 8 || b + blockSize > bend)
                    break;
                for (const BYTE* e = b + 8; e + (wide ? 4 : 2) <= b + blockSize; e += wide ? 4 : 2) {
                    const uint32_t off = (wide ? *(const DWORD*)e : *(const WORD*)e) & 0xFFF;
                    const uint32_t site = pageRva + off;
                    for (uint32_t k = site >= 2 ? site - 2 : 0; k < site + 8; ++k)
                        patched_.insert(k);
                }
                b += blockSize;
            }
            p = bend;
        }
    }
public:
    bool Patched(uint32_t rva) const
    {
        for (const auto& [lo, hi] : dataRanges_)
            if (rva >= lo && rva < hi)
                return true;
        return patched_.count(rva) != 0;
    }

private:
    std::vector<std::pair<uint32_t, uint32_t>> dataRanges_;

    std::vector<BYTE>  image_;
    const BYTE*        view_ = nullptr;
    size_t             size_ = 0;
    std::set<uint32_t> patched_;
};

}  // namespace

// "Heaven's Gate": 32-bit code switching the CPU to 64-bit mode itself (code segment 0x33),
// which skips every 32-bit hook and the sensor's WoW64 syscall gate. Returns the offset of the
// first far transfer to 0x33, or -1.
long long FindHeavensGate(const BYTE* d, size_t n)
{
    for (size_t i = 0; i + 12 <= n; ++i) {
        // jmp far 0033:xxxxxxxx / call far 0033:xxxxxxxx
        if ((d[i] == 0xEA || d[i] == 0x9A) && d[i + 5] == 0x33 && d[i + 6] == 0x00)
            return (long long)i;
        // push 33h ; call $+5 ; add dword ptr [esp], 5 ; retf
        static const BYTE kCallRetf[] = {0x6A, 0x33, 0xE8, 0, 0, 0, 0, 0x83, 0x04, 0x24, 0x05, 0xCB};
        if (memcmp(d + i, kCallRetf, sizeof(kCallRetf)) == 0)
            return (long long)i;
        // push 33h ; push offset ; retf
        if (d[i] == 0x6A && d[i + 1] == 0x33 && d[i + 2] == 0x68 && d[i + 7] == 0xCB)
            return (long long)i;
    }
    return -1;
}

bool Wow64(HANDLE p)
{
    BOOL w = FALSE;
    return IsWow64Process(p, &w) && w;
}

std::wstring HeavensGateNote(const BYTE* d, size_t n)
{
    const long long at = FindHeavensGate(d, n);
    if (at < 0)
        return L"";
    wchar_t b[160];
    swprintf_s(b, L"Heaven's Gate: far jump to 64-bit code (segment 0x33) at +0x%llx - bypasses all 32-bit hooks",
               (unsigned long long)at);
    return b;
}

// Clocks the time warp cannot reach from user mode. Sleeps that WinBox shortens are hidden from
// GetTickCount, QueryPerformanceCounter and the system time, but not from the CPU's time-stamp
// counter or from KUSER_SHARED_DATA, the page the kernel keeps the clocks in. Code that reads
// those directly is looking for exactly that discrepancy (or, with CPUID between two RDTSCs, for
// the cost of a VM exit). Byte patterns, so both bitnesses are handled by one scan:
//   rdtsc 0F 31, rdtscp 0F 01 F9, cpuid 0F A2; a pair is two TSC reads at most 96 bytes apart
//   absolute reads of 0x7FFE0000 (tick count), 0x7FFE0008 (interrupt time), 0x7FFE0014 (system
//   time), 0x7FFE0320 (tick count): x64 [disp32] (ModRM rm=100 + SIB 25), moffs (A1), x86
//   ModRM [disp32] (mod 00 rm 101) after mov / add / sub / cmp / movq / fild, and
//   mov reg, 7FFE0000h (the base, fields read relative to it)
TimingCode FindTimingCode(const BYTE* d, size_t n)
{
    TimingCode t;
    long long last = -1;
    bool cpuid = false;
    for (size_t i = 0; i + 2 <= n; ++i) {
        if (d[i] != 0x0F)
            continue;
        if (d[i + 1] == 0xA2) {
            cpuid = true;
            continue;
        }
        const bool tsc = d[i + 1] == 0x31 || (i + 3 <= n && d[i + 1] == 0x01 && d[i + 2] == 0xF9);
        if (!tsc)
            continue;
        if (last >= 0 && (long long)i - last <= 96) {
            ++t.rdtscPairs;
            if (cpuid)
                ++t.cpuidPairs;
            if (t.firstRdtsc < 0)
                t.firstRdtsc = last;
        }
        last = (long long)i;
        cpuid = false;
    }
    // mov eax, 40000000h ... cpuid: the hypervisor vendor leaf ("Microsoft Hv", "VMwareVMware" ...)
    for (size_t i = 0; i + 5 <= n; ++i) {
        if (d[i] != 0xB8 || d[i + 1] != 0 || d[i + 2] != 0 || d[i + 3] != 0 || d[i + 4] != 0x40)
            continue;
        for (size_t k = i + 5; k + 1 < n && k < i + 24; ++k)
            if (d[k] == 0x0F && d[k + 1] == 0xA2) {
                if (!t.hvVendor++)
                    t.firstHv = (long long)i;
                break;
            }
    }
    for (size_t i = 2; i + 4 <= n; ++i) {
        if (d[i + 3] != 0x7F || d[i + 2] != 0xFE)
            continue;
        uint32_t v;
        memcpy(&v, d + i, sizeof(v));
        if (v != 0x7FFE0000 && v != 0x7FFE0008 && v != 0x7FFE0014 && v != 0x7FFE0320)
            continue;
        const BYTE p1 = d[i - 1], p2 = d[i - 2];
        const bool sibAbs = p1 == 0x25 && (p2 & 0xC7) == 0x04;
        const bool moffs = p1 == 0xA1;
        const bool modrmAbs = (p1 & 0xC7) == 0x05 &&
                              (p2 == 0x8B || p2 == 0x03 || p2 == 0x2B || p2 == 0x3B || p2 == 0x7E || p2 == 0xDF);
        const bool base = v == 0x7FFE0000 && p1 >= 0xB8 && p1 <= 0xBF;
        if (sibAbs || moffs || modrmAbs || base) {
            ++t.kuserReads;
            if (t.firstKuser < 0)
                t.firstKuser = (long long)i;
        }
    }
    return t;
}

void Evidence::NoteTimingCode(uint32_t pid, const BYTE* d, size_t n, const std::wstring& where, uint64_t delta)
{
    const TimingCode t = FindTimingCode(d, n);
    auto add = [&](const std::wstring& what, const char* attack, int severity, long long at) {
        if (!findingSeen_.insert({pid, what}).second)
            return;  // once per process and kind
        wchar_t off[32];
        swprintf_s(off, L"+0x%llx", (unsigned long long)(delta + (uint64_t)at));
        findings_.push_back({pid, L"Evasion.TimingCheck", what + L" at " + where + off, attack, severity});
    };
    // runtimes and games time things with the TSC too: on their own these are low; the session
    // raises them by one when the same process also had long sleeps shortened
    if (t.cpuidPairs)
        add(L"RDTSC around CPUID (VM-exit timing check)", "T1497.001", 2, t.firstRdtsc);
    else if (t.rdtscPairs)
        add(L"time measured with RDTSC (a clock the time warp cannot adjust)", "T1497.003", 1, t.firstRdtsc);
    if (t.kuserReads)
        add(L"clock read straight from KUSER_SHARED_DATA (bypasses the clock APIs)", "T1497.003", 1, t.firstKuser);
    if (t.hvVendor)  // CPUID cannot be intercepted from user mode: report that it was asked
        add(L"CPUID hypervisor vendor query (leaf 0x40000000: is this a VM, and whose?)", "T1497.001", 2, t.firstHv);
}

std::vector<CodeFinding> Evidence::TakeFindings()
{
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<CodeFinding> out;
    out.swap(findings_);
    return out;
}

void Evidence::Init(const std::wstring& sessionDir)
{
    dir_ = sessionDir;
    evidenceDir_ = sessionDir + L"\\evidence";
    CreateDirs(evidenceDir_ + L"\\memory");
    CreateDirs(evidenceDir_ + L"\\scripts");
    CreateDirs(evidenceDir_ + L"\\buffers");
    CreateDirs(evidenceDir_ + L"\\downloads");
}

bool Evidence::IsOwn(uint32_t pid, uint64_t base)
{
    auto it = own_.find(pid);
    if (it == own_.end())
        return false;
    for (uint64_t b : it->second)
        if (b == base)
            return true;
    return false;
}

bool Evidence::SaveBytes(uint32_t pid, const std::wstring& kind, const std::wstring& reason, const std::wstring& name,
                         const std::vector<BYTE>& data, uint64_t address, std::vector<EvidenceItem>* items,
                         const std::wstring& note)
{
    if (data.empty())
        return false;
    const std::wstring sha = Sha256(data.data(), data.size());
    if (sha.empty() || !hashes_.insert(sha).second)
        return true;  // identical content already saved
    if (totalBytes_ + data.size() > kMaxTotal)
        return false;
    if (kind == L"memory" && ++perPid_[pid] > kMaxDumpsPerProcess)
        return false;

    EvidenceItem it;
    it.pid = pid;
    it.kind = kind;
    it.reason = reason;
    it.sha256 = sha;
    it.size = data.size();
    it.address = address;
    it.pe = LooksPe(data);
    it.note = note;
    if (yara_)
        it.yara = yara_->Scan(data.data(), data.size());
    wchar_t num[16];
    swprintf_s(num, L"%03d", ++counter_);

    std::wstring rel;
    if (kind == L"script") {
        // AMSI content is UTF-16 for scripts; raw bytes for assemblies
        // UTF-16 text: most high bytes of the first characters are zero
        size_t zeros = 0, checked = 0;
        for (size_t i = 1; i < data.size() && i < 512; i += 2, ++checked)
            zeros += data[i] == 0;
        const bool utf16 = data.size() % 2 == 0 && checked && zeros * 10 >= checked * 7;
        if (utf16 && !it.pe) {
            rel = L"evidence\\scripts\\" + std::wstring(num) + L"_" + std::to_wstring(pid) + L"_" + Sanitize(name) + L".txt";
            const std::wstring text((const wchar_t*)data.data(), data.size() / 2);
            const std::string utf8 = "\xEF\xBB\xBF" + Utf8(text);
            if (!WriteWholeFile(dir_ + L"\\" + rel, utf8.data(), utf8.size()))
                return false;
        } else {
            rel = L"evidence\\scripts\\" + std::wstring(num) + L"_" + std::to_wstring(pid) + L"_" + Sanitize(name) +
                  (it.pe ? L".dll_" : L".bin");
            if (!WriteWholeFile(dir_ + L"\\" + rel, data.data(), data.size()))
                return false;
        }
    } else if (kind == L"download") {
        // a real download for the fake internet (name: the URL's file name); "_" so it cannot be started
        rel = L"evidence\\downloads\\" + std::wstring(num) + L"_" + Sanitize(name, 64) + L"_";
        if (!WriteWholeFile(dir_ + L"\\" + rel, data.data(), data.size()))
            return false;
    } else if (kind == L"buffer") {
        // plaintext out of a decryption / decompression API (name: the API)
        rel = L"evidence\\buffers\\" + std::wstring(num) + L"_pid" + std::to_wstring(pid) + L"_" + Sanitize(name, 32) +
              (it.pe ? L".pe_" : L".bin_");
        if (!WriteWholeFile(dir_ + L"\\" + rel, data.data(), data.size()))
            return false;
    } else {
        // .bin_ / .exe_ suffix: nothing collected here can be started by a double click
        rel = L"evidence\\memory\\" + std::wstring(num) + L"_pid" + std::to_wstring(pid) + L"_" + Hex(address) + L"_" +
              Sanitize(reason, 32) + (it.pe ? L".pe_" : L".bin_");
        if (!WriteWholeFile(dir_ + L"\\" + rel, data.data(), data.size()))
            return false;
    }
    it.path = rel;
    totalBytes_ += data.size();
    all_.push_back(it);
    if (items)
        items->push_back(it);
    return true;
}

bool Evidence::DumpAllocation(HANDLE p, uint32_t pid, uint64_t addr, const std::wstring& reason,
                              std::vector<EvidenceItem>* items, uint64_t* allocBaseOut, const std::wstring& note)
{
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQueryEx(p, (LPCVOID)addr, &mbi, sizeof(mbi)) || mbi.State == MEM_FREE || !mbi.AllocationBase)
        return false;
    const uint64_t base = (uint64_t)mbi.AllocationBase;
    if (allocBaseOut)
        *allocBaseOut = base;
    if (IsOwn(pid, base))
        return false;

    // extent of the allocation
    std::vector<MEMORY_BASIC_INFORMATION> regions;
    for (uint64_t cur = base; cur - base < kMaxAllocation;) {
        MEMORY_BASIC_INFORMATION r{};
        if (!VirtualQueryEx(p, (LPCVOID)cur, &r, sizeof(r)) || (uint64_t)r.AllocationBase != base)
            break;
        regions.push_back(r);
        cur = (uint64_t)r.BaseAddress + r.RegionSize;
    }
    if (regions.empty())
        return false;
    uint64_t end = (uint64_t)regions.back().BaseAddress + regions.back().RegionSize;
    if (end - base > kMaxAllocation)
        end = base + kMaxAllocation;
    std::vector<BYTE> data((size_t)(end - base), 0);
    bool any = false;
    for (const auto& r : regions) {
        const uint64_t rb = (uint64_t)r.BaseAddress;
        if (!Readable(r) || rb >= end)
            continue;
        const uint64_t n = (rb + r.RegionSize > end ? end : rb + r.RegionSize) - rb;
        any |= ReadRemote(p, rb, data.data() + (rb - base), (size_t)n);
    }
    // trim trailing zero pages (reserved tail)
    size_t used = data.size();
    while (used >= 0x1000) {
        bool zero = true;
        for (size_t i = used - 0x1000; i < used && zero; ++i)
            zero = data[i] == 0;
        if (!zero)
            break;
        used -= 0x1000;
    }
    data.resize(used);
    if (!any || data.empty())
        return false;
    NoteTimingCode(pid, data.data(), data.size(), L"private code 0x" + Hex(base), 0);
    std::wstring why = note;
    if (why.empty() && Wow64(p))  // 64-bit code has no mode to switch to: byte patterns there are noise
        why = HeavensGateNote(data.data(), data.size());
    const size_t before = all_.size();
    const bool saved = SaveBytes(pid, L"memory", reason, Hex(base), data, base, items, why);
    // a PE image in memory (unpacked / reflectively loaded): also as a file a disassembler loads
    if (saved && all_.size() > before && all_.back().pe) {
        std::vector<BYTE> file;
        std::wstring imports;
        if (RebuildPe(data, base, p, &file, &imports)) {
            std::wstring rel = all_.back().path;
            if (const size_t dot = rel.rfind(L'.'); dot != std::wstring::npos)
                rel.erase(dot);
            if (WriteWholeFile(dir_ + L"\\" + rel + L".rebuilt.exe_", file.data(), file.size())) {
                const std::string txt = Utf8(imports);
                WriteWholeFile(dir_ + L"\\" + rel + L".imports.txt", txt.data(), txt.size());
                const std::wstring add = L"PE rebuilt for disassemblers: " + rel + L".rebuilt.exe_";
                all_.back().note += (all_.back().note.empty() ? L"" : L"; ") + add;
                if (items && !items->empty() && items->back().path == all_.back().path)
                    items->back().note = all_.back().note;
            }
        }
    }
    return saved;
}

WbCaptureReply Evidence::Capture(uint32_t pid, const WbCapture& req, std::vector<EvidenceItem>* items)
{
    WbCaptureReply reply{};
    reply.h = {sizeof(reply), WB_MSG_CAPTURE_REPLY, WB_PROTOCOL_VERSION};
    char reasonA[sizeof(req.reason) + 1] = {};
    memcpy(reasonA, req.reason, sizeof(req.reason));
    wchar_t nameW[_countof(req.name) + 1] = {};
    memcpy(nameW, req.name, sizeof(req.name));
    const std::wstring reason = Widen(reasonA);

    if (req.kind == WB_CAP_EXIT_SCAN) {
        const size_t before = items->size();
        ExitScan(pid, items);
        reply.ok = 1;
        reply.files = (uint32_t)(items->size() - before);
        return reply;
    }

    HANDLE p = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!p)
        return reply;
    std::lock_guard<std::mutex> lock(mu_);
    const size_t before = items->size();
    switch (req.kind) {
    case WB_CAP_REGION:
        reply.ok = DumpAllocation(p, pid, req.addr, reason, items);
        break;
    case WB_CAP_BLOB: {
        const uint64_t size = req.size > kMaxBlob ? kMaxBlob : req.size;
        std::vector<BYTE> data((size_t)size);
        if (size && ReadRemote(p, req.addr, data.data(), data.size()))
            reply.ok = SaveBytes(pid, L"script", reason, nameW[0] ? nameW : L"content", data, req.addr, items);
        break;
    }
    case WB_CAP_BUFFER: {
        const uint64_t size = req.size > kMaxBlob ? kMaxBlob : req.size;
        std::vector<BYTE> data((size_t)size);
        if (size && ReadRemote(p, req.addr, data.data(), data.size()))
            reply.ok = SaveBytes(pid, L"buffer", reason, reason, data, req.addr, items);
        break;
    }
    case WB_CAP_OWN_REGIONS: {
        const uint64_t count = req.size > 512 ? 512 : req.size;
        std::vector<uint64_t> list((size_t)count);
        if (count && ReadRemote(p, req.addr, (BYTE*)list.data(), list.size() * sizeof(uint64_t))) {
            own_[pid] = list;
            reply.ok = 1;
        }
        break;
    }
    }
    CloseHandle(p);
    reply.files = (uint32_t)(items->size() - before);
    if (reply.files)
        wcsncpy_s(reply.file, (*items)[before].path.c_str(), _TRUNCATE);
    return reply;
}

// PE files lying in data memory: Assembly.Load(byte[]) copies, staged payloads in heap buffers,
// downloaded next stages. Flat (file) layout, so the file is cut out as it is.
void Evidence::ScanForPe(HANDLE p, uint32_t pid, uint64_t base, size_t size, std::vector<EvidenceItem>* items)
{
    std::vector<BYTE> d(size);
    if (!ReadRemote(p, base, d.data(), d.size()))
        return;
    for (size_t i = 0; i + 0x400 <= d.size(); i += 8) {
        if (d[i] != 'M' || d[i + 1] != 'Z')
            continue;
        const uint32_t lfanew = *(const uint32_t*)&d[i + 0x3C];
        if (lfanew < 0x40 || lfanew > 0x400 || i + lfanew + 0x108 > d.size() || *(const uint32_t*)&d[i + lfanew] != IMAGE_NT_SIGNATURE)
            continue;
        const BYTE* nt = &d[i + lfanew];
        const WORD nsec = *(const WORD*)(nt + 6), optSize = *(const WORD*)(nt + 20), magic = *(const WORD*)(nt + 24);
        if (!nsec || nsec > 96 || (magic != 0x10B && magic != 0x20B))
            continue;
        const size_t secOff = i + lfanew + 24 + optSize;
        if (secOff + nsec * sizeof(IMAGE_SECTION_HEADER) > d.size())
            continue;
        // file size: the end of the last raw section
        size_t fileSize = 0;
        for (WORD k = 0; k < nsec; ++k) {
            const auto* s = (const IMAGE_SECTION_HEADER*)&d[secOff + k * sizeof(IMAGE_SECTION_HEADER)];
            fileSize = std::max<size_t>(fileSize, (size_t)s->PointerToRawData + s->SizeOfRawData);
        }
        if (fileSize < 0x400 || fileSize > (64u << 20))
            continue;
        fileSize = std::min(fileSize, d.size() - i);
        // .NET: the CLR runtime header (data directory 14)
        const size_t dirOff = 24 + (magic == 0x20B ? 112 : 96) + 14 * 8;
        const bool clr = dirOff + 8 <= optSize + 24u && *(const uint32_t*)(nt + dirOff) != 0;
        std::vector<BYTE> pe(d.begin() + (ptrdiff_t)i, d.begin() + (ptrdiff_t)(i + fileSize));
        SaveBytes(pid, L"memory", clr ? L"exit-scan in-memory .NET assembly" : L"exit-scan PE file in data memory", Hex(base + i), pe,
                  base + i, items,
                  clr ? L"a .NET assembly loaded from bytes (Assembly.Load) - never on disk"
                      : L"a PE file held in memory (staged / downloaded payload?)");
        i += fileSize - 8;  // past this one
    }
}

void Evidence::ExitScan(uint32_t pid, std::vector<EvidenceItem>* items)
{
    std::lock_guard<std::mutex> lock(mu_);
    if (scanned_[pid])
        return;
    scanned_[pid] = true;
    HANDLE p = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!p)
        return;

    std::set<uint64_t> done;
    wchar_t self[MAX_PATH] = L"";
    GetModuleFileNameW(nullptr, self, MAX_PATH);

    uint64_t addr = 0x10000;
    MEMORY_BASIC_INFORMATION m{};
    while (addr < 0x7FFFFFFF0000ull && VirtualQueryEx(p, (LPCVOID)addr, &m, sizeof(m))) {
        const uint64_t base = (uint64_t)m.BaseAddress, allocBase = (uint64_t)m.AllocationBase;
        addr = base + m.RegionSize;
        if (m.State != MEM_COMMIT)
            continue;

        if (m.Type != MEM_IMAGE) {
            // executable private / mapped memory: unpacked code, shellcode, injected payloads
            if (IsExec(m.Protect) && !IsOwn(pid, allocBase) && done.insert(allocBase).second)
                DumpAllocation(p, pid, base, L"exit-scan private executable memory", items);
            else if (!IsExec(m.Protect) && Readable(m) && m.Type == MEM_PRIVATE && m.RegionSize <= (64u << 20) && !IsOwn(pid, allocBase))
                ScanForPe(p, pid, base, (size_t)m.RegionSize, items);
            continue;
        }

        // ---- image memory
        wchar_t mapped[MAX_PATH * 2] = L"";
        K32GetMappedFileNameW(p, (LPVOID)allocBase, mapped, _countof(mapped));
        const std::wstring file = mapped;
        const std::wstring name = BaseName(file);

        if (base == allocBase && !file.empty() && !DeviceFileExists(file) && done.insert(allocBase).second) {
            // the image's file is gone (deleted / transacted / never committed)
            DumpAllocation(p, pid, base, L"exit-scan image without file on disk", items, nullptr,
                           L"image " + name + L" has no file on disk (process ghosting, doppelganging or phantom DLL hollowing?)");
            continue;
        }

        // the program's own (non-Windows) image code: Heaven's Gate stubs compiled into it
        if (IsExec(m.Protect) && m.RegionSize <= (64u << 20) && file.find(L"\\Windows\\") == std::wstring::npos &&
            _wcsicmp(name.c_str(), L"winbox_hook32.dll") != 0 && _wcsicmp(name.c_str(), L"winbox_hook.dll") != 0) {
            std::vector<BYTE> code((size_t)m.RegionSize);
            if (ReadRemote(p, base, code.data(), code.size())) {
                NoteTimingCode(pid, code.data(), code.size(), name, base - allocBase);
                const std::wstring gate = Wow64(p) ? HeavensGateNote(code.data(), code.size()) : L"";
                if (!gate.empty() && done.insert(base).second)
                    SaveBytes(pid, L"memory", L"exit-scan image code with a Heaven's Gate", name + L"_" + Hex(base), code, base,
                              items, gate + L" in " + name);
            }
        }
        if (!IsExec(m.Protect) || _wcsicmp(name.c_str(), L"ntdll.dll") == 0 || _wcsicmp(name.c_str(), L"win32u.dll") == 0 ||
            _wcsicmp(name.c_str(), L"winbox_hook.dll") == 0 || _wcsicmp(name.c_str(), L"winbox_hook32.dll") == 0 ||
            IsOwn(pid, allocBase))  // own = patched by system code itself
            continue;  // ntdll / win32u: our own syscall hooks live there
        // Candidate pages: executable image pages no longer shared with the file mapping
        const size_t pages = (size_t)(m.RegionSize / 0x1000);
        if (!pages || pages > 16384)
            continue;
        std::vector<PSAPI_WORKING_SET_EX_INFORMATION> ws(pages);
        for (size_t i = 0; i < pages; ++i)
            ws[i].VirtualAddress = (PVOID)(base + i * 0x1000);
        if (!K32QueryWorkingSetEx(p, ws.data(), (DWORD)(ws.size() * sizeof(ws[0]))))
            continue;
        std::vector<uint64_t> candidates;
        for (const auto& w : ws)
            if (w.VirtualAttributes.Valid && !w.VirtualAttributes.Shared)
                candidates.push_back((uint64_t)w.VirtualAddress);
        if (candidates.empty())
            continue;
        // Confirm against the file: a private page is not proof (relocation, copy-on-write
        // by the loader); differing code bytes outside relocation sites are.
        FileImage disk(file);
        if (!disk.ok())
            continue;
        // addresses the sensor patched inside this image (the WoW64 syscall gate in wow64cpu.dll)
        if (auto it = own_.find(pid); it != own_.end())
            for (uint64_t a : it->second)
                if (a > allocBase && a < base + m.RegionSize)
                    disk.Exclude((uint32_t)(a - allocBase));
        size_t changedBytes = 0, changedPages = 0;
        uint32_t firstRva = 0;
        for (uint64_t page : candidates) {
            BYTE buf[0x1000];
            if (!ReadRemote(p, page, buf, sizeof(buf)))
                continue;
            uint32_t first = 0;
            const size_t d = disk.Diff((uint32_t)(page - allocBase), buf, sizeof(buf), &first);
            if (d) {
                if (!changedBytes)
                    firstRva = first;
                changedBytes += d;
                ++changedPages;
            }
        }
        if (!changedBytes)
            continue;
        std::vector<BYTE> data((size_t)m.RegionSize);
        if (!ReadRemote(p, base, data.data(), data.size()))
            continue;
        wchar_t at[32];
        swprintf_s(at, L"+0x%x", firstRva);
        SaveBytes(pid, L"memory", L"exit-scan modified image code", name + L"_" + Hex(allocBase + firstRva), data, base, items,
                  std::to_wstring(changedBytes) + L" code byte(s) on " + std::to_wstring(changedPages) + L" page(s) of " + name +
                      L" differ from the file, first at " + name + at +
                      L" (module stomping, inline patching, or hooks by other software)");
    }
    CloseHandle(p);
}

void Evidence::CollectDroppedFiles(std::vector<EvidenceItem>* items)
{
    std::lock_guard<std::mutex> lock(mu_);
    for (const wchar_t* sub : {L"\\fs", L"\\history"}) {
    const std::wstring root = dir_ + sub;
    const bool history = wcscmp(sub, L"\\history") == 0;
    std::vector<std::wstring> stack{root};
    while (!stack.empty()) {
        const std::wstring d = stack.back();
        stack.pop_back();
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((d + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE)
            continue;
        do {
            const std::wstring n = fd.cFileName;
            if (n == L"." || n == L"..")
                continue;
            const std::wstring full = d + L"\\" + n;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)
                continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                stack.push_back(full);
                continue;
            }
            EvidenceItem it;
            it.kind = L"file";
            it.path = full.substr(dir_.size() + 1);
            it.sha256 = Sha256File(full, &it.size);
            if (yara_ && it.size && it.size <= (32u << 20)) {
                std::string content;
                if (ReadWholeFile(full, &content))
                    it.yara = yara_->Scan((const BYTE*)content.data(), content.size());
            }
            if (!history) {  // planted by WinBox and left as it was: not the program's
                std::wstring low = full;
                for (wchar_t& c : low)
                    c = (wchar_t)towlower(c);
                auto pl = planted_.find(low);
                if (pl != planted_.end() && pl->second == it.sha256)
                    continue;
            }
            // virtual path: fs\C\x\y -> C:\x\y
            std::wstring rel = full.substr(root.size() + 1);
            if (history)
                it.note = rel;
            else if (rel.size() >= 1)
                it.note = rel.substr(0, 1) + L":" + rel.substr(1);
            std::string head;
            HANDLE f = CreateFileW(full.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                   OPEN_EXISTING, 0, nullptr);
            if (f != INVALID_HANDLE_VALUE) {
                std::vector<BYTE> b(1024);
                DWORD got = 0;
                ReadFile(f, b.data(), (DWORD)b.size(), &got, nullptr);
                b.resize(got);
                it.pe = LooksPe(b);
                CloseHandle(f);
            }
            std::wstring marker = dir_ + L"\\deleted\\" + rel;
            if (history)
                it.reason = L"earlier version (overwritten or re-created by the program)";
            else if (GetFileAttributesW(marker.c_str()) != INVALID_FILE_ATTRIBUTES)
                it.reason = L"deleted by the program (preserved)";
            else
                it.reason = L"created or modified";
            all_.push_back(it);
            if (items)
                items->push_back(it);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    }
}

std::vector<EvidenceItem> Evidence::All()
{
    std::lock_guard<std::mutex> lock(mu_);
    return all_;
}
