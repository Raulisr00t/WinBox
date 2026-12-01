// evidence.cpp - memory dumps, AMSI content and dropped files.
#include "evidence.h"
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
        auto* nt = (const IMAGE_NT_HEADERS64*)(f + lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            nt->OptionalHeader.SizeOfImage > (512u << 20))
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
        nt = (const IMAGE_NT_HEADERS64*)(view_ + lfanew);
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
        LoadDynamicRelocations(nt);
    }
    bool ok() const { return view_ != nullptr; }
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
    void LoadDynamicRelocations(const IMAGE_NT_HEADERS64* nt)
    {
        const IMAGE_DATA_DIRECTORY& lc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
        if (!lc.VirtualAddress || lc.VirtualAddress + sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64) > size_)
            return;
        auto* cfg = (const IMAGE_LOAD_CONFIG_DIRECTORY64*)(view_ + lc.VirtualAddress);
        if (cfg->Size < offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, DynamicValueRelocTableSection) + sizeof(WORD) ||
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
        while (p + 12 <= end) {  // IMAGE_DYNAMIC_RELOCATION64 { ULONGLONG Symbol; DWORD BaseRelocSize; }
            const ULONGLONG symbol = *(const ULONGLONG*)p;
            const DWORD relocSize = *(const DWORD*)(p + 8);
            const BYTE* b = p + 12;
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
    bool Patched(uint32_t rva) const { return patched_.count(rva) != 0; }

    std::vector<BYTE>  image_;
    const BYTE*        view_ = nullptr;
    size_t             size_ = 0;
    std::set<uint32_t> patched_;
};

}  // namespace

void Evidence::Init(const std::wstring& sessionDir)
{
    dir_ = sessionDir;
    evidenceDir_ = sessionDir + L"\\evidence";
    CreateDirs(evidenceDir_ + L"\\memory");
    CreateDirs(evidenceDir_ + L"\\scripts");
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
    return SaveBytes(pid, L"memory", reason, Hex(base), data, base, items, note);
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

        if (!IsExec(m.Protect) || _wcsicmp(name.c_str(), L"ntdll.dll") == 0 || _wcsicmp(name.c_str(), L"win32u.dll") == 0 ||
            _wcsicmp(name.c_str(), L"winbox_hook.dll") == 0 || IsOwn(pid, allocBase))  // own = patched by system code itself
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
