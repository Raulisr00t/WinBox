// etw.cpp - see etw.h.
#include "etw.h"
#include "util.h"

#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <stdio.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "tdh.lib")

namespace {

// {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
const GUID kProcess = {0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}};
// {EDD08927-9CC4-4E65-B970-C2560FB5C289}
const GUID kFile = {0xedd08927, 0x9cc4, 0x4e65, {0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89}};
// {70EB4F03-C1DE-4F73-A051-33D13D5413BD}
const GUID kRegistry = {0x70eb4f03, 0xc1de, 0x4f73, {0xa0, 0x51, 0x33, 0xd1, 0x3d, 0x54, 0x13, 0xbd}};
// {7DD42A49-5329-4832-8DFD-43D979153A88}
const GUID kNetwork = {0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}};

constexpr size_t kMaxEvents = 200000;

// A named property of the event (TDH), as text or as a number.
bool Prop(EVENT_RECORD* r, const wchar_t* name, std::vector<BYTE>* out)
{
    PROPERTY_DATA_DESCRIPTOR d{(ULONGLONG)name, ULONG_MAX, 0};
    ULONG size = 0;
    if (TdhGetPropertySize(r, 0, nullptr, 1, &d, &size) != ERROR_SUCCESS || !size || size > 64 * 1024)
        return false;
    out->resize(size);
    return TdhGetProperty(r, 0, nullptr, 1, &d, size, out->data()) == ERROR_SUCCESS;
}

std::wstring PropText(EVENT_RECORD* r, const wchar_t* name)
{
    std::vector<BYTE> b;
    if (!Prop(r, name, &b) || b.size() < 2)
        return {};
    return std::wstring((const wchar_t*)b.data(), wcsnlen((const wchar_t*)b.data(), b.size() / 2));
}

uint64_t PropNum(EVENT_RECORD* r, const wchar_t* name)
{
    std::vector<BYTE> b;
    if (!Prop(r, name, &b))
        return 0;
    uint64_t v = 0;
    memcpy(&v, b.data(), b.size() < 8 ? b.size() : 8);
    return v;
}

void WINAPI Callback(EVENT_RECORD* r)
{
    if (r->UserContext)
        ((KernelView*)r->UserContext)->OnRecord(r);
}

std::wstring BaseOf(const std::wstring& p)
{
    const size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? p : p.substr(s + 1);
}

}  // namespace

std::vector<KernelProc> RanWithoutSensor(const std::vector<KernelProc>& procs, const std::function<bool(DWORD)>& seen)
{
    std::vector<KernelProc> out;
    for (const auto& p : procs) {
        std::wstring base = BaseOf(p.image);
        for (auto& c : base)
            c = (wchar_t)towlower(c);
        if (base == L"conhost.exe" || base == L"werfault.exe" || base == L"wermgr.exe")
            continue;  // Windows' own helpers
        if (p.images < 3)
            continue;  // never really ran (created suspended and killed, or still starting)
        if (!seen(p.pid))
            out.push_back(p);
    }
    return out;
}

bool KernelView::Start(DWORD rootPid, std::wstring* why)
{
    {
        std::lock_guard<std::mutex> l(mu_);
        tree_ = {rootPid};
        KernelProc root;
        root.pid = rootPid;
        procs_.push_back(root);
    }
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    start_ = GetTickCount64();
    name_ = L"WinBox-Kernel-" + RandomHex(4);
    props_.assign(sizeof(EVENT_TRACE_PROPERTIES) + (name_.size() + 1) * sizeof(wchar_t), 0);
    auto* p = (EVENT_TRACE_PROPERTIES*)props_.data();
    p->Wnode.BufferSize = (ULONG)props_.size();
    p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p->Wnode.ClientContext = 1;  // QPC
    p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p->BufferSize = 256;         // KB
    p->MinimumBuffers = 32;
    p->MaximumBuffers = 128;
    p->FlushTimer = 1;
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    TRACEHANDLE h = 0;
    const ULONG e = StartTraceW(&h, name_.c_str(), p);
    if (e != ERROR_SUCCESS) {
        *why = e == ERROR_ACCESS_DENIED ? L"needs administrator rights (the micro-VM's WinBox has them)"
                                        : L"no ETW session (" + std::to_wstring(e) + L")";
        return false;
    }
    session_ = h;
    struct { const GUID* g; ULONGLONG kw; } providers[] = {
        {&kProcess, 0x10 | 0x40},                              // PROCESS | IMAGE
        {&kFile, 0x10 | 0x80 | 0x400 | 0x800 | 0x1000},        // FILENAME | CREATE | DELETE_PATH | RENAME_SETLINK_PATH | CREATE_NEW_FILE
        {&kRegistry, 0xFFFFFFFF},                              // filtered to the tree and to writes below
        {&kNetwork, 0x10 | 0x20},                              // IPV4 | IPV6
    };
    for (const auto& pr : providers)
        EnableTraceEx2(h, pr.g, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, pr.kw, 0, 0, nullptr);
    EVENT_TRACE_LOGFILEW log{};
    log.LoggerName = name_.data();
    log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback = Callback;
    log.Context = this;
    trace_ = OpenTraceW(&log);
    if (trace_ == INVALID_PROCESSTRACE_HANDLE) {
        trace_ = 0;
        Stop();
        *why = L"cannot read the ETW session";
        return false;
    }
    thread_ = std::thread([this] {
        TRACEHANDLE t = trace_;
        ProcessTrace(&t, 1, nullptr, nullptr);
    });
    return true;
}

void KernelView::Stop()
{
    if (session_) {
        Sleep(1200);  // the last buffers (FlushTimer 1 s)
        ControlTraceW(session_, nullptr, (EVENT_TRACE_PROPERTIES*)props_.data(), EVENT_TRACE_CONTROL_STOP);
        session_ = 0;
    }
    if (trace_) {
        CloseTrace(trace_);
        trace_ = 0;
    }
    if (thread_.joinable())
        thread_.join();
}

bool KernelView::InTree(DWORD pid)
{
    return tree_.count(pid) != 0;
}

void KernelView::Add(DWORD pid, const char* kind, const std::wstring& detail)
{
    if (events_.size() >= kMaxEvents) {
        ++dropped_;
        return;
    }
    KernelEvent e;
    e.ms = GetTickCount64() - start_;
    e.pid = pid;
    e.kind = kind;
    e.detail = detail;
    events_.push_back(std::move(e));
}

void KernelView::OnRecord(void* rec)
{
    auto* r = (EVENT_RECORD*)rec;
    const GUID& g = r->EventHeader.ProviderId;
    const USHORT id = r->EventHeader.EventDescriptor.Id;
    std::lock_guard<std::mutex> l(mu_);
    if (IsEqualGUID(g, kProcess)) {
        const DWORD pid = (DWORD)PropNum(r, L"ProcessID");
        if (id == 1) {  // ProcessStart
            const DWORD ppid = (DWORD)PropNum(r, L"ParentProcessID");
            if (!InTree(ppid))
                return;
            tree_.insert(pid);
            KernelProc p;
            p.pid = pid;
            p.ppid = ppid;
            p.image = PropText(r, L"ImageName");
            procs_.push_back(p);
            Add(ppid, "process.start", std::to_wstring(pid) + L" " + p.image);
        } else if (id == 2 && InTree(pid)) {  // ProcessStop
            for (auto& p : procs_)
                if (p.pid == pid)
                    p.exited = true;
            Add(pid, "process.stop", L"");
        } else if (id == 5 && InTree(pid)) {  // ImageLoad
            const std::wstring image = PropText(r, L"ImageName");
            for (auto& p : procs_)
                if (p.pid == pid) {
                    ++p.images;
                    if (p.image.empty() && p.images == 1)
                        p.image = image;  // the root: its own image loads first
                }
            Add(pid, "image", image);
        }
        return;
    }
    const DWORD pid = r->EventHeader.ProcessId;
    if (IsEqualGUID(g, kFile)) {
        if (!InTree(pid))
            return;
        if (id == 12) {  // Create: only creating / overwriting dispositions
            const uint64_t options = PropNum(r, L"CreateOptions");
            const unsigned disposition = (unsigned)(options >> 24) & 0xFF;
            if (disposition != 1)  // FILE_OPEN: a read or an open of an existing file
                Add(pid, "file.create", PropText(r, L"FileName"));
        } else if (id == 30) {
            Add(pid, "file.new", PropText(r, L"FileName"));
        } else if (id == 26) {
            Add(pid, "file.delete", PropText(r, L"FilePath"));
        } else if (id == 27) {
            Add(pid, "file.rename", PropText(r, L"FilePath"));
        }
    } else if (IsEqualGUID(g, kRegistry)) {
        if (!InTree(pid))
            return;
        if (id == 1)
            Add(pid, "reg.createkey", PropText(r, L"RelativeName"));
        else if (id == 3)
            Add(pid, "reg.deletekey", PropText(r, L"KeyName"));
        else if (id == 5)
            Add(pid, "reg.setvalue", PropText(r, L"KeyName") + L"\\" + PropText(r, L"ValueName"));
        else if (id == 6)
            Add(pid, "reg.deletevalue", PropText(r, L"KeyName") + L"\\" + PropText(r, L"ValueName"));
    } else if (IsEqualGUID(g, kNetwork)) {
        const DWORD owner = (DWORD)PropNum(r, L"PID");
        if (!InTree(owner) || (id != 12 && id != 28))  // TCP connect, IPv4 / IPv6
            return;
        std::vector<BYTE> addr;
        std::wstring text;
        if (Prop(r, L"daddr", &addr)) {
            wchar_t b[64] = L"";
            if (addr.size() == 4)
                swprintf_s(b, L"%u.%u.%u.%u", addr[0], addr[1], addr[2], addr[3]);
            else if (addr.size() == 16)
                for (int i = 0; i < 16; i += 2)
                    swprintf_s(b + wcslen(b), _countof(b) - wcslen(b), L"%s%x", i ? L":" : L"", (addr[i] << 8) | addr[i + 1]);
            text = b;
        }
        const unsigned port = (unsigned)PropNum(r, L"dport");
        Add(owner, "net.connect", text + L":" + std::to_wstring(((port & 0xFF) << 8) | (port >> 8)));
    }
}

std::vector<KernelProc> KernelView::Processes()
{
    std::lock_guard<std::mutex> l(mu_);
    return procs_;
}

std::vector<KernelEvent> KernelView::Events()
{
    std::lock_guard<std::mutex> l(mu_);
    return events_;
}

void KernelView::WriteJsonl(const std::wstring& path)
{
    std::lock_guard<std::mutex> l(mu_);
    std::string out;
    for (const auto& e : events_)
        out += "{\"ms\":" + std::to_string(e.ms) + ",\"pid\":" + std::to_string(e.pid) + ",\"kind\":\"" + e.kind + "\",\"detail\":" +
               JsonStr(e.detail) + "}\n";
    if (dropped_)
        out += "{\"kind\":\"dropped\",\"count\":" + std::to_string(dropped_) + "}\n";
    WriteWholeFile(path, out.data(), out.size());
}
