// batch.cpp - many samples, several at a time:  winbox --batch <folder | list.txt> [--jobs N]
//
// Every sample runs in a child winbox.exe of its own (own session folder, AppContainer, pipe,
// desktop, fake internet), N at a time, without windows. Results are cached by SHA-256: a sample
// already analysed in the output folder is not run again. When all are done, batch.json and
// batch.html list every sample with its verdict, score and report.
#include "microvm.h"
#include "vmpool.h"
#include <atomic>
#include <mutex>
#include <thread>
#include "batch.h"
#include "util.h"
#include <windows.h>
#include <algorithm>
#include <map>
#include <stdio.h>

namespace {

struct Item {
    std::wstring path, sha, sessionDir;
    bool         cached = false;
    HANDLE       process = nullptr;
    DWORD        exitCode = 0;
    int          score = -1;
    std::wstring verdict, error;
    ULONGLONG    started = 0, ms = 0;
};

bool Analysable(const std::wstring& name)
{
    static const wchar_t* const kExt[] = {L".exe", L".com", L".scr", L".bat", L".cmd", L".ps1", L".vbs", L".js", L".hta", L".msi"};
    const size_t dot = name.rfind(L'.');
    if (dot == std::wstring::npos)
        return false;
    for (const wchar_t* e : kExt)
        if (_wcsicmp(name.c_str() + dot, e) == 0)
            return true;
    return false;
}

std::vector<std::wstring> Inputs(const std::wstring& input)
{
    std::vector<std::wstring> out;
    const DWORD a = GetFileAttributesW(input.c_str());
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW((input + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && Analysable(fd.cFileName))
                    out.push_back(input + L"\\" + fd.cFileName);
            while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    } else {  // a text file: one path per line
        std::string text;
        if (ReadWholeFile(input, &text)) {
            size_t p = 0;
            while (p < text.size()) {
                size_t e = text.find('\n', p);
                std::string line = text.substr(p, e == std::string::npos ? std::string::npos : e - p);
                p = e == std::string::npos ? text.size() : e + 1;
                while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
                    line.pop_back();
                if (!line.empty() && line[0] != '#')
                    out.push_back(FullPath(WideFromUtf8(line)));
            }
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

// score / label out of a report.json (written by this program: a simple search is enough)
void ReadVerdict(Item& it)
{
    std::string j;
    if (!ReadWholeFile(it.sessionDir + L"\\report.json", &j)) {
        it.error = L"no report";
        return;
    }
    const size_t v = j.find("\"verdict\":{\"score\":");
    if (v == std::string::npos)
        return;
    it.score = atoi(j.c_str() + v + 19);
    const size_t l = j.find("\"label\":\"", v);
    if (l != std::string::npos) {
        const size_t e = j.find('"', l + 9);
        it.verdict = WideFromUtf8(j.substr(l + 9, e - l - 9));
    }
}

std::wstring Quote(const std::wstring& s) { return L"\"" + s + L"\""; }

}  // namespace

int RunBatch(const std::wstring& input, int jobs, const std::wstring& outDir, const std::vector<std::wstring>& passArgs,
             const std::wstring& winboxExe)
{
    std::vector<std::wstring> files = Inputs(input);
    if (files.empty()) {
        fwprintf(stderr, L"winbox: nothing to analyse in %ls\n", input.c_str());
        return 2;
    }
    CreateDirs(outDir);
    if (jobs < 1)
        jobs = 1;
    std::vector<Item> items;
    for (const auto& f : files) {
        Item it;
        it.path = f;
        it.sha = Sha256File(f);
        if (it.sha.empty()) {
            it.error = L"unreadable";
            items.push_back(it);
            continue;
        }
        it.sessionDir = outDir + L"\\" + it.sha.substr(0, 16) + L"_" + BaseName(f);
        it.cached = GetFileAttributesW((it.sessionDir + L"\\report.json").c_str()) != INVALID_FILE_ATTRIBUTES;
        items.push_back(it);
    }
    wprintf(L"WinBox batch: %zu samples, %d at a time -> %ls\n", items.size(), jobs, outDir.c_str());

    // children: hidden, their console output to <session>.log
    HANDLE job = CreateJobObjectW(nullptr, nullptr);  // Ctrl+C / exit: the children go too
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};
    lim.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(job, JobObjectExtendedLimitInformation, &lim, sizeof(lim));
    size_t next = 0, running = 0, done = 0;
    std::vector<size_t> active;

    // ---- with WinBox's micro-VM: a pool of VMs started ahead of need, one fresh VM per sample
    // (vmpool.h); the analyses run through the unprivileged session process, as single runs do
    MicroVm vm;
    if (!GetEnvironmentVariableW(L"WINBOX_NO_VM", nullptr, 0) && std::find(passArgs.begin(), passArgs.end(), L"--no-vm") == passArgs.end())
        vm = DetectMicroVm();
    if (vm.Available()) {
        std::vector<size_t> todo;
        for (size_t i = 0; i < items.size(); ++i) {
            Item& it = items[i];
            if (it.error.empty() && !it.cached) {
                todo.push_back(i);
                continue;
            }
            if (it.cached)
                ReadVerdict(it);
            ++done;
            wprintf(L"  [%zu/%zu] %-40ls %ls\n", done, items.size(), BaseName(it.path).c_str(), it.cached ? L"cached" : it.error.c_str());
        }
        unsigned timeout = 120;  // unattended: every sample gets two minutes
        const auto t = std::find(passArgs.begin(), passArgs.end(), L"--timeout");
        if (t != passArgs.end() && t + 1 != passArgs.end())
            timeout = (unsigned)_wtoi((t + 1)->c_str());
        const unsigned maxAlive = (std::min)((unsigned)jobs * 2, VmPool::MemoryBudget());
        const unsigned parallel = (std::min)((unsigned)jobs, maxAlive);
        const std::wstring vmDir = outDir + L"\\.microvm";
        CreateDirs(vmDir);
        wprintf(L"  micro-VMs: %u analyses at a time, up to %u VMs at once (memory), each used once\n", parallel, maxAlive);
        if (!todo.empty()) {
            VmPool pool([&](LiveVm* v, std::wstring* e) { return StartMicroVm(vm, vmDir, v, e); }, [](LiveVm& v) { StopMicroVm(v); },
                        (unsigned)todo.size(), parallel, maxAlive);
            std::mutex printMu;
            std::atomic<size_t> cursor{0};
            const std::wstring exeDir = DirName(winboxExe);
            auto worker = [&] {
                for (;;) {
                    const size_t k = cursor++;
                    if (k >= todo.size())
                        return;
                    Item& it = items[todo[k]];
                    CreateDirs(it.sessionDir);
                    HANDLE log = CreateFileW((it.sessionDir + L".log").c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, 0, nullptr);
                    it.started = GetTickCount64();
                    LiveVm v;
                    std::wstring err;
                    int code = -1;
                    if (pool.Take(&v, &err)) {
                        bool isolated = false;
                        code = RunAgentSessionIsolated(v.socket, "", exeDir, it.path, {}, timeout, it.sessionDir, true, false, &err, &isolated,
                                                       log == INVALID_HANDLE_VALUE ? nullptr : log);
                        pool.Done(v);
                        WriteMicroVmJson(vm, v, it.sessionDir, code, err);
                    }
                    if (log != INVALID_HANDLE_VALUE)
                        CloseHandle(log);
                    it.ms = GetTickCount64() - it.started;
                    it.exitCode = (DWORD)code;
                    if (!err.empty())
                        it.error = err;
                    ReadVerdict(it);
                    std::lock_guard<std::mutex> l(printMu);
                    ++done;
                    wprintf(L"  [%zu/%zu] %-40ls %3d/100  %ls  (%llu s, micro-VM)\n", done, items.size(), BaseName(it.path).c_str(),
                            it.score < 0 ? 0 : it.score, it.verdict.empty() ? it.error.c_str() : it.verdict.c_str(), it.ms / 1000);
                }
            };
            std::vector<std::thread> workers;
            for (unsigned w = 0; w < parallel; ++w)
                workers.emplace_back(worker);
            for (auto& w : workers)
                w.join();
            const auto st = pool.GetStats();
            wprintf(L"  micro-VMs: %u started, %u failed, at most %u at once\n", st.started, st.failed, st.peakAlive);
        }
        RemoveDirectoryW(vmDir.c_str());
        next = items.size();  // nothing left for the child processes below
    }
    for (;;) {
        while (running < (size_t)jobs && next < items.size()) {
            Item& it = items[next++];
            if (!it.error.empty() || it.cached) {
                if (it.cached)
                    ReadVerdict(it);
                ++done;
                wprintf(L"  [%zu/%zu] %-40ls %ls\n", done, items.size(), BaseName(it.path).c_str(),
                        it.cached ? L"cached" : it.error.c_str());
                continue;
            }
            std::wstring cmd = Quote(winboxExe) + L" --same-console --plain-console -q --session-dir " + Quote(it.sessionDir);
            if (std::find(passArgs.begin(), passArgs.end(), L"--timeout") == passArgs.end())
                cmd += L" --timeout 120";  // unattended: every sample gets two minutes
            for (const auto& a : passArgs)
                cmd += L" " + Quote(a);
            cmd += L" " + Quote(it.path);
            SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
            CreateDirs(DirName(it.sessionDir));
            HANDLE log = CreateFileW((it.sessionDir + L".log").c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, 0, nullptr);
            STARTUPINFOW si{sizeof(si)};
            si.dwFlags = STARTF_USESTDHANDLES;
            si.hStdOutput = si.hStdError = log;
            si.hStdInput = nullptr;
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(winboxExe.c_str(), cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr,
                               nullptr, &si, &pi)) {
                AssignProcessToJobObject(job, pi.hProcess);
                ResumeThread(pi.hThread);
                CloseHandle(pi.hThread);
                it.process = pi.hProcess;
                it.started = GetTickCount64();
                active.push_back(next - 1);
                ++running;
            } else {
                it.error = L"could not start (" + std::to_wstring(GetLastError()) + L")";
                ++done;
            }
            if (log != INVALID_HANDLE_VALUE)
                CloseHandle(log);
        }
        if (active.empty())
            break;
        std::vector<HANDLE> hs;
        for (size_t i : active)
            hs.push_back(items[i].process);
        const DWORD w = WaitForMultipleObjects((DWORD)hs.size(), hs.data(), FALSE, INFINITE);
        if (w >= WAIT_OBJECT_0 + hs.size())
            break;
        const size_t idx = active[w - WAIT_OBJECT_0];
        Item& it = items[idx];
        GetExitCodeProcess(it.process, &it.exitCode);
        CloseHandle(it.process);
        it.process = nullptr;
        it.ms = GetTickCount64() - it.started;
        active.erase(active.begin() + (w - WAIT_OBJECT_0));
        --running;
        ++done;
        ReadVerdict(it);
        wprintf(L"  [%zu/%zu] %-40ls %3d/100  %ls  (%llu s)\n", done, items.size(), BaseName(it.path).c_str(), it.score < 0 ? 0 : it.score,
                it.verdict.empty() ? it.error.c_str() : it.verdict.c_str(), it.ms / 1000);
    }
    CloseHandle(job);

    // ---- batch.json / batch.html
    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) { return a.score > b.score; });
    std::string j = "{\"tool\":\"WinBox\",\"samples\":[\n";
    std::wstring h = L"<!doctype html><html><head><meta charset=utf-8><title>WinBox batch</title><style>"
                     L"body{font:14px Segoe UI,system-ui,sans-serif;margin:24px;background:#fafafa;color:#222}"
                     L"table{border-collapse:collapse;background:#fff}td,th{padding:6px 12px;border-bottom:1px solid #ddd;text-align:left}"
                     L".h{color:#b00020;font-weight:600}.m{color:#b26a00;font-weight:600}.l{color:#2e7d32}code{font-size:12px;color:#555}"
                     L"@media(prefers-color-scheme:dark){body{background:#1c1c1e;color:#eee}table{background:#2a2a2c}td,th{border-color:#444}code{color:#aaa}}"
                     L"</style></head><body><h1>WinBox batch</h1><table><tr><th>score</th><th>verdict</th><th>sample</th><th>sha256</th><th>report</th></tr>";
    for (size_t i = 0; i < items.size(); ++i) {
        const Item& it = items[i];
        const std::wstring rel = it.sessionDir.empty() ? L"" : it.sessionDir.substr(outDir.size() + 1) + L"\\report.html";
        j += std::string(i ? ",\n" : "") + "{\"sample\":" + JsonStr(it.path) + ",\"sha256\":" + JsonStr(it.sha) +
             ",\"score\":" + std::to_string(it.score) + ",\"verdict\":" + JsonStr(it.verdict) + ",\"cached\":" +
             (it.cached ? "true" : "false") + ",\"session\":" + JsonStr(it.sessionDir) + ",\"error\":" + JsonStr(it.error) + "}";
        const wchar_t* cls = it.score >= 50 ? L"h" : it.score >= 20 ? L"m" : L"l";
        h += L"<tr><td class=" + std::wstring(cls) + L">" + std::to_wstring(it.score < 0 ? 0 : it.score) + L"</td><td class=" + cls + L">" +
             HtmlEscape(it.verdict.empty() ? it.error : it.verdict) + L"</td><td>" + HtmlEscape(BaseName(it.path)) + L"</td><td><code>" +
             HtmlEscape(it.sha) + L"</code></td><td>" + (rel.empty() ? L"" : L"<a href=\"" + HtmlEscape(rel) + L"\">report</a>") + L"</td></tr>";
    }
    j += "\n]}\n";
    h += L"</table></body></html>";
    WriteWholeFile(outDir + L"\\batch.json", j.data(), j.size());
    const std::string hu = Utf8(h);
    WriteWholeFile(outDir + L"\\batch.html", hu.data(), hu.size());
    wprintf(L"\nbatch report: %ls\\batch.html\n", outDir.c_str());
    return 0;
}
