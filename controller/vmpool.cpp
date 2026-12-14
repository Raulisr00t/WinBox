// vmpool.cpp - see vmpool.h.
#include "vmpool.h"

#include <windows.h>
#include <algorithm>

VmPool::VmPool(StartFn start, StopFn stop, unsigned total, unsigned ready, unsigned maxAlive)
    : start_(std::move(start)), stop_(std::move(stop)), total_(total), readyTarget_((std::max)(1u, ready)),
      maxAlive_((std::max)(1u, maxAlive))
{
    filler_ = std::thread([this] { Fill(); });
}

VmPool::~VmPool()
{
    {
        std::lock_guard<std::mutex> l(mu_);
        closing_ = true;
    }
    cv_.notify_all();
    if (filler_.joinable())
        filler_.join();
    std::deque<LiveVm> left;
    {
        std::lock_guard<std::mutex> l(mu_);
        left.swap(ready_);
    }
    for (auto& v : left) {
        stop_(v);
        std::lock_guard<std::mutex> l(mu_);
        --alive_;
        ++stats_.stopped;
    }
}

void VmPool::Fill()
{
    for (;;) {
        {
            std::unique_lock<std::mutex> l(mu_);
            // another VM only if one is still wanted, there is room, and fewer than `ready` wait
            cv_.wait(l, [&] {
                return closing_ || broken_ ||
                       (stats_.started + starting_ < total_ && alive_ < maxAlive_ && ready_.size() + starting_ < readyTarget_);
            });
            if (closing_ || broken_)
                return;
            ++starting_;
            ++alive_;
            stats_.peakAlive = (std::max)(stats_.peakAlive, alive_);
        }
        LiveVm v;
        std::wstring err;
        const bool ok = start_(&v, &err);
        {
            std::lock_guard<std::mutex> l(mu_);
            --starting_;
            if (ok) {
                v.pooled = true;
                ready_.push_back(std::move(v));
                ++stats_.started;
                failedInRow_ = 0;
            } else {
                --alive_;
                ++stats_.failed;
                if (++failedInRow_ >= 3) {
                    broken_ = true;
                    error_ = L"the micro-VM did not start three times in a row: " + err;
                }
            }
        }
        cv_.notify_all();
    }
}

bool VmPool::Take(LiveVm* vm, std::wstring* error)
{
    std::unique_lock<std::mutex> l(mu_);
    if (requested_ >= total_) {
        *error = L"more VMs taken than the pool was made for";
        return false;
    }
    ++requested_;
    cv_.wait(l, [&] { return !ready_.empty() || broken_ || closing_; });
    if (ready_.empty()) {
        *error = broken_ ? error_ : L"the pool is closing";
        return false;
    }
    *vm = std::move(ready_.front());
    ready_.pop_front();
    ++stats_.taken;
    cv_.notify_all();  // a place in the queue is free: the filler can start the next one
    return true;
}

void VmPool::Done(LiveVm& vm)
{
    stop_(vm);  // never reused
    {
        std::lock_guard<std::mutex> l(mu_);
        --alive_;
        ++stats_.stopped;
    }
    cv_.notify_all();
}

VmPool::Stats VmPool::GetStats()
{
    std::lock_guard<std::mutex> l(mu_);
    return stats_;
}

unsigned VmPool::MemoryBudget(unsigned perVmMb, unsigned reserveMb)
{
    MEMORYSTATUSEX m{sizeof(m)};
    if (!GlobalMemoryStatusEx(&m))
        return 1;
    const unsigned long long freeMb = m.ullAvailPhys >> 20;
    if (freeMb <= reserveMb + perVmMb)
        return 1;
    return (unsigned)(std::min<unsigned long long>)(16, (freeMb - reserveMb) / perVmMb);
}
