// vmpool.h - micro-VMs started ahead of need, for batch mode.
//
// A warm start takes seconds; for a batch of samples those seconds add up. The pool keeps up to
// `ready` VMs resumed with their agents connected while the analyses run, within a limit on how
// many exist at once (memory). A VM serves exactly one analysis and is then destroyed - never
// reused: the next sample gets a fresh one, as disposable as ever. Three failed starts in a row
// and the pool gives up (Take says why).
#pragma once
#include "microvm.h"

#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>

class VmPool {
public:
    using StartFn = std::function<bool(LiveVm*, std::wstring*)>;
    using StopFn = std::function<void(LiveVm&)>;
    // total: how many analyses will take a VM (no more are started); ready: how many to keep
    // waiting; maxAlive: VMs existing at once (waiting + in use).
    VmPool(StartFn start, StopFn stop, unsigned total, unsigned ready, unsigned maxAlive);
    ~VmPool();  // stops the VMs nobody took
    // Waits for a ready VM. false: the pool gave up (*error) or was asked for more than total.
    bool Take(LiveVm* vm, std::wstring* error);
    // The analysis is over: the VM is destroyed and its place given to a new one.
    void Done(LiveVm& vm);

    struct Stats {
        unsigned started = 0, failed = 0, stopped = 0, peakAlive = 0, taken = 0;
    };
    Stats GetStats();

    // How many VMs this machine can hold at once: free memory over what one uses, at least 1.
    static unsigned MemoryBudget(unsigned perVmMb = 2048, unsigned reserveMb = 2048);

private:
    void Fill();

    StartFn start_;
    StopFn  stop_;
    unsigned total_, readyTarget_, maxAlive_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<LiveVm> ready_;
    unsigned alive_ = 0, starting_ = 0, requested_ = 0, failedInRow_ = 0;
    bool closing_ = false, broken_ = false;
    std::wstring error_;
    Stats stats_;
    std::thread filler_;
};
