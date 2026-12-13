//go:build windows

package main

import (
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	modkernel32          = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess      = modkernel32.NewProc("OpenProcess")
	procCloseHandle      = modkernel32.NewProc("CloseHandle")
	modpsapi             = syscall.NewLazyDLL("psapi.dll")
	procGetProcessMemory = modpsapi.NewProc("GetProcessMemoryInfo")
	processQueryLimited  = uintptr(0x1000)
)

type processMemoryCounters struct {
	Cb                      uint32
	PageFaultCount          uint32
	PeakWorkingSetSize      uintptr
	WorkingSetSize          uintptr
	QuotaPeakPagedPoolUsage uintptr
	QuotaPagedPoolUsage     uintptr
	QuotaPeakNonPagedPool   uintptr
	QuotaNonPagedPoolUsage  uintptr
	PagefileUsage           uintptr
	PeakPagefileUsage       uintptr
}

// processMemory returns the current and peak working set of pid in bytes.
// PROCESS_QUERY_LIMITED_INFORMATION is enough for GetProcessMemoryInfo on
// Windows 10; no debug or VM-read right is needed.
func processMemory(pid int) (workingSet, peakWorkingSet uint64, err error) {
	handle, _, callErr := procOpenProcess.Call(processQueryLimited, 0, uintptr(uint32(pid)))
	if handle == 0 {
		return 0, 0, callErr
	}
	defer procCloseHandle.Call(handle)
	var counters processMemoryCounters
	counters.Cb = uint32(unsafe.Sizeof(counters))
	ok, _, callErr := procGetProcessMemory.Call(handle, uintptr(unsafe.Pointer(&counters)), uintptr(counters.Cb))
	if ok == 0 {
		if errno, isErrno := callErr.(syscall.Errno); !isErrno || errno == 0 {
			return 0, 0, syscall.EINVAL
		}
		return 0, 0, callErr
	}
	return uint64(counters.WorkingSetSize), uint64(counters.PeakWorkingSetSize), nil
}

type rssSampler struct {
	pid  int
	stop chan struct{}
	done chan struct{}
	mu   sync.Mutex
	last uint64
	peak uint64
}

func startRSSSampler(pid int) *rssSampler {
	sampler := &rssSampler{pid: pid, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(sampler.done)
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-sampler.stop:
				return
			case <-ticker.C:
				workingSet, peak, err := processMemory(sampler.pid)
				if err != nil {
					continue
				}
				sampler.mu.Lock()
				sampler.last = workingSet
				if peak > sampler.peak {
					sampler.peak = peak
				}
				if workingSet > sampler.peak {
					sampler.peak = workingSet
				}
				sampler.mu.Unlock()
			}
		}
	}()
	return sampler
}

// stopRSSSampler stops the sampling loop and returns (peak, last) in bytes.
func stopRSSSampler(sampler *rssSampler) (uint64, uint64) {
	if sampler == nil {
		return 0, 0
	}
	close(sampler.stop)
	<-sampler.done
	sampler.mu.Lock()
	defer sampler.mu.Unlock()
	return sampler.peak, sampler.last
}
