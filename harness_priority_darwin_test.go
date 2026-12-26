//go:build darwin && !ios && !ios_extension && !sidecar_http

package sidecar

// The lowered priority of a thread on a Mac (harness_priority_darwin.go).

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// DUE-22. A call that comes to the process's first thread is lowered on another one. The system names the first thread
// that asks as that one, so the call comes to it whatever the scheduler does.
func TestHarnessPriorityMovesOffTheFirstThread(t *testing.T) {
	system := harnessDarwinMain
	t.Cleanup(func() { harnessDarwinMain = system })
	var first atomic.Uintptr
	harnessDarwinMain = func() func() int32 {
		return func() int32 {
			thread := harnessCurrentThread()
			first.CompareAndSwap(0, thread)
			if first.Load() == thread {
				return 1
			}
			return 0
		}
	}
	var lowered uintptr
	harnessPriorityWorker(harnessUtility, func() { lowered = harnessCurrentThread() })
	if first.Load() == 0 || lowered == 0 || lowered == first.Load() {
		t.Fatalf("the call was lowered on thread %x, and the first thread is %x", lowered, first.Load())
	}
}

// DUE-22: a thread ends with the lowered call it ran, all but the process's
// first, which would stay lowered as long as the process. None is run there.
func TestHarnessPriorityNotOnTheMainThread(t *testing.T) {
	if harnessDarwinMain() == nil {
		t.Fatal("the system has no pthread_main_np")
	}
	var calls sync.WaitGroup
	var ran, onMain atomic.Int64
	for range 2000 {
		calls.Go(func() {
			harnessPriorityWorker(harnessUtility, func() {
				ran.Add(1)
				if harnessMainThread() {
					onMain.Add(1)
				}
			})
		})
	}
	calls.Wait()
	if ran.Load() != 2000 || onMain.Load() != 0 {
		t.Fatalf("of %d lowered calls %d ran on the main thread", ran.Load(), onMain.Load())
	}
}

// DUE-22: on a Mac the first pass runs at utility and later work at
// background, and the caller's own thread keeps its class.
func TestHarnessPriorityDarwinQos(t *testing.T) {
	var class func() uint32
	if !harnessDarwinFunctions(listenersLibSystemPath, map[string]any{"qos_class_self": &class}) {
		t.Fatal("the system has no qos_class_self")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	own := class()
	for _, check := range []struct {
		priority harnessWorkPriority
		want     uint32
	}{
		{priority: harnessFullSpeed, want: own},
		{priority: harnessUtility, want: 0x11},
		{priority: harnessBackground, want: 0x09},
	} {
		var got uint32
		harnessPriorityWorker(check.priority, func() { got = class() })
		if got != check.want {
			t.Fatalf("priority %d ran at class %#x, want %#x", check.priority, got, check.want)
		}
		if after := class(); after != own {
			t.Fatalf("priority %d left its caller at class %#x, want %#x", check.priority, after, own)
		}
	}
}

// Answers whether the calling thread runs at the lowest class, by its base
// priority in the scheduler: 4 at background and 20 or more above it. The
// class the thread asked for stays the same under a lift.
func testLowestPriority(t *testing.T) func() bool {
	t.Helper()
	// thread_extended_info of the system's thread_info.h
	type extendedInfo struct {
		user, system                                             uint64
		usage, policy, state, flags, sleep, current, base, limit int32
		name                                                     [64]byte
	}
	var self func() uintptr
	var port func(uintptr) uint32
	var read func(uint32, uint32, *extendedInfo, *uint32) int32
	if !harnessDarwinFunctions(listenersLibSystemPath, map[string]any{
		"pthread_self": &self, "pthread_mach_thread_np": &port, "thread_info": &read,
	}) {
		t.Fatal("the system has no thread_info")
	}
	return func() bool {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		found := extendedInfo{}
		// THREAD_EXTENDED_INFO, and its size in words of 32 bits
		count := uint32(28)
		return read(port(self()), 5, &found, &count) == 0 && found.base <= 4
	}
}
