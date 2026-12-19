//go:build windows && !ios_extension && !sidecar_http

// Native notification handles are level-triggered. Alternate low and
// recovery events to avoid spinning while the host remains under pressure.
package sidecar

import (
	"golang.org/x/sys/windows"
	"unsafe"
)

// The two MEMORY_RESOURCE_NOTIFICATION_TYPE values are low (0) and high (1).
func harnessWindowsNotification(high bool) windows.Handle {
	var kind uintptr
	if high {
		kind = 1
	}
	create := windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateMemoryResourceNotification")
	handle, _, _ := create.Call(kind)
	return windows.Handle(handle)
}

// The periodic observation clears a brake only after checking whether the
// operating system still reports low physical memory.
func harnessWindowsPressure() bool {
	handle := harnessWindowsNotification(false)
	if handle == 0 {
		return false
	}
	defer windows.CloseHandle(handle)
	var active uint32
	query := windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryMemoryResourceNotification")
	ok, _, _ := query.Call(uintptr(handle), uintptr(unsafe.Pointer(&active)))
	return ok != 0 && active != 0
}

// The first handle always belongs to the subscription's stop request,
// which takes priority even when a pressure transition is simultaneous.
func openHarnessPressure(notify func()) *harnessPressureWatch {
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil
	}
	low := harnessWindowsNotification(false)
	high := harnessWindowsNotification(true)
	release := func() {
		for _, handle := range []windows.Handle{low, high, stop} {
			if handle != 0 {
				windows.CloseHandle(handle)
			}
		}
	}
	if low == 0 || high == 0 {
		release()
		return nil
	}
	return newHarnessPressureWatch(func() {
		active := false
		for {
			next := low
			if active {
				next = high
			}
			event, err := windows.WaitForMultipleObjects([]windows.Handle{stop, next}, false, windows.INFINITE)
			if err != nil || event != windows.WAIT_OBJECT_0+1 {
				return
			}
			active = !active
			if active {
				notify()
			}
		}
	}, func() { windows.SetEvent(stop) }, release)
}
