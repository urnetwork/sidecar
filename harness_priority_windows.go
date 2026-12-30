//go:build windows && !ios_extension && !sidecar_http

// Background mode lowers memory and disk priority as well as CPU use.
package sidecar

import "golang.org/x/sys/windows"

// Windows doesn't say which thread is the process's first.
func harnessMainThread() bool { return false }

// Windows ends background mode only on the thread that is in it, so no
// thread is named here.
func harnessCurrentThread() uintptr { return 0 }

// Lifts nothing: only the lowered thread itself could end its background mode.
func harnessLiftThread(thread uintptr) func() { return nil }

// Raises nothing: a lowered thread here stays in background mode to its exit.
func harnessRaiseThread() {}

// THREAD_MODE_BACKGROUND_BEGIN takes a pseudo-handle to the calling
// thread. Explicitly select BELOW_NORMAL or IDLE for its CPU requests.
func harnessInstallPriority(priority harnessWorkPriority) {
	set := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadPriority")
	handle := uintptr(windows.CurrentThread())
	set.Call(handle, 0x00010000)
	level := int32(-1)
	if priority == harnessBackground {
		level = -15
	}
	set.Call(handle, uintptr(level))
}
