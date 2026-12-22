//go:build windows && !ios_extension && !sidecar_http

// Background mode lowers memory and disk priority as well as CPU use.
package sidecar

import "golang.org/x/sys/windows"

// Windows doesn't say which thread is the process's first.
func harnessMainThread() bool { return false }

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
