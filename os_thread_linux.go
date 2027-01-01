//go:build linux && !android && !ios_extension && !sidecar_http

package sidecar

import "runtime"

// Runs work on a goroutine of its own, locked to its thread. Left locked, the thread ends with the goroutine, and with it
// the namespaces it entered and the processes it made with a parent-death kill. Go never ends the program's first thread
// but parks it for good, so work doesn't get that one.
func goOnEndingThread(work func()) {
	go func() {
		runtime.LockOSThread()
		if !harnessMainThread() {
			work()
			return
		}
		// held until the other goroutine has its thread, which is another one then
		defer runtime.UnlockOSThread()
		held := make(chan struct{})
		go func() {
			runtime.LockOSThread()
			close(held)
			work()
		}()
		<-held
	}()
}
