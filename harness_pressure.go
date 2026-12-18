//go:build !ios_extension && !sidecar_http

// A platform notification is a brake between reports. Subscriptions live
// for the union of the active prompts on this local scheduler.
package sidecar

import "sync"

// Native events are out of band. Interrupt the system call, then join
// the event worker before returning any descriptors to the operating system.
type harnessPressureWatch struct {
	workers   sync.WaitGroup
	interrupt func()
	release   func()
}

// Start only after all the descriptors, including cancellation, are valid.
func newHarnessPressureWatch(loop, interrupt, release func()) *harnessPressureWatch {
	watch := &harnessPressureWatch{interrupt: interrupt, release: release}
	watch.workers.Go(loop)
	return watch
}

// Teardown has a separate wakeup so it works on an idle host.
func (self *harnessPressureWatch) close() {
	if self == nil {
		return
	}
	self.interrupt()
	self.workers.Wait()
	self.release()
}

// Never hold the placement lock while subscribing or joining. Neither
// an attached host nor a caller-supplied report can install a local signal.
func (self *HarnessHostPool) watchPressure() func() {
	self.pressureLock.Lock()
	defer self.pressureLock.Unlock()
	if self.pressureUsers == 0 {
		for id, source := range self.sources {
			if source.Local && source.openPressure != nil {
				self.pressureWatch = source.openPressure(func() { self.pressure(id, true) })
			}
		}
	}
	self.pressureUsers++
	return sync.OnceFunc(func() {
		self.pressureLock.Lock()
		defer self.pressureLock.Unlock()
		self.pressureUsers--
		if self.pressureUsers == 0 {
			self.pressureWatch.close()
			self.pressureWatch = nil
		}
	})
}
