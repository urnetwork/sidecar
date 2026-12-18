//go:build !ios_extension && !sidecar_http

// A losing stream can close on cancellation before the transport reports
// usage. The transport and the caller rendezvous on this single settlement.
// The ordinary usage observer still receives each provider report directly.

package sidecar

import "sync"

// The final provider report and an optional canceled-stream settlement.
type inferTurnCharge struct {
	stateLock sync.Mutex
	usage     *InferUsage
	finished  bool
	settle    func(*InferUsage)
}

// Own the newest cumulative report independently of the event producer.
func (self *inferTurnCharge) record(usage *InferUsage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copy := *usage
	self.usage = &copy
}

// Publish transport completion before invoking a waiting settlement.
func (self *inferTurnCharge) finish() {
	self.stateLock.Lock()
	self.finished = true
	settle, usage := self.settle, self.usage
	self.settle = nil
	self.stateLock.Unlock()
	if settle != nil {
		settle(usage)
	}
}

// Settle now if the transport ended first, otherwise leave one callback.
func (self *inferTurnCharge) discard(settle func(*InferUsage)) {
	self.stateLock.Lock()
	if !self.finished {
		self.settle = settle
		self.stateLock.Unlock()
		return
	}
	usage := self.usage
	self.stateLock.Unlock()
	settle(usage)
}
