// What a client answers of §19.11's format2 gate, on every leg, since the write planner asks it on every leg
// (evs_plan.go). A leg that sets no source (evs_format_client.go) answers false, so it writes format 1.

package sidecar

import (
	"context"
	"errors"
	"time"
)

// This device has not heard which storage format its network admits, as while it is offline.
var ErrEvsFormat2GateUnknown = errors.New("evs: this device does not know yet which storage its network has; try again once it is online")

// The network's rollout gate. An unknown result cannot establish that a repo has no format-2 history.
// MaxFormat limits this binary's capabilities independently of the network's rollout.
func (self *EvsClient) Format2Gate() (admitted bool, known bool) {
	self.stateLock.Lock()
	source := self.format2Source
	self.stateLock.Unlock()
	if source == nil {
		return false, false
	}
	return source()
}

// Whether this client can come to write format 2: it has a gate to ask, and its own build writes that format.
func (self *EvsClient) asksFormat2Gate() bool {
	self.stateLock.Lock()
	source := self.format2Source
	self.stateLock.Unlock()
	return source != nil && (self.settings == nil || 2 <= self.settings.MaxFormat)
}

// Whether this client can write format 2 on its network. Format-1 and unknown-gate writers stay at format 1.
func (self *EvsClient) Format2Admitted() bool {
	if self.settings != nil && self.settings.MaxFormat < 2 {
		return false
	}
	admitted, known := self.Format2Gate()
	return known && admitted
}

// Format2Admitted once the gate is known, asked again ReadRetryWait apart for at most timeout: a device does not know its
// network's gate while it comes back online, and an act that would leave something out for good must not take that for a
// closed gate. A client with no gate to ask answers false at once.
func (self *EvsClient) awaitFormat2Admitted(ctx context.Context, timeout time.Duration) (bool, error) {
	self.stateLock.Lock()
	source := self.format2Source
	self.stateLock.Unlock()
	if source == nil || self.settings.MaxFormat < 2 {
		return false, nil
	}
	for waited := time.Duration(0); ; waited += self.settings.ReadRetryWait {
		if admitted, known := self.Format2Gate(); known {
			return admitted, nil
		}
		if timeout <= waited {
			return false, ErrEvsFormat2GateUnknown
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-self.clock.After(self.settings.ReadRetryWait):
		}
	}
}
