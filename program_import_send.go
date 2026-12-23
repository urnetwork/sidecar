//go:build !ios_extension && !sidecar_http

// A run's message to a stopped import (§43.7's wakes): the person is asked for the import's start, kind 19, as any start
// a tool asks for is, and nothing starts and nothing is sent before their yes. The message then goes into its thread as
// any other, and this device restores the import, whose harness reads it there.
package sidecar

import (
	"context"
	"sync"
)

// The starts one Harness's sends ask for. Nil on a device that hosts no imports.
type harnessImportWakes struct {
	// Whether this device ever held an import, so a send on one that never did reads nothing more.
	any func() bool
	// The name of the import of an enclave, empty where it is none of this device's or not stopped.
	stopped func(ctx context.Context, enclaveId Id) string
	// The kind 19 request for the import of name, as `enclave_start` files it.
	start func(ctx context.Context, call *HarnessCall, name string) (*HarnessAuthorizeRequest, error)
	// Has the device restore what was started.
	look func()

	stateLock sync.Mutex
	// each call that asked for a start, from its before-hook to its Execute
	calls map[*HarnessCall]bool
}

// The name of the stopped import whose enclave reach is, else empty.
func (self *harnessImportWakes) importOf(ctx context.Context, reach *AgentsEnclaveReach) string {
	if self == nil || reach == nil || reach.Fields == nil {
		return ""
	}
	enclaveId, err := IdFromBytes(reach.Fields.GetEnclaveId())
	if err != nil {
		return ""
	}
	return self.stopped(ctx, enclaveId)
}

// The start's own request, for the import of name.
func (self *harnessImportWakes) request(ctx context.Context, call *HarnessCall, name string) (*HarnessAuthorizeRequest, error) {
	request, err := self.start(ctx, call, name)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.calls == nil {
		self.calls = map[*HarnessCall]bool{}
	}
	self.calls[call] = true
	return request, nil
}

// Whether call asked for a start and it was made, or why it was not. The device then restores the import at once.
func (self *harnessImportWakes) woken(call *HarnessCall) (bool, error) {
	if self == nil {
		return false, nil
	}
	asked := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		asked := self.calls[call]
		delete(self.calls, call)
		return asked
	}()
	if !asked {
		return false, nil
	}
	if call.Outcome() == nil {
		return false, ErrHarnessToolUngated
	}
	if err := enclaveLaunchOutcome(call.Outcome()); err != nil {
		return false, err
	}
	self.look()
	return true, nil
}
