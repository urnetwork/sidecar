//go:build !ios_extension && !sidecar_http

// A run's message to a stopped import (§43.7's wakes): the person is asked for the import's start, kind 19, as any start
// a tool asks for is, and nothing starts and nothing is sent before their yes. The message then goes into its thread as
// any other, and this device restores the import, whose harness reads it there.
package sidecar

import "context"

// The starts one Harness's sends ask for. Nil on a device that hosts no imports.
type harnessImportWakes struct {
	// Whether this device ever held an import, so a send on one that never did reads nothing more.
	any func() bool
	// The name of the import of an enclave, empty where it is none of this device's or not stopped.
	stopped func(ctx context.Context, enclave *AgentsEnclave) string
	// The kind 19 request for the import of name, as `enclave_start` files it.
	start func(ctx context.Context, call *HarnessCall, name string) (*HarnessAuthorizeRequest, error)
	// Has the device restore what was started.
	look func()
}

// The name of the stopped import whose enclave that is, else empty.
func (self *harnessImportWakes) importOf(ctx context.Context, enclave *AgentsEnclave) string {
	if self == nil || enclave == nil {
		return ""
	}
	return self.stopped(ctx, enclave)
}

// The start's own request, for the import of name.
func (self *harnessImportWakes) request(ctx context.Context, call *HarnessCall, name string) (*HarnessAuthorizeRequest, error) {
	request, err := self.start(ctx, call, name)
	if err != nil {
		return nil, err
	}
	call.importWake = true
	return request, nil
}

// Whether call asked for a start and it was made, or why it was not. The device then restores the import at once.
func (self *harnessImportWakes) woken(call *HarnessCall) (bool, error) {
	if self == nil || !call.importWake {
		return false, nil
	}
	call.importWake = false
	if call.Outcome() == nil {
		return false, ErrHarnessToolUngated
	}
	if err := enclaveLaunchOutcome(call.Outcome()); err != nil {
		return false, err
	}
	self.look()
	return true, nil
}
