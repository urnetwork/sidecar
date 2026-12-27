//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import "testing"

// Gives a booted guest the evidence interface of a machine that has one, in place of what its provider's room has, for a
// test of what a device does with an enclave whose provider gives evidence. Call it before the first such request:
// nothing guards a later change.
func (self *EnclaveGuest) UseQuoterForTest(quoter EnclaveGuestQuoter) {
	if !testing.Testing() {
		panic("UseQuoterForTest runs only in a test binary")
	}
	self.args.Quoter = quoter
}
