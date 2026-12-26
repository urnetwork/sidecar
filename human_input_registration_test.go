//go:build !ios_extension && !sidecar_http

// Device enrollment and the service component lifetime.
package sidecar

import "testing"

// An enrolled host does not have a broker until the compute components,
// including the connection store used by the vault, have started.
type testHumanProvider struct {
	SidecarHost
	input   *HumanInput
	lookups int
}

// Only the host's broker is returned, and every resolution is observable.
func (self *testHumanProvider) HumanInputFor(*Sidecar) *HumanInput {
	self.lookups++
	return self.input
}

// Constructing a service does not freeze a missing capability. Later
// calls see enrollment and removal without rebuilding the Sidecar.
func TestHumanInputLateEnrollment(t *testing.T) {
	provider := &testHumanProvider{}
	owner := &Sidecar{settings: DefaultSidecarSettings(), host: provider}
	component, err := newSidecarServiceComponent(owner)
	if err != nil {
		t.Fatal(err)
	}
	defer component.close()
	if provider.lookups != 0 {
		t.Fatal("component startup queried an unpublished vault")
	}
	// a call that this device cannot ask about is told which of the member's devices can, by the device itself
	if component.humanRefusal == nil {
		t.Fatal("a service call's refusal names no other device")
	}
	if err := component.humanRefusal(t.Context()); err != ErrHumanInputUnavailable {
		t.Fatalf("a device that is not enrolled told a service call %v", err)
	}
	provider.input = newTestHuman(t, &testHumanHost{})
	if component.humanBroker() != provider.input || provider.lookups != 1 {
		t.Fatal("late enrollment did not reach service calls")
	}
	provider.input = nil
	if component.humanBroker() != nil || provider.lookups != 2 {
		t.Fatal("a removed broker retained access")
	}
}
