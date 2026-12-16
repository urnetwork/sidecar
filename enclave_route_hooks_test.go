//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The route test's policy under sidecar_testhooks: the document the fake's compute-policy key signs, which a device's
// store verifies under the test release key pinned through the hooks build's seam, and whose gate serves it as a
// Sidecar's does (enclave_route_test.go).

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// policy signed and held by a device's gate on clock: the gate's PolicyCurrent.
func testEnclaveRoutePolicy(t *testing.T, policies *computetest.FakeComputePolicy, policy *sidecar.ComputePolicy, clock sidecar.Clock) func() (*sidecar.ComputePolicy, error) {
	t.Helper()
	signed, err := policies.Sign(policy, computetest.FakePolicySignerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	device, err := policies.NewDevice(&computetest.FakePolicyDeviceArgs{Release: signed, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device.Gate.PolicyCurrent(); err != nil {
		t.Fatalf("the device holds no current policy: %v", err)
	}
	return device.Gate.PolicyCurrent
}
