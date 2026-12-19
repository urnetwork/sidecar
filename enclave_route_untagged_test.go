//go:build !sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The route test's policy in the untagged build, which pins no test release key: the same document the fake writes,
// parsed and checked signable as a device parses a policy it verified (enclave_route_test.go).

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// policy's document as a device reads it, served as the newest current policy.
func testEnclaveRoutePolicy(t *testing.T, policies *computetest.FakeComputePolicy, policy *sidecar.ComputePolicy, clock sidecar.Clock) func() (*sidecar.ComputePolicy, error) {
	t.Helper()
	document, err := policies.Document(policy)
	if err != nil {
		t.Fatal(err)
	}
	// Only the synthetic reader has upgraded to the fake's SNP floors.
	reader := sidecar.DefaultComputePolicyBuildSettings()
	reader.SellerPolicySignable = true
	parsed, err := sidecar.NewComputePolicyBuilder(&sidecar.ComputePolicyBuilderArgs{Clock: clock, Settings: reader}).CheckSignable(document)
	if err != nil {
		t.Fatal(err)
	}
	return func() (*sidecar.ComputePolicy, error) { return parsed, nil }
}
