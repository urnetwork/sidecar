//go:build sidecar_testhooks && !js

package computetest

// CTEST-M14-01's test-root seam (DESIGN-COMPUTE §5.4; ATTEST C§5.3): ATTEST's verifier reads its roots from the newest
// policy a device's gate holds, and only a build that pins the test release key holds one of the fake's.

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Evidence passes on a device whose gate holds a policy the test release key's policy key signed, pinning the fake's
// roots, and on no other: a device that holds no policy, one whose newest pins another fake's roots, and one whose
// policy has passed its not_after each refuse it.
func TestFakeEvidencePassesUnderASignedTestPolicyAlone(t *testing.T) {
	world := newTestTeeWorld(t)
	quote := world.tdxQuote(&FakeTdxQuoteArgs{Measurements: world.tdxImage, ReportData: world.reportData(world.nonce)})
	verify := func(device *FakePolicyDevice) error {
		t.Helper()
		verifier, err := world.tee.Verifier(device.Gate.PolicyCurrent, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = verifier.Verify(context.Background(), &sidecar.AttestEvidence{
			Provider:   testTeeProvider,
			Cpu:        sidecar.ComputePolicyCpuTdx,
			Quote:      quote,
			InstanceId: "vm-1",
		}, sidecar.AttestSchemeEnclave, world.expected(false))
		return err
	}
	holding := testFakeDevice(t, world.policies, &FakePolicyDeviceArgs{Release: testSignedPolicy(t, world.policies, world.policy, FakePolicySignerPolicy)})
	if err := verify(holding); err != nil {
		t.Fatal(err)
	}
	requireTeeRefusal(t, verify(testFakeDevice(t, world.policies, nil)), sidecar.AttestTeeCheckPolicy, "")

	// the test release key certified no policy key of the uncertified signer's, so the device holds no policy of its
	uncertified := testFakeDevice(t, world.policies, &FakePolicyDeviceArgs{Release: testSignedPolicy(t, world.policies, world.policy, FakePolicySignerUncertified)})
	requireTeeRefusal(t, verify(uncertified), sidecar.AttestTeeCheckPolicy, "")

	other, err := NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Seed: "another tee test", Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	otherPolicy := world.policies.NewPolicy(2)
	otherPolicy.Providers = append(otherPolicy.Providers, world.provider)
	other.ApplyPolicy(otherPolicy)
	otherRoots := testFakeDevice(t, world.policies, &FakePolicyDeviceArgs{Release: testSignedPolicy(t, world.policies, otherPolicy, FakePolicySignerPolicy)})
	requireTeeRefusal(t, verify(otherRoots), sidecar.AttestTeeCheckRoot, "")

	world.clock.Advance(world.policies.Settings().PolicyLifetime + time.Second)
	requireTeeRefusal(t, verify(holding), sidecar.AttestTeeCheckPolicy, "")
}
