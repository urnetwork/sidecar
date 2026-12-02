//go:build sidecar_testhooks && !js

package computetest

// CTEST-M14-02 under a device's own gate (DESIGN-COMPUTE §5.4, §11.7's step 6): the policy FakeEnclaveProvider's entry
// is written into is one the test release key's policy key signs and a device's gate holds.

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// A VM's evidence passes on a device whose gate holds a signed policy listing the provider, TDX and SEV-SNP, in each
// form a quote or report alone verifies, and on none that holds one listing no such provider.
func TestFakeEnclaveProviderUnderASignedTestPolicy(t *testing.T) {
	for _, args := range []*FakeEnclaveProviderArgs{
		{Cpu: sidecar.ComputePolicyCpuTdx, Form: FakeEnclaveFormImage},
		{Cpu: sidecar.ComputePolicyCpuTdx, Form: FakeEnclaveFormLaunchData},
		{Cpu: sidecar.ComputePolicyCpuTdx, Form: FakeEnclaveFormRegister},
		{Cpu: sidecar.ComputePolicyCpuSnp, Form: FakeEnclaveFormImage},
		{Cpu: sidecar.ComputePolicyCpuSnp, Form: FakeEnclaveFormLaunchData},
	} {
		world := newTestEnclaveWorld(t, args)
		bootstrap := world.bootstrap(1)
		vm, _ := world.create(world.spec(1, bootstrap, nil))
		nonce := testEnclaveNonce("one")
		answer := world.evidence(vm.VmId, nonce)
		expected := world.expected(nonce, bootstrap, answer.GetKeys())

		device := testFakeDevice(t, world.policies, &FakePolicyDeviceArgs{Release: testSignedPolicy(t, world.policies, world.policy, FakePolicySignerPolicy)})
		policy, err := device.Gate.PolicyCurrent()
		if err != nil {
			t.Fatal(err)
		}
		world.policy = policy
		if _, err := world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, expected); err != nil {
			t.Fatalf("%s %s: %v", args.Cpu, args.Form, err)
		}

		unlisted := world.policies.NewPolicy(1)
		world.tee.ApplyPolicy(unlisted)
		other := testFakeDevice(t, world.policies, &FakePolicyDeviceArgs{Release: testSignedPolicy(t, world.policies, unlisted, FakePolicySignerPolicy)})
		if world.policy, err = other.Gate.PolicyCurrent(); err != nil {
			t.Fatal(err)
		}
		_, err = world.verify(answer.GetEvidence(), sidecar.AttestSchemeEnclave, expected)
		requireTeeRefusal(t, err, sidecar.AttestTeeCheckPolicy, "")
	}
}
