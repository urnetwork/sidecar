//go:build !ios_extension && !sidecar_http && !js

// ENC-M14-07's first usable path (DESIGN-COMPUTE §11.7's steps 2 to 6, §11.3's reference provider, §5.4's signed
// policy): the device reads from its policy the ur-enclave image the reference provider's profiles pin and writes B
// with it, the broker's create reaches the provider through PROV's reference adapter, the VM boots that image, the
// device draws its nonce and takes the VM's answer as the broker would relay it, and its EnclaveVerifier verifies it
// under ATTEST's real CPU verifiers against computetest's TEE roots and collateral, on TDX and on SEV-SNP. Under
// sidecar_testhooks the policy is the one the fake's test release key signed and a device's gate holds; in the
// untagged build it is the same document parsed as a device parses it (enclave_route_hooks_test.go,
// enclave_route_untagged_test.go). The broker's evidence route itself is ENC-M14-05's and unbuilt, so the adapter's
// answer stands for what it relays.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/computeservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The ur-enclave release the fake provider's image is, and the shape a create asks for.
const (
	testEnclaveRouteImageVersion = "computetest-1"
	testEnclaveRouteShape        = "cpu-2"
)

// A reference provider of one CPU type in EPC-1's first form, a device's policy over the fake's keys listing it or
// not, and the device's verifier over that policy and the fake's collateral.
type testEnclaveRouteWorld struct {
	t         *testing.T
	clock     *sidecartest.FakeClock
	tee       *computetest.FakeTeeEvidence
	policies  *computetest.FakeComputePolicy
	provider  *computetest.FakeEnclaveProvider
	adapter   computeservice.ComputeProvider
	policy    func() (*sidecar.ComputePolicy, error)
	verifier  *sidecar.EnclaveVerifier
	enclaveId sidecar.Id
}

// A world of cpu whose policy lists the reference provider where listed, as a staging or test policy does, and does
// not where it is the production policy's shape.
func newTestEnclaveRouteWorld(t *testing.T, cpu string, listed bool) *testEnclaveRouteWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	tee, err := computetest.NewFakeTeeEvidence(&computetest.FakeTeeEvidenceArgs{Seed: "enclave route", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tee.Close)
	policies, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "enclave route", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	provider, err := computetest.NewFakeEnclaveProvider(&computetest.FakeEnclaveProviderArgs{
		Tee:  tee,
		Seed: "enclave route",
		Cpu:  cpu,
		Form: computetest.FakeEnclaveFormImage,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(provider.Close)
	policy := policies.NewPolicy(1)
	tee.ApplyPolicy(policy)
	if listed {
		provider.ApplyPolicy(policy)
	}
	world := &testEnclaveRouteWorld{
		t:         t,
		clock:     clock,
		tee:       tee,
		policies:  policies,
		provider:  provider,
		adapter:   provider.Provider(),
		policy:    testEnclaveRoutePolicy(t, policies, policy, clock),
		enclaveId: sidecar.Id{0: 0xe7, 15: 0x07},
	}
	attest, err := tee.Verifier(world.policy, clock)
	if err != nil {
		t.Fatal(err)
	}
	world.verifier, err = sidecar.NewEnclaveVerifier(&sidecar.EnclaveVerifierArgs{Attest: attest, Policy: world.policy, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return world
}

// Step 2's B for incarnation of the image version and payload root hash given.
func (self *testEnclaveRouteWorld) bootstrap(incarnation uint64, imageVersion string, payloadRootSha256 []byte) []byte {
	self.t.Helper()
	bootstrap, err := sidecar.NewEnclaveBootstrap(&sidecar.EnclaveBootstrapArgs{
		EnclaveId:         self.enclaveId,
		Incarnation:       incarnation,
		NetworkId:         sidecar.Id{0: 0x0e, 15: 0x01},
		Role:              protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS,
		ImageVersion:      imageVersion,
		PayloadRootSha256: payloadRootSha256,
		BrokerUrl:         "https://compute.broker.example",
		SidecarId:         sidecar.Id{0: 0x5d, 15: 0x01},
	}, sidecar.DefaultEnclaveFormatSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	return bootstrap
}

// Steps 3 to 5: the broker's create of bootstrap through the reference adapter, the VM booted, and its answer to nonce
// as the adapter fetches it, which is what the broker relays; and the machine it landed on.
func (self *testEnclaveRouteWorld) answer(incarnation uint64, bootstrap []byte, nonce []byte) (*protocol.EnclaveEvidenceAnswer, string) {
	self.t.Helper()
	bootstrapSha256 := sidecar.EnclaveBootstrapSha256(bootstrap)
	vm, err := self.adapter.CreateVm(context.Background(), &computeservice.ComputeVmSpec{
		EnclaveId:       self.enclaveId,
		Incarnation:     incarnation,
		ShapeId:         testEnclaveRouteShape,
		ImageVersion:    testEnclaveRouteImageVersion,
		Bootstrap:       bootstrap,
		BootstrapSha256: bootstrapSha256[:],
		VmToken:         bytes.Repeat([]byte{0x7a}, 32),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.clock.Advance(self.provider.Settings().BootDelay)
	evidence, err := self.adapter.VmEvidence(context.Background(), vm.VmId, nonce)
	if err != nil {
		self.t.Fatal(err)
	}
	if evidence.Scheme != sidecar.ComputePolicySchemeEnclave {
		self.t.Fatalf("evidence of scheme %s", evidence.Scheme)
	}
	answer := &protocol.EnclaveEvidenceAnswer{}
	if err := proto.Unmarshal(evidence.Document, answer); err != nil {
		self.t.Fatal(err)
	}
	listed, err := self.provider.Vm(vm.VmId)
	if err != nil {
		self.t.Fatal(err)
	}
	return answer, listed.Machine
}

// What the device verifies an answer under: the approval naming the reference provider for its enclave.
func (self *testEnclaveRouteWorld) args(bootstrap []byte, nonce []byte, answer *protocol.EnclaveEvidenceAnswer) *sidecar.EnclaveVerifyArgs {
	return &sidecar.EnclaveVerifyArgs{
		Approved:  &protocol.EnclaveFields{EnclaveId: self.enclaveId.Bytes(), Shape: testEnclaveRouteShape, Provider: sidecar.EnclaveProviderReference},
		Provider:  string(self.adapter.Id()),
		Bootstrap: bootstrap,
		Nonce:     nonce,
		Answer:    answer,
	}
}

// The first path, on TDX and on SEV-SNP: B carries the image and root the signed policy pins for the reference
// provider, the reference adapter's VM answers the device's nonce, and the device's verifier passes it, the result
// the policy's for the provider's profile of that image, the keys the VM made, and the chip of the machine it landed
// on; a miner's rewrite of B on the host, and evidence from a provider the approval did not name, are refused on the
// same path.
func TestEnclaveVerifyReferenceProviderFirstPath(t *testing.T) {
	for _, cpu := range []string{sidecar.ComputePolicyCpuTdx, sidecar.ComputePolicyCpuSnp} {
		world := newTestEnclaveRouteWorld(t, cpu, true)
		current, err := world.policy()
		if err != nil {
			t.Fatal(err)
		}
		rules, err := sidecar.NewEnclaveProviderRules(current, sidecar.EnclaveProviderReference, world.clock.Now())
		if err != nil {
			t.Fatalf("%s: %v", cpu, err)
		}
		image, err := rules.Image(testEnclaveRouteImageVersion)
		if err != nil {
			t.Fatalf("%s: %v", cpu, err)
		}
		wantRoot := world.provider.Image(testEnclaveRouteImageVersion).PayloadRootSha256()
		if !bytes.Equal(image.PayloadRootSha256, wantRoot[:]) || len(image.Cpus) != 1 || image.Cpus[0] != cpu || len(image.ProfileIds) != 1 {
			t.Fatalf("%s: the policy's image %+v", cpu, image)
		}
		bootstrap := world.bootstrap(1, image.Version, image.PayloadRootSha256)
		nonce, err := world.verifier.Nonce()
		if err != nil {
			t.Fatal(err)
		}
		answer, machine := world.answer(1, bootstrap, nonce)
		verified, err := world.verifier.Verify(context.Background(), world.args(bootstrap, nonce, answer))
		if err != nil {
			t.Fatalf("%s: the first path: %v", cpu, err)
		}
		chipKind, chipId, err := world.provider.MachineChip(machine)
		if err != nil {
			t.Fatal(err)
		}
		keysSha256, err := sidecar.EnclavePublicKeysSha256(answer.GetKeys())
		if err != nil {
			t.Fatal(err)
		}
		result := verified.Result
		if result.GetProvider() != sidecar.EnclaveProviderReference || result.GetLabel() != string(sidecar.ComputeLabelAp) ||
			result.GetScheme() != sidecar.ComputePolicySchemeEnclave || result.GetCpu() != cpu || result.GetProfileId() != image.ProfileIds[0] ||
			result.GetPolicyVersion() != current.Version || !bytes.Equal(result.GetKeySha256(), keysSha256[:]) {
			t.Errorf("%s: result %v", cpu, result)
		}
		if !proto.Equal(verified.Keys, answer.GetKeys()) || verified.KeysSha256 != keysSha256 || verified.ChipKind != chipKind ||
			verified.ChipId != chipId || verified.Bootstrap.GetImageVersion() != testEnclaveRouteImageVersion || !verified.Pass.OneUse {
			t.Errorf("%s: verified %+v", cpu, verified)
		}

		// a miner hands the next VM another B: its evidence binds that B, which is not the device's
		next := world.bootstrap(2, image.Version, image.PayloadRootSha256)
		world.provider.RewriteBootstrap(func(bootstrap []byte) []byte {
			return world.bootstrap(3, image.Version, image.PayloadRootSha256)
		})
		nonce, err = world.verifier.Nonce()
		if err != nil {
			t.Fatal(err)
		}
		rewritten, _ := world.answer(2, next, nonce)
		world.provider.RewriteBootstrap(nil)
		if verified, err := world.verifier.Verify(context.Background(), world.args(next, nonce, rewritten)); verified != nil ||
			sidecar.EnclaveVerifyCheckOf(err) != sidecar.EnclaveVerifyCheckAttest || !slices.Contains(sidecar.AttestChecksOf(err), sidecar.AttestTeeCheckBinding) {
			t.Errorf("%s: a rewritten B: %v, %v", cpu, verified, err)
		}

		// the same answer said to come from a provider the approval did not name
		nonce, err = world.verifier.Nonce()
		if err != nil {
			t.Fatal(err)
		}
		fourth := world.bootstrap(4, image.Version, image.PayloadRootSha256)
		answer, _ = world.answer(4, fourth, nonce)
		args := world.args(fourth, nonce, answer)
		args.Approved.Provider = "hippius"
		if verified, err := world.verifier.Verify(context.Background(), args); verified != nil || sidecar.EnclaveVerifyCheckOf(err) != sidecar.EnclaveVerifyCheckApproval {
			t.Errorf("%s: another provider's approval: %v, %v", cpu, verified, err)
		}
	}
}

// The production policy lists none of the reference provider's profiles (CO-21, D-ENC-2): a device holding a policy of
// that shape refuses the reference provider's evidence at the provider check, on TDX and SEV-SNP; and a production
// release's pipeline refuses to sign a policy that names the reference provider, since no recorded agreement approves
// it for production.
func TestEnclaveVerifyProductionRefusesReference(t *testing.T) {
	for _, cpu := range []string{sidecar.ComputePolicyCpuTdx, sidecar.ComputePolicyCpuSnp} {
		world := newTestEnclaveRouteWorld(t, cpu, false)
		root := world.provider.Image(testEnclaveRouteImageVersion).PayloadRootSha256()
		bootstrap := world.bootstrap(1, testEnclaveRouteImageVersion, root[:])
		nonce, err := world.verifier.Nonce()
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := world.answer(1, bootstrap, nonce)
		verified, err := world.verifier.Verify(context.Background(), world.args(bootstrap, nonce, answer))
		if verified != nil || sidecar.EnclaveVerifyCheckOf(err) != sidecar.EnclaveVerifyCheckProvider || !errors.Is(err, sidecar.ErrEnclaveProviderRefused) {
			t.Errorf("%s: the reference provider under the production policy's shape: %v, %v", cpu, verified, err)
		}
	}

	world := newTestEnclaveRouteWorld(t, sidecar.ComputePolicyCpuTdx, false)
	policy := world.policies.NewPolicy(2)
	policy.Providers = nil
	world.tee.ApplyPolicy(policy)
	world.provider.ApplyPolicy(policy)
	document, err := world.policies.Document(policy)
	if err != nil {
		t.Fatal(err)
	}
	// The reference provider must still fail the production gate after
	// the synthetic policy reader has accepted the new SNP floors.
	reader := sidecar.DefaultComputePolicyBuildSettings()
	reader.SellerPolicySignable = true
	builder := sidecar.NewComputePolicyBuilder(&sidecar.ComputePolicyBuilderArgs{
		Settings:          reader,
		Clock:             world.clock,
		ProductionRelease: &sidecar.ComputePolicyProductionRelease{DenyIdentifiers: []string{"synthetic-staging-codename"}},
	})
	if _, err := builder.CheckProductionRelease(document); !errors.Is(err, sidecar.ErrComputePolicyBuildRefused) ||
		!strings.Contains(err.Error(), "the TEE provider "+sidecar.EnclaveProviderReference) {
		t.Errorf("a production release naming the reference provider: %v", err)
	}
	if string(computeservice.ComputeProviderIdReference) != sidecar.EnclaveProviderReference {
		t.Errorf("the device names the reference provider %q, the broker %q", sidecar.EnclaveProviderReference, computeservice.ComputeProviderIdReference)
	}
}
