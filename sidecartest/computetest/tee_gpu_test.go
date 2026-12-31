//go:build sidecar_testhooks && !js

package computetest

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An NRAS and a machine of two GPUs, and the product's client reading it under a policy that pins the test roots.
type testGpuWorld struct {
	t       *testing.T
	clock   *sidecartest.FakeClock
	tee     *FakeTeeEvidence
	net     *FakeEvidenceNet
	policy  *sidecar.ComputePolicy
	profile *sidecar.ComputePolicyProfile
	client  *sidecar.AttestNrasClient
	nonce   []byte
}

func newTestGpuWorld(t *testing.T) *testGpuWorld {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	tee, err := NewFakeTeeEvidence(&FakeTeeEvidenceArgs{Seed: t.Name(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tee.Close)
	policies, err := NewFakeComputePolicy(&FakeComputePolicyArgs{Seed: t.Name(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	policy := policies.NewPolicy(1)
	tee.ApplyGpuPolicy(policy)
	profile := policies.TdxProfile("gpu-1")
	profile.GpuModel, profile.GpuCount = "b200", 2
	world := &testGpuWorld{t: t, clock: clock, tee: tee, net: NewFakeEvidenceNet(tee), policy: policy, profile: profile}
	nonce := sha256.Sum256([]byte("a scheme's GPU nonce"))
	world.nonce = nonce[:]
	world.client, err = sidecar.NewAttestNrasClient(&sidecar.AttestNrasClientArgs{Dialer: world.net, Settings: tee.AttestSettings(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return world
}

func (self *testGpuWorld) evidence(faults map[string][]FakeGpuFault, gpus ...string) *sidecar.AttestGpuEvidence {
	self.t.Helper()
	evidence, err := self.tee.GpuEvidence(&FakeGpuEvidenceArgs{Gpus: gpus, Nonce: self.nonce, Faults: faults})
	if err != nil {
		self.t.Fatal(err)
	}
	return evidence
}

// A whole board of Hopper cards by name.
func testGpuBoard() []string {
	names := []string{}
	for index := range fakeGpuBoardCount {
		names = append(names, fmt.Sprintf("board-%d", index))
	}
	return names
}

func (self *testGpuWorld) verify(evidence *sidecar.AttestGpuEvidence) ([]*sidecar.AttestGpuClaims, error) {
	return self.client.VerifyGpusForTest(context.Background(), &sidecar.AttestGpuVerifyTestArgs{
		Evidence: evidence, Nonce: self.nonce, Policy: self.policy, Profile: self.profile, Now: self.clock.Now(),
	})
}

// The product's NRAS client takes the fake's tokens under the pinned test root, each GPU by the serial its certificate
// names, and refuses the same evidence under a policy that pins another root.
func TestFakeNrasTokenVerifiesUnderTheTestRoot(t *testing.T) {
	world := newTestGpuWorld(t)
	evidence := world.evidence(nil, "gpu-a", "gpu-b")
	claims, err := world.verify(evidence)
	if err != nil {
		t.Fatal(err)
	}
	for index, name := range []string{"gpu-a", "gpu-b"} {
		serial, err := world.tee.GpuSerial(name)
		if err != nil {
			t.Fatal(err)
		}
		if len(claims) != 2 || claims[index].Serial != serial || claims[index].Model != "b200" ||
			claims[index].DriverVersion != world.tee.Settings().GpuDriverVersion || claims[index].VbiosVersion != world.tee.Settings().GpuVbiosVersion {
			t.Fatalf("GPU %s: %+v", name, claims)
		}
	}
	calls := world.tee.NrasCalls()
	if len(calls) != 1 || !calls[0].Passed || calls[0].Architecture != "BLACKWELL" || calls[0].GpuCount != 2 {
		t.Fatalf("the attestations: %+v", calls)
	}

	pinned := world.policy.Roots.NvidiaNras
	world.policy.Roots.NvidiaNras = []string{strings.Repeat("ab", 32)}
	if _, err := world.verify(evidence); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("under another root: %v", err)
	}
	world.policy.Roots.NvidiaNras = pinned

	// a key set read before a rotation is read once more, not trusted for the new key
	world.tee.RotateNrasKey()
	if _, err := world.verify(evidence); err != nil {
		t.Fatalf("after NRAS rotated its key: %v", err)
	}
}

// Every GPU fault fails the attestation it is in, and the machine passes again without it.
func TestFakeGpuEvidenceFaultsAreRefused(t *testing.T) {
	world := newTestGpuWorld(t)
	// the claims NRAS lets fail, for the states an end-to-end test tells apart by them
	failed := map[FakeGpuFault][]string{
		FakeGpuFaultNonce:    {"x-nvidia-gpu-attestation-report-nonce-match"},
		FakeGpuFaultDevTools: {"dbgstat", "measres", "x-nvidia-gpu-vbios-rim-fetched", "x-nvidia-gpu-vbios-rim-measurements-available"},
		FakeGpuFaultModeFlag: {"measres", "x-nvidia-gpu-vbios-rim-fetched", "x-nvidia-gpu-vbios-rim-measurements-available"},
		FakeGpuFaultRimHold:  {"x-nvidia-gpu-vbios-rim-cert-chain"},
		FakeGpuFaultDebug:    {"dbgstat"},
	}
	for _, fault := range FakeGpuFaults {
		evidence := world.evidence(map[string][]FakeGpuFault{"gpu-b": {fault}}, "gpu-a", "gpu-b")
		if _, err := world.verify(evidence); err == nil || !strings.Contains(err.Error(), "overall result") {
			t.Fatalf("%s: %v", fault, err)
		}
		calls := world.tee.NrasCalls()
		if calls[len(calls)-1].Passed {
			t.Fatalf("%s passed", fault)
		}
		if want, ok := failed[fault]; ok && !slices.Equal(calls[len(calls)-1].Failed, want) {
			t.Fatalf("%s failed %v, wanted %v", fault, calls[len(calls)-1].Failed, want)
		}
		if _, err := world.verify(world.evidence(nil, "gpu-a", "gpu-b")); err != nil {
			t.Fatalf("without %s: %v", fault, err)
		}
	}

	// one GPU as two, and a serial the policy revokes
	if _, err := world.verify(world.evidence(nil, "gpu-a", "gpu-a")); err == nil || !strings.Contains(err.Error(), "serial") {
		t.Fatalf("one GPU as two: %v", err)
	}
	serial, err := world.tee.GpuSerial("gpu-a")
	if err != nil {
		t.Fatal(err)
	}
	world.policy.Revoked.GpuSerials = []string{serial}
	if _, err := world.verify(world.evidence(nil, "gpu-a", "gpu-b")); err == nil || !strings.Contains(err.Error(), "revoked serial") {
		t.Fatalf("a revoked serial: %v", err)
	}
}

// Every NRAS fault refuses the one answer it acts on, noted in that call, and the next answer passes.
func TestFakeNrasFaultsActOnce(t *testing.T) {
	world := newTestGpuWorld(t)
	evidence := world.evidence(nil, "gpu-a", "gpu-b")
	for _, fault := range FakeNrasFaults {
		if err := world.tee.ScriptNras(fault); err != nil {
			t.Fatal(err)
		}
		if _, err := world.verify(evidence); err == nil {
			t.Fatalf("%s passed", fault)
		}
		if _, err := world.verify(evidence); err != nil {
			t.Fatalf("after %s: %v", fault, err)
		}
	}
	acted := []FakeNrasFault{}
	for _, call := range world.tee.NrasCalls() {
		if call.Fault != "" {
			acted = append(acted, call.Fault)
		}
	}
	if !slices.Equal(acted, FakeNrasFaults) {
		t.Fatalf("the faults that acted: %v", acted)
	}
	world.clock.Advance(world.tee.Settings().NrasTokenLifetime + time.Hour)
	if _, err := world.verify(evidence); err != nil {
		t.Fatalf("a fresh token later: %v", err)
	}
}

// A whole board of Hopper cards is asked about on both of NRAS's routes: its cards, then its NVSwitches.
func TestFakeNrasJudgesABoardsSwitches(t *testing.T) {
	world := newTestGpuWorld(t)
	world.profile.GpuModel, world.profile.GpuCount = "h200", fakeGpuBoardCount
	evidence, err := world.tee.GpuEvidence(&FakeGpuEvidenceArgs{Model: "h200", Gpus: testGpuBoard(), Nonce: world.nonce})
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence.Switches) != fakeGpuSwitchCount {
		t.Fatalf("a board of %d NVSwitches", len(evidence.Switches))
	}
	if _, err := world.verify(evidence); err != nil {
		t.Fatal(err)
	}
	calls := world.tee.NrasCalls()
	if len(calls) != 2 || !calls[0].Passed || !calls[1].Passed || calls[0].Architecture != "HOPPER" || calls[0].GpuCount != fakeGpuBoardCount ||
		calls[1].Architecture != "LS10" || calls[1].GpuCount != fakeGpuSwitchCount {
		t.Fatalf("the attestations: %+v", calls)
	}
	// a card in a switch's place has another reference
	evidence.Switches[3] = evidence.Items[7]
	if _, err := world.verify(evidence); err == nil {
		t.Fatal("a card judged as an NVSwitch passed")
	}
}
