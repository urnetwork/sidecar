//go:build !ios_extension && !sidecar_http && !js

// The front door's vectors for the TEE inference path (DESIGN-SECOND-PASS entry 10: D-TEEP-1, TEEP-2): evidence goes
// through AttestVerifier.Verify as the device's admission calls it, under chutes-e2e-v1, for a TEE provider the policy
// names beside Chutes, a synthetic one under a neutral slug, whose machine carries two GPUs that a test NRAS attests.
// The CPU-only vector passes, and so does a machine of one GPU at the policy's floor, whose pass says that the CPU report
// commits to no GPU report (owner decision 1684). NRAS passes the two GPUs separately, but their profile names no floor
// and a shape no topology covers, so no combined pass is cached (QD-2142). Each invalid vector is refused at the check
// that names it: a measurement no profile pins, a
// TCB level or collateral the policy does not take, a debug TD or GPU, a key the quote does not bind, an instance the
// device's own read does not list, evidence for another nonce, a GPU NRAS does not pass or whose token does not chain
// to the pinned NRAS root, another provider's root, and a scheme this build does not bind. SEV-SNP's vectors go
// through the same front door under ur-enclave-v1, the scheme that takes SEV-SNP evidence today, since the inference
// path's wrapper reads TDX alone.
//
// Every vector is synthetic, built here on attest_tdx_test.go's, attest_snp_test.go's, attest_chutes_test.go's and
// attest_nras_test.go's fixtures under test roots that stand in for Intel's, AMD's, the provider's and NVIDIA's: no
// vendor's bytes, no network. Each refusal is checked through AttestChecksOf, as the device's admission reads it.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	sevkds "github.com/google/go-sev-guest/kds"
	"github.com/urnetwork/sidecar/protocol"
)

// The synthetic TEE provider's slug and its one TDX profile: neutral names, no vendor's.
const (
	testVerifierTeeProvider = "synthtee"
	testVerifierTeeProfile  = "synthtee-tdx-1"
)

// A TEE provider beside Chutes and the device that verifies it: the Chutes world's platform, VM root and instance,
// under the synthetic provider's slug and profile, whose machine carries two b200 GPUs; a test NRAS behind the test
// dialer, its root pinned by the policy; and the NRAS client the verifier asks. A test edits a field before verify().
type testVerifierTeeWorld struct {
	t      *testing.T
	chutes *testChutesWorld
	nras   *testNrasWorld
	server *testNrasServer
	// the GPU verifier the device's verifier holds; nil for a build without one
	gpus attestGpuVerifier
}

// A world whose instance, quote, collateral and two GPUs independently pass. Their profile pins no GPU floor.
func newTestVerifierTeeWorld(t *testing.T) *testVerifierTeeWorld {
	t.Helper()
	return newTestVerifierTeeGpuWorld(t, 2)
}

// The same with gpuCount GPUs.
func newTestVerifierTeeGpuWorld(t *testing.T, gpuCount int) *testVerifierTeeWorld {
	t.Helper()
	chutes := newTestChutesWorld(t)
	tdx := chutes.tdx
	tdx.provider.Id = testVerifierTeeProvider
	tdx.profile.Id = testVerifierTeeProfile
	tdx.profile.GpuModel, tdx.profile.GpuCount = "b200", uint32(gpuCount)
	nras := newTestNrasWorld(t, gpuCount)
	chutes.gpus = nras.devices
	tdx.policy.Roots.NvidiaNras = nras.policy.Roots.NvidiaNras
	tdx.settings.NrasUrl, tdx.settings.NrasIssuer = testNrasUrl, testNrasUrl
	server := newTestNrasServer(t, nras)
	client, err := NewAttestNrasClient(&AttestNrasClientArgs{Dialer: server.dialer, Settings: tdx.settings, Clock: tdx.clock})
	if err != nil {
		t.Fatal(err)
	}
	return &testVerifierTeeWorld{t: t, chutes: chutes, nras: nras, server: server, gpus: client}
}

// The device's verifier over the world's policy, collateral client, clock and GPU verifier.
func (self *testVerifierTeeWorld) verifier() *AttestVerifier {
	self.t.Helper()
	return self.chutes.verifier(self.gpus)
}

// Verifies the world's instance as the device's admission does: its own read of the provider's answer, the instance
// the broker named, and what the device expects, under chutes-e2e-v1.
func (self *testVerifierTeeWorld) verifyExpecting(provider string, instanceId string, expected *AttestExpected) (*AttestPass, error) {
	self.t.Helper()
	evidence := self.chutes.evidence()
	return self.verifier().Verify(context.Background(), &AttestEvidence{Provider: provider, InstanceId: instanceId, Chutes: evidence}, AttestSchemeChutesE2e, expected)
}

// Verifies the world's instance with the device's own expectation.
func (self *testVerifierTeeWorld) verify() (*AttestPass, error) {
	self.t.Helper()
	return self.verifyExpecting(testVerifierTeeProvider, self.chutes.instanceId, self.chutes.expected())
}

// An independently acceptable CPU-only profile and evidence. A GPU
// deployment cannot use this profile because it carries GPU evidence.
func newTestVerifierTeeCpuWorld(t *testing.T) *testVerifierTeeWorld {
	t.Helper()
	world := newTestVerifierTeeWorld(t)
	world.chutes.tdx.profile.GpuModel, world.chutes.tdx.profile.GpuCount = "", 0
	world.chutes.gpus = nil
	return world
}

// A valid CPU-only vector passes. The result names the synthetic
// provider, label and profile and is kept for this instance and key.
func TestVerifierTeeVectorVerifies(t *testing.T) {
	world := newTestVerifierTeeCpuWorld(t)
	verifier := world.verifier()
	evidence := world.chutes.evidence()
	pass, err := verifier.Verify(context.Background(), &AttestEvidence{Provider: testVerifierTeeProvider, InstanceId: world.chutes.instanceId, Chutes: evidence}, AttestSchemeChutesE2e, world.chutes.expected())
	if err != nil {
		t.Fatal(err)
	}
	result := pass.Result
	keySha256 := sha256.Sum256(world.chutes.e2eKey)
	bodySha256 := sha256.Sum256(evidence.Instance(world.chutes.instanceId).AttestedBody)
	if result.GetProvider() != testVerifierTeeProvider || result.GetLabel() != string(ComputeLabelAp) || result.GetScheme() != ComputePolicySchemeChutesE2e ||
		result.GetCpu() != ComputePolicyCpuTdx || result.GetProfileId() != testVerifierTeeProfile || result.GetTcb() != ComputePolicyTdxUpToDate ||
		result.GetProviderModelId() != testChutesChuteId || result.GetInstanceId() != world.chutes.instanceId || result.GetPolicyVersion() != 3 ||
		len(result.GetGpus()) != 0 || result.GetVerifier() != "ur test" ||
		!slices.Equal(result.GetKeySha256(), keySha256[:]) || !slices.Equal(result.GetEvidenceSha256(), bodySha256[:]) {
		t.Fatalf("the result %+v", result)
	}
	if len(pass.Gpus) != 0 || pass.Tdx == nil || pass.OneUse {
		t.Fatalf("the pass %+v", pass)
	}
	if verifier.Pass(testVerifierTeeProvider, world.chutes.instanceId, keySha256) == nil {
		t.Fatal("no pass kept for the provider's instance")
	}
	otherKeySha256 := sha256.Sum256([]byte("another E2E key"))
	if verifier.Pass("chutes", world.chutes.instanceId, keySha256) != nil || verifier.Pass(testVerifierTeeProvider, world.chutes.instanceId, otherKeySha256) != nil {
		t.Fatal("a pass kept for another provider or key")
	}
}

// A machine of one GPU at the policy's floor passes, and since the CPU's report covers the GPU's, its result has nothing
// left to say of where the GPU is, in the pass, in the kept one and in the copy a run records.
func TestVerifierTeeGpuPassProvesItsPlacement(t *testing.T) {
	floor := func(profile *ComputePolicyProfile) {
		profile.GpuTopology, profile.GpuDriverMin = "single", "595.112.13"
		profile.GpuVbiosReleases = []*ComputePolicyGpuVbiosRelease{{Version: "97.00.88.00.0f", Release: "1.2.1"}}
	}
	world := newTestVerifierTeeGpuWorld(t, 1)
	floor(world.chutes.tdx.profile)
	verifier := world.verifier()
	pass, err := verifier.Verify(t.Context(), &AttestEvidence{Provider: testVerifierTeeProvider, InstanceId: world.chutes.instanceId, Chutes: world.chutes.evidence()},
		AttestSchemeChutesE2e, world.chutes.expected())
	if err != nil {
		t.Fatal(err)
	}
	kept := verifier.Pass(testVerifierTeeProvider, world.chutes.instanceId, sha256.Sum256(world.chutes.e2eKey))
	if kept == nil {
		t.Fatal("no pass kept")
	}
	for name, result := range map[string]*protocol.AttestationResult{"the pass": pass.Result, "the kept one": kept.Result, "a run's copy": kept.ResultCopy()} {
		if result.GetGpuDriverUnrepaired() || result.GetGpuTopology() != "single" || !slices.Equal(result.GetGpus(), []string{"b200"}) ||
			AttestGpuNotes(result) != nil {
			t.Errorf("%s: %+v", name, result)
		}
	}

	for name, edit := range map[string]func(world *testVerifierTeeWorld){
		"no floor":        func(world *testVerifierTeeWorld) { world.chutes.tdx.profile.GpuDriverMin = "" },
		"an older driver": func(world *testVerifierTeeWorld) { world.chutes.tdx.profile.GpuDriverMin = "595.112.14" },
		"an unlisted VBIOS": func(world *testVerifierTeeWorld) {
			world.chutes.tdx.profile.GpuVbiosReleases[0].Version = "97.00.88.00.10"
		},
		"an older VBIOS": func(world *testVerifierTeeWorld) { world.chutes.tdx.profile.GpuVbiosReleases[0].Release = "1.2.0" },
		"another shape":  func(world *testVerifierTeeWorld) { world.chutes.tdx.profile.GpuTopology = "ppcie" },
		"a revoked GPU": func(world *testVerifierTeeWorld) {
			world.chutes.tdx.policy.Revoked.GpuSerials = []string{"1650035000000"}
		},
		"no GPU's evidence": func(world *testVerifierTeeWorld) { world.chutes.gpus = nil },
		"a GPU of no profile": func(world *testVerifierTeeWorld) {
			world.chutes.tdx.profile.GpuModel, world.chutes.tdx.profile.GpuCount = "", 0
		},
		"a debug GPU": func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) { server.world.gpus[0][attestNrasClaimDebug] = "enabled" })
		},
		"another session's": func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) {
				server.signNonce = func(asked []byte) []byte { return append([]byte{asked[0] ^ 1}, asked[1:]...) }
			})
		},
	} {
		world := newTestVerifierTeeGpuWorld(t, 1)
		floor(world.chutes.tdx.profile)
		edit(world)
		pass, err := world.verify()
		if pass != nil {
			t.Errorf("%s passed", name)
			continue
		}
		requireAttestChecks(t, err, AttestCheckGpu)
	}

	plain, err := newTestVerifierTeeCpuWorld(t).verify()
	if err != nil || plain.Result.GetGpuDriverUnrepaired() || plain.Result.GetGpuTopology() != "" || AttestGpuNotes(plain.Result) != nil {
		t.Errorf("a machine without a GPU: %+v, %v", plain, err)
	}
}

// The world of a machine with these cards of model and these NVSwitches, whose profile names topology and what
// newTestNrasDevicesWorld's claims say of its driver and BIOS.
func newTestVerifierTeeBoardWorld(t *testing.T, model string, topology string, cards []*testDevice, switches []*testDevice) *testVerifierTeeWorld {
	t.Helper()
	world := newTestVerifierTeeGpuWorld(t, 1)
	nras := newTestNrasDevicesWorld(t, model, cards, switches)
	world.nras, world.server = nras, newTestNrasServer(t, nras)
	world.chutes.gpus, world.chutes.switches = cards, switches
	tdx := world.chutes.tdx
	tdx.policy.Roots.NvidiaNras = nras.policy.Roots.NvidiaNras
	profile := tdx.profile
	profile.GpuModel, profile.GpuCount, profile.GpuTopology, profile.GpuDriverMin = model, uint32(len(cards)), topology, "595.112.13"
	profile.GpuVbiosReleases = []*ComputePolicyGpuVbiosRelease{{Version: "97.00.88.00.0f", Release: "1.8.0"}}
	if topology == attestGpuTopologyPpcie {
		profile.GpuSwitchBiosReleases = []*ComputePolicyGpuVbiosRelease{{Version: "96.10.55.00.01", Release: "1.8.0"}}
	}
	client, err := NewAttestNrasClient(&AttestNrasClientArgs{Dialer: world.server.dialer, Settings: tdx.settings, Clock: tdx.clock})
	if err != nil {
		t.Fatal(err)
	}
	world.gpus = client
	return world
}

// A whole board passes where the signed profile names exactly it: Hopper's eight cards with their four NVSwitches, each
// judged by NVIDIA too, whose links the person is told are not encrypted; and Blackwell's, in NVIDIA's newer layout and
// its newer token, with nothing to tell.
func TestVerifierTeeWholeBoardVerifies(t *testing.T) {
	cards, switches := newTestBoard(t, 1)
	world := newTestVerifierTeeBoardWorld(t, "h200", attestGpuTopologyPpcie, cards, switches)
	pass, err := world.verify()
	if err != nil {
		t.Fatal(err)
	}
	if notes := AttestGpuNotesText(AttestGpuNotes(pass.Result)); len(pass.Result.GetGpus()) != 8 || pass.Result.GetGpuTopology() != "ppcie" ||
		pass.Result.GetGpuDriverUnrepaired() || notes != "This machine’s GPUs talk to each other unencrypted." {
		t.Fatalf("the board's pass says %q: %+v", notes, pass.Result)
	}
	asked := &struct {
		Nonce    string            `json:"nonce"`
		Arch     string            `json:"arch"`
		Version  string            `json:"claims_version"`
		Evidence []json.RawMessage `json:"evidence_list"`
	}{}
	world.server.edit(func(server *testNrasServer) {
		if err := json.Unmarshal(server.switchesRequested, asked); err != nil {
			t.Fatal(err)
		}
	})
	gpuNonce := attestChutesGpuNonce(world.chutes.nonce, world.chutes.e2eKey)
	if asked.Nonce != hex.EncodeToString(gpuNonce[:]) || asked.Arch != "LS10" || asked.Version != "3.0" || len(asked.Evidence) != 4 {
		t.Fatalf("NVIDIA was asked of the switches: %+v", asked)
	}

	headed := newTestCards(t, attestChipBlackwellB300, 8)
	for _, card := range headed {
		card.headed = true
	}
	world = newTestVerifierTeeBoardWorld(t, "b300", attestGpuTopologyMpt, headed, nil)
	pass, err = world.verify()
	if err != nil {
		t.Fatal(err)
	}
	if pass.Result.GetGpuTopology() != "mpt" || AttestGpuNotes(pass.Result) != nil {
		t.Fatalf("the Blackwell board's pass: %+v", pass.Result)
	}
	requested, _ := world.server.seen()
	if err := json.Unmarshal(requested, asked); err != nil || asked.Version != "4.0" || asked.Arch != "BLACKWELL" {
		t.Fatalf("NVIDIA was asked of the cards: %+v, %v", asked, err)
	}
}

// A board that is not whole, not one, or not the profile's is refused at the GPU check, whatever flags stand beside its
// reports (testChutesWorld.entry writes "ppcie" beside each).
func TestVerifierTeeBoardRefused(t *testing.T) {
	cards, switches := newTestBoard(t, 1)
	otherCards, otherSwitches := newTestBoard(t, 2)
	switchClaims := func(name string, value any) func(world *testVerifierTeeWorld) {
		return func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) { server.world.switches[3][name] = value })
		}
	}
	// the last card or switch in place of the board's, with NVIDIA's word for it
	lastCard := func(card *testDevice) func(world *testVerifierTeeWorld) {
		return func(world *testVerifierTeeWorld) {
			world.chutes.gpus = append(slices.Clone(cards[:7]), card)
			world.server.edit(func(server *testNrasServer) {
				server.world.gpus[7][attestNrasClaimSerial], server.world.gpus[7][attestNrasClaimChip] = card.serial, card.chip
			})
		}
	}
	lastSwitch := func(device *testDevice) func(world *testVerifierTeeWorld) {
		return func(world *testVerifierTeeWorld) {
			world.chutes.switches = append(slices.Clone(switches[:3]), device)
			world.server.edit(func(server *testNrasServer) { server.world.switches[3][attestNrasClaimSerial] = device.serial })
		}
	}
	flagAlone, open := cards[7].clone(), switches[3].clone()
	flagAlone.sign(attestDeviceFieldMode, nil)
	open.sign(attestDeviceFieldLock, []byte{0})
	blackwell := newTestDevice(t, attestChipBlackwell, "1650035000077")
	blackwell.signMode(attestDeviceModePpcie)
	for _, test := range []struct {
		name string
		says string
		edit func(world *testVerifierTeeWorld)
	}{
		{name: "a card missing", says: "7 GPUs", edit: func(world *testVerifierTeeWorld) { world.chutes.gpus = cards[:7] }},
		{name: "a card twice", says: "twice", edit: lastCard(cards[0])},
		{name: "a card from another machine", says: "GPU 7 links other", edit: lastCard(otherCards[7])},
		{name: "a card of another model", says: "different chips", edit: lastCard(blackwell)},
		{name: "a flag without a signed mode", says: "GPU 7: its report signs no mode", edit: lastCard(flagAlone)},
		{name: "a switch missing", says: "3 NVSwitches", edit: func(world *testVerifierTeeWorld) { world.chutes.switches = switches[:3] }},
		{name: "every switch missing", says: "0 NVSwitches", edit: func(world *testVerifierTeeWorld) { world.chutes.switches = nil }},
		{name: "a switch twice", says: "twice", edit: lastSwitch(switches[0])},
		{name: "a switch from another machine", says: "NVSwitch 3 links other", edit: lastSwitch(otherSwitches[3])},
		{name: "a switch that another card can join", says: "NVSwitch 3 is not locked", edit: lastSwitch(open)},
		{name: "another nonce", says: "another nonce", edit: func(world *testVerifierTeeWorld) { world.chutes.gpuNonce = testDeviceNonce }},
		{name: "a switch in debug", says: attestNrasClaimDebug, edit: switchClaims(attestNrasClaimDebug, "enabled")},
		{name: "a switch that measures otherwise", says: attestNrasClaimMeasurements, edit: switchClaims(attestNrasClaimMeasurements, "fail")},
		{name: "a switch whose signature NVIDIA doesn't confirm", says: "signature-verified", edit: switchClaims("x-nvidia-switch-attestation-report-signature-verified", false)},
		{name: "NVIDIA's word of another switch", says: "another device than NVSwitch 3", edit: switchClaims(attestNrasClaimSerial, "5")},
		{name: "an unlisted switch BIOS", says: "NVSwitch's BIOS", edit: switchClaims(attestNrasClaimSwitchVersion, "96.10.55.00.02")},
		{name: "a switch that NVIDIA leaves out", says: "3 NVSwitch tokens", edit: func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) { server.world.switches = server.world.switches[:3] })
		}},
		{name: "a revoked switch", says: "revoked serial", edit: func(world *testVerifierTeeWorld) {
			world.chutes.tdx.policy.Revoked.GpuSerials = []string{switches[3].serial}
		}},
		{name: "a profile of encrypted links", says: "", edit: func(world *testVerifierTeeWorld) { world.chutes.tdx.profile.GpuTopology = attestGpuTopologyMpt }},
		{name: "a profile without the switches' BIOS", says: "", edit: func(world *testVerifierTeeWorld) { world.chutes.tdx.profile.GpuSwitchBiosReleases = nil }},
		{name: "a profile of another card", says: "are not profile", edit: func(world *testVerifierTeeWorld) { world.chutes.tdx.profile.GpuModel = "b200" }},
		{name: "a profile of a card that isn't reviewed", says: "are not profile", edit: func(world *testVerifierTeeWorld) { world.chutes.tdx.profile.GpuModel = "a100" }},
	} {
		world := newTestVerifierTeeBoardWorld(t, "h200", attestGpuTopologyPpcie, cards, switches)
		test.edit(world)
		pass, err := world.verify()
		if pass != nil {
			t.Errorf("%s passed", test.name)
			continue
		}
		requireAttestChecks(t, err, AttestCheckGpu)
		if !strings.Contains(err.Error(), test.says) {
			t.Errorf("%s: %v, want it to say %q", test.name, err, test.says)
		}
	}

	// the newer token's own claims, and two layouts in one machine
	headed := newTestCards(t, attestChipBlackwellB300, 2)
	for _, card := range headed {
		card.headed = true
	}
	for name, edit := range map[string]func(world *testVerifierTeeWorld){
		"an old answer about certificates": func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) {
				server.world.gpus[1]["x-nvidia-gpu-attestation-report-cert-chain"].(map[string]any)[attestNrasClaimOcspFresh] = false
			})
		},
		"a token of another version": func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) { server.world.gpus[1][attestNrasClaimGpuVersion] = "3.0" })
		},
		"two layouts": func(world *testVerifierTeeWorld) {
			plain := headed[1].clone()
			plain.headed = false
			world.chutes.gpus = []*testDevice{headed[0], plain}
		},
	} {
		world := newTestVerifierTeeBoardWorld(t, "b300", attestGpuTopologyMpt, headed, nil)
		edit(world)
		if pass, err := world.verify(); pass != nil {
			t.Errorf("%s passed", name)
		} else {
			requireAttestChecks(t, err, AttestCheckGpu)
		}
	}
}

// Vendor signatures, a nonce derived from the device and the instance
// key, and two real test serials do not imply that the policy takes the
// machine: this profile names no driver, VBIOS or topology.
func TestVerifierTeeRequiresGpuFloor(t *testing.T) {
	world := newTestVerifierTeeWorld(t)
	verifier := world.verifier()
	evidence := world.chutes.evidence()
	tdx := world.chutes.tdx
	instance := evidence.Instance(world.chutes.instanceId)
	gpuNonce := attestChutesGpuNonce(world.chutes.nonce, world.chutes.e2eKey)
	verdict, err := verifier.verifyGpus(t.Context(), instance.Gpus, 2, gpuNonce[:], tdx.policy, tdx.profile, tdx.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	gpus := verdict.gpus
	if verdict.verifier != "nras" || len(gpus) != 2 || gpus[0].Model != "b200" || gpus[1].Model != "b200" ||
		gpus[0].Serial != "1650035000000" || gpus[1].Serial != "1650035000001" || gpus[0].topology != "mpt" || gpus[1].topology != "mpt" {
		t.Fatalf("independent GPU verification %s %v", verdict.verifier, gpus)
	}
	requested, _ := world.server.seen()
	request := map[string]any{}
	if err := json.Unmarshal(requested, &request); err != nil {
		t.Fatal(err)
	}
	if request["nonce"] != hex.EncodeToString(gpuNonce[:]) || request["arch"] != "BLACKWELL" {
		t.Fatalf("NRAS was asked %v", request)
	}
	key := sha256.Sum256(world.chutes.e2eKey)
	pass, err := verifier.Verify(t.Context(), &AttestEvidence{Provider: testVerifierTeeProvider, InstanceId: world.chutes.instanceId, Chutes: evidence}, AttestSchemeChutesE2e, world.chutes.expected())
	requireAttestChecks(t, err, AttestCheckGpu)
	if pass != nil || verifier.Pass(testVerifierTeeProvider, world.chutes.instanceId, key) != nil {
		t.Fatal("GPUs without a floor became a usable pass")
	}
}

// A measurement no profile pins is refused: MRTD, RTMR0 or RTMR2 changed at the measurement check, RTMR3 the profile
// pins changed at the replay check, XFAM other than the profile's at its own; and a profile the policy revokes or that
// expired, though every register matches it.
func TestVerifierTeeMeasurementRefused(t *testing.T) {
	edits := []struct {
		check string
		edit  func(world *testVerifierTeeWorld)
	}{
		{check: AttestTeeCheckMeasurement, edit: func(world *testVerifierTeeWorld) { world.chutes.tdx.body.mrTd[0] ^= 0xff }},
		{check: AttestTeeCheckMeasurement, edit: func(world *testVerifierTeeWorld) { world.chutes.tdx.body.rtmrs[0][5] ^= 0x01 }},
		{check: AttestTeeCheckMeasurement, edit: func(world *testVerifierTeeWorld) { world.chutes.tdx.body.rtmrs[2][47] ^= 0x01 }},
		{check: AttestTeeCheckReplay, edit: func(world *testVerifierTeeWorld) { world.chutes.tdx.body.rtmrs[3][0] ^= 0x01 }},
		{check: AttestTeeCheckXfam, edit: func(world *testVerifierTeeWorld) { world.chutes.tdx.profile.Xfam = "e71a060000000001" }},
		{check: AttestTeeCheckProfileRevoked, edit: func(world *testVerifierTeeWorld) {
			world.chutes.tdx.policy.Revoked.Profiles = []string{testVerifierTeeProfile}
		}},
		{check: AttestTeeCheckProfileExpired, edit: func(world *testVerifierTeeWorld) {
			world.chutes.tdx.profile.ExpiresMs = testAttestNow.UnixMilli()
		}},
	}
	for _, vector := range edits {
		world := newTestVerifierTeeWorld(t)
		vector.edit(world)
		_, err := world.verify()
		requireAttestChecks(t, err, vector.check)
		if requested, _ := world.server.seen(); requested != nil {
			t.Fatalf("NRAS was asked for a machine whose CPU evidence was refused at %s", vector.check)
		}
	}
}

// A TCB level the policy does not take is refused at the TCB check: OutOfDate and Revoked, though the policy takes
// SWHardeningNeeded; SWHardeningNeeded for an advisory the policy does not name. SWHardeningNeeded for an advisory it
// names passes, and the result reports the level.
func TestVerifierTeeTcbRefused(t *testing.T) {
	takesHardening := func(world *testVerifierTeeWorld, status string, advisory string) {
		world.chutes.tdx.policy.Tcb.Tdx.Statuses = []string{ComputePolicyTdxUpToDate, ComputePolicyTdxSwHardeningNeeded}
		world.chutes.tdx.policy.Tcb.Tdx.Advisories = []string{"INTEL-SA-00615"}
		world.chutes.tdx.collateral.status = status
		world.chutes.tdx.collateral.advisories = []string{advisory}
	}
	for _, status := range []string{"OutOfDate", "Revoked", "OutOfDateConfigurationNeeded"} {
		world := newTestVerifierTeeWorld(t)
		takesHardening(world, status, "INTEL-SA-00615")
		_, err := world.verify()
		requireAttestChecks(t, err, AttestTeeCheckTcb)
	}

	world := newTestVerifierTeeWorld(t)
	takesHardening(world, ComputePolicyTdxSwHardeningNeeded, "INTEL-SA-00837")
	_, err := world.verify()
	requireAttestChecks(t, err, AttestTeeCheckTcb)

	world = newTestVerifierTeeCpuWorld(t)
	takesHardening(world, ComputePolicyTdxSwHardeningNeeded, "INTEL-SA-00615")
	pass, err := world.verify()
	if err != nil {
		t.Fatal(err)
	}
	if pass.Result.GetTcb() != ComputePolicyTdxSwHardeningNeeded || !slices.Equal(pass.Tdx.TcbAdvisories, []string{"INTEL-SA-00615"}) {
		t.Fatalf("the TCB reported %s %v", pass.Result.GetTcb(), pass.Tdx.TcbAdvisories)
	}
}

// Collateral the policy does not take is refused at the collateral check, naming the collateral client's: older than
// the policy's maximum age for Intel, or under its minimum TCB evaluation data number. A PCK certificate on its CA's
// CRL is refused at revocation, and a platform whose PPID the policy revokes at chip_revoked.
func TestVerifierTeeCollateralRefused(t *testing.T) {
	world := newTestVerifierTeeWorld(t)
	world.chutes.tdx.collateral.issued = testAttestNow.Add(-8 * 24 * time.Hour)
	world.chutes.tdx.collateral.nextUpdate = testAttestNow.Add(22 * 24 * time.Hour)
	_, err := world.verify()
	requireAttestChecks(t, err, AttestTeeCheckCollateral)
	if AttestCollateralCheckOf(err) != AttestCollateralCheckAge {
		t.Fatalf("err %v, want the collateral client's age check", err)
	}

	world = newTestVerifierTeeWorld(t)
	world.chutes.tdx.collateral.evaluation = 16
	_, err = world.verify()
	requireAttestChecks(t, err, AttestTeeCheckCollateral)
	if AttestCollateralCheckOf(err) != AttestCollateralCheckTcbEvaluation {
		t.Fatalf("err %v, want the collateral client's TCB evaluation check", err)
	}

	world = newTestVerifierTeeWorld(t)
	world.chutes.tdx.collateral.revokedPck = true
	_, err = world.verify()
	requireAttestChecks(t, err, AttestTeeCheckRevocation)

	world = newTestVerifierTeeWorld(t)
	world.chutes.tdx.policy.Revoked.Chips = []*ComputePolicyChip{{Kind: ComputePolicyChipIntelPpid, Id: hex.EncodeToString(testTdxPpid)}}
	_, err = world.verify()
	requireAttestChecks(t, err, AttestTeeCheckChipRevoked)
}

// A debug TD is refused at the debug check, and one without SEPT_VE_DISABLE at its own; a GPU whose debug state NRAS
// reports enabled is refused at the GPU check.
func TestVerifierTeeDebugRefused(t *testing.T) {
	world := newTestVerifierTeeWorld(t)
	world.chutes.tdx.body.tdAttributes |= attestTdxAttributeDebug
	_, err := world.verify()
	requireAttestChecks(t, err, AttestTeeCheckDebug)

	world = newTestVerifierTeeWorld(t)
	world.chutes.tdx.body.tdAttributes = 0
	_, err = world.verify()
	requireAttestChecks(t, err, AttestTeeCheckTdAttributes)

	world = newTestVerifierTeeWorld(t)
	world.server.edit(func(server *testNrasServer) { server.world.gpus[1][attestNrasClaimDebug] = "enabled" })
	_, err = world.verify()
	requireAttestChecks(t, err, AttestCheckGpu)
}

// A key the quote does not bind is refused at the binding: the quote binds another E2E key than the one the broker's
// prepare gave the device, or another certificate than the instance's; and the launch registers, which the inference
// scheme gives no meaning, set.
func TestVerifierTeeKeyNotBoundRefused(t *testing.T) {
	world := newTestVerifierTeeWorld(t)
	world.chutes.reportE2eKey = append(slices.Clone(world.chutes.e2eKey[:len(world.chutes.e2eKey)-1]), world.chutes.e2eKey[len(world.chutes.e2eKey)-1]^1)
	_, err := world.verify()
	requireAttestChecks(t, err, AttestTeeCheckBinding)

	// a relay that swaps the key the device encrypts to: the quote binds the instance's, the device expects the relay's
	world = newTestVerifierTeeWorld(t)
	expected := world.chutes.expected()
	expected.E2ePublicKey = slices.Clone(expected.E2ePublicKey)
	expected.E2ePublicKey[0] ^= 1
	_, err = world.verifyExpecting(testVerifierTeeProvider, world.chutes.instanceId, expected)
	requireAttestChecks(t, err, AttestTeeCheckBinding)

	world = newTestVerifierTeeWorld(t)
	world.chutes.reportSpki = world.chutes.root.certificate.RawSubjectPublicKeyInfo
	_, err = world.verify()
	requireAttestChecks(t, err, AttestTeeCheckBinding)

	for _, edit := range []func(body *testTdxBody){
		func(body *testTdxBody) { body.mrConfigId[0] = 0x01 },
		func(body *testTdxBody) { body.mrOwner[0] = 0x01 },
		func(body *testTdxBody) { body.mrOwnerConfig[47] = 0x01 },
	} {
		world = newTestVerifierTeeWorld(t)
		edit(&world.chutes.tdx.body)
		_, err = world.verify()
		requireAttestChecks(t, err, AttestTeeCheckBinding)
	}

	// and no key at all to bind
	world = newTestVerifierTeeWorld(t)
	expected = world.chutes.expected()
	expected.E2ePublicKey = nil
	_, err = world.verifyExpecting(testVerifierTeeProvider, world.chutes.instanceId, expected)
	requireAttestChecks(t, err, AttestCheckInput)
}

// An instance the device's own read of the provider does not list is refused at the instance check, whatever the
// broker named; evidence read for another provider model id than the policy pins for the model at the model check.
func TestVerifierTeeInstanceNotListedRefused(t *testing.T) {
	world := newTestVerifierTeeWorld(t)
	_, err := world.verifyExpecting(testVerifierTeeProvider, "instance-of-the-brokers", world.chutes.expected())
	requireAttestChecks(t, err, AttestCheckInstance)

	world = newTestVerifierTeeWorld(t)
	evidence := world.chutes.evidence()
	evidence.ChuteId = "a-model-id-the-policy-does-not-pin"
	_, err = world.verifier().Verify(context.Background(), &AttestEvidence{Provider: testVerifierTeeProvider, InstanceId: world.chutes.instanceId, Chutes: evidence}, AttestSchemeChutesE2e, world.chutes.expected())
	requireAttestChecks(t, err, AttestCheckModel)
}

// Evidence for another nonce is refused: the provider's answer made for an earlier nonce, replayed to a device that
// drew a new one, at the body and the binding; GPU tokens NRAS signed for another nonce at the GPU check; and a nonce
// no draw makes, all zeros or of another length, at the nonce check before any evidence is read.
func TestVerifierTeeEvidenceForAnotherNonceRefused(t *testing.T) {
	world := newTestVerifierTeeWorld(t)
	expected := world.chutes.expected()
	expected.Nonce = slices.Clone(expected.Nonce)
	expected.Nonce[31] ^= 1
	_, err := world.verifyExpecting(testVerifierTeeProvider, world.chutes.instanceId, expected)
	requireAttestChecks(t, err, AttestCheckBody, AttestTeeCheckBinding)

	world = newTestVerifierTeeWorld(t)
	world.server.edit(func(server *testNrasServer) {
		server.signNonce = func(asked []byte) []byte { return append([]byte{asked[0] ^ 1}, asked[1:]...) }
	})
	_, err = world.verify()
	requireAttestChecks(t, err, AttestCheckGpu)

	for _, nonce := range [][]byte{make([]byte, 32), world.chutes.nonce[:16]} {
		world = newTestVerifierTeeWorld(t)
		expected = world.chutes.expected()
		expected.Nonce = nonce
		_, err = world.verifyExpecting(testVerifierTeeProvider, world.chutes.instanceId, expected)
		requireAttestChecks(t, err, AttestCheckNonce)
		if world.chutes.tdx.cache.requestCount() != 0 {
			t.Fatalf("%d collateral requests for a nonce refused before the evidence", world.chutes.tdx.cache.requestCount())
		}
	}
}

// A GPU result NRAS does not pass, or one the device cannot trust, is refused at the GPU check: a GPU in DevTools or
// with CC off (measurements not the production RIMs', its VBIOS RIM not found), NRAS's overall result false, a serial
// the policy revokes, tokens under a key that does not chain to the NRAS root the policy pins, evidence for fewer GPUs
// than the profile names or none, and a build without a GPU verifier.
func TestVerifierTeeGpuRefused(t *testing.T) {
	edits := []func(world *testVerifierTeeWorld){
		func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) {
				server.world.gpus[0][attestNrasClaimMeasurements] = "fail"
				server.world.gpus[0]["x-nvidia-gpu-vbios-rim-fetched"] = false
				server.world.gpus[0]["x-nvidia-gpu-vbios-rim-measurements-available"] = false
			})
		},
		func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) { server.world.platform[attestNrasClaimOverallResult] = false })
		},
		func(world *testVerifierTeeWorld) {
			world.chutes.tdx.policy.Revoked.GpuSerials = []string{"1650035000001"}
		},
		func(world *testVerifierTeeWorld) {
			world.chutes.tdx.policy.Roots.NvidiaNras = []string{strings.Repeat("ab", 32)}
		},
		func(world *testVerifierTeeWorld) { world.chutes.gpus = world.chutes.gpus[:1] },
		func(world *testVerifierTeeWorld) { world.chutes.gpus = nil },
		// NVIDIA's word is of another card than the one whose report came, or of another chip
		func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) { server.world.gpus[1][attestNrasClaimSerial] = "1650035000009" })
		},
		func(world *testVerifierTeeWorld) {
			world.server.edit(func(server *testNrasServer) { server.world.gpus[1][attestNrasClaimChip] = attestChipHopper })
		},
		// the cards answered another session than the quote
		func(world *testVerifierTeeWorld) { world.chutes.gpuNonce = testDeviceNonce },
		func(world *testVerifierTeeWorld) { world.gpus = nil },
	}
	for _, edit := range edits {
		world := newTestVerifierTeeWorld(t)
		edit(world)
		pass, err := world.verify()
		if pass != nil {
			t.Fatalf("a GPU vector passed: %+v", pass.Result)
		}
		requireAttestChecks(t, err, AttestCheckGpu)
	}
}

// Each provider's evidence is checked under its own line on the one path: evidence of one provider's image is refused as
// another provider's at the measurement check, and passes as its own.
// A provider the policy does not list, or whose entry does not give the scheme, is refused at the policy check.
func TestVerifierTeeProvidersKeepTheirOwnLines(t *testing.T) {
	world := newTestVerifierTeeCpuWorld(t)
	other := *world.chutes.tdx.provider
	other.Id = "synthteeb"
	profile := *other.Profiles[0]
	profile.Id, profile.Mrtd = "synthteeb-1", testAttestMeasured("another image", 48)
	other.Profiles = []*ComputePolicyProfile{&profile}
	world.chutes.tdx.policy.Providers = append(world.chutes.tdx.policy.Providers, &other)
	_, err := world.verifyExpecting(other.Id, world.chutes.instanceId, world.chutes.expected())
	requireAttestChecks(t, err, AttestTeeCheckMeasurement)
	if _, err := world.verify(); err != nil {
		t.Fatalf("the evidence as its own provider's: %v", err)
	}

	world = newTestVerifierTeeWorld(t)
	_, err = world.verifyExpecting("unlistedtee", world.chutes.instanceId, world.chutes.expected())
	requireAttestChecks(t, err, AttestTeeCheckPolicy)

	world = newTestVerifierTeeWorld(t)
	world.chutes.tdx.provider.Schemes = []string{ComputePolicySchemeEnclave}
	_, err = world.verify()
	requireAttestChecks(t, err, AttestTeeCheckPolicy)
}

// A scheme this build does not bind fails closed: refused at the policy check where the provider's entry does not give
// it, and at the input check where an entry built past the policy's parser does, before any evidence is read; the
// layout a provider's own scheme needs waits on its verified inputs, and until then nothing of it passes.
func TestVerifierTeeSchemeThisBuildDoesNotBindRefused(t *testing.T) {
	scheme := AttestScheme("synthtee-e2e-v1")
	world := newTestVerifierTeeWorld(t)
	evidence := world.chutes.evidence()
	_, err := world.verifier().Verify(context.Background(), &AttestEvidence{Provider: testVerifierTeeProvider, InstanceId: world.chutes.instanceId, Chutes: evidence}, scheme, world.chutes.expected())
	requireAttestChecks(t, err, AttestTeeCheckPolicy)

	world.chutes.tdx.provider.Schemes = append(world.chutes.tdx.provider.Schemes, string(scheme))
	_, err = world.verifier().Verify(context.Background(), &AttestEvidence{Provider: testVerifierTeeProvider, InstanceId: world.chutes.instanceId, Chutes: evidence}, scheme, world.chutes.expected())
	requireAttestChecks(t, err, AttestCheckInput)
	if world.chutes.tdx.cache.requestCount() != 0 {
		t.Fatalf("%d collateral requests for a scheme this build does not bind", world.chutes.tdx.cache.requestCount())
	}
	if requested, _ := world.server.seen(); requested != nil {
		t.Fatal("NRAS was asked for a scheme this build does not bind")
	}
}

// An SEV-SNP enclave as the front door verifies it: the SEV-SNP world's report carrying an enclave's ur-enclave-v1
// report data, HOST_DATA zero, and the device's verifier over the world's policy. SEV-SNP evidence takes this scheme
// today; the inference path's wrapper reads TDX alone, so no SEV-SNP vector goes through chutes-e2e-v1.
type testVerifierSnpWorld struct {
	t        *testing.T
	snp      *testSnpWorld
	enclave  *testAttestEnclave
	verifier *AttestVerifier
}

// The enclave world over snp, whose report passes every check until a test changes one.
func newTestVerifierSnpWorld(t *testing.T, snp *testSnpWorld) *testVerifierSnpWorld {
	t.Helper()
	enclave := newTestAttestEnclave(t, "snp", []byte("a test enclave's bootstrap bundle"))
	reportData := enclave.reportData(nil)
	snp.report.ReportData = slices.Clone(reportData[:])
	snp.report.HostData = make([]byte, attestHostDataByteCount)
	verifier := newTestAttestVerifier(t, func() *ComputePolicy { return snp.policy }, snp.client, snp.settings, snp.clock)
	return &testVerifierSnpWorld{t: t, snp: snp, enclave: enclave, verifier: verifier}
}

// What the device expects of the enclave under ur-enclave-v1: a report shows no RTMR3 to replay SHA-256(B) in.
func (self *testVerifierSnpWorld) expected() *AttestExpected {
	expected := self.enclave.expected()
	expected.ReplayedBootstrap = false
	return expected
}

// Serves the collateral, signs the report and verifies it through the front door.
func (self *testVerifierSnpWorld) verify(expected *AttestExpected) (*AttestPass, error) {
	self.t.Helper()
	self.snp.serve()
	return self.verifier.Verify(context.Background(), &AttestEvidence{Provider: "testtee", Cpu: ComputePolicyCpuSnp, Quote: self.snp.raw(), InstanceId: "vm-snp-1"}, AttestSchemeEnclave, expected)
}

// The valid SEV-SNP vector passes through the front door, one use; each invalid one is refused at its check: a
// measurement no profile pins, the guest policy's DEBUG, a VMPL other than 0, a chip the policy revokes, HOST_DATA the
// scheme gives no meaning, report data for another nonce or other keys, and firmware under the family's minimum with a
// VCEK genuinely at that TCB.
func TestVerifierSnpEnclaveVectors(t *testing.T) {
	world := newTestVerifierSnpWorld(t, newTestSnpKeyHoldingWorld(t))
	pass, err := world.verify(world.expected())
	if err != nil {
		t.Fatal(err)
	}
	if pass.Snp == nil || pass.Tdx != nil || !pass.OneUse || pass.Result.GetCpu() != ComputePolicyCpuSnp || pass.Result.GetProfileId() != "snp-test-1" {
		t.Fatalf("the pass %+v", pass.Result)
	}

	edits := []struct {
		check string
		edit  func(world *testVerifierSnpWorld, expected *AttestExpected)
	}{
		{check: AttestTeeCheckMeasurement, edit: func(world *testVerifierSnpWorld, expected *AttestExpected) { world.snp.report.Measurement[0] ^= 0xff }},
		{check: AttestTeeCheckDebug, edit: func(world *testVerifierSnpWorld, expected *AttestExpected) { world.snp.report.Policy |= 1 << 19 }},
		{check: AttestTeeCheckVmpl, edit: func(world *testVerifierSnpWorld, expected *AttestExpected) { world.snp.report.Vmpl = 1 }},
		{check: AttestTeeCheckChipRevoked, edit: func(world *testVerifierSnpWorld, expected *AttestExpected) {
			world.snp.policy.Revoked.Chips = []*ComputePolicyChip{{Kind: ComputePolicyChipAmdChipId, Id: hex.EncodeToString(world.snp.chipId[:])}}
		}},
		{check: AttestTeeCheckBinding, edit: func(world *testVerifierSnpWorld, expected *AttestExpected) { world.snp.report.HostData[0] = 0x01 }},
		{check: AttestTeeCheckBinding, edit: func(world *testVerifierSnpWorld, expected *AttestExpected) {
			expected.Nonce = slices.Clone(expected.Nonce)
			expected.Nonce[0] ^= 1
		}},
		{check: AttestTeeCheckBinding, edit: func(world *testVerifierSnpWorld, expected *AttestExpected) {
			expected.EnclaveKeys = newTestAttestEnclave(t, "snp other", []byte("another enclave's bootstrap bundle")).keys
		}},
	}
	for _, vector := range edits {
		world := newTestVerifierSnpWorld(t, newTestSnpKeyHoldingWorld(t))
		expected := world.expected()
		vector.edit(world, expected)
		_, err := world.verify(expected)
		requireAttestChecks(t, err, vector.check)
	}

	world = newTestVerifierSnpWorld(t, newTestSnpWorldOf(t, ComputePolicyAmdMilan, sevkds.TCBVersionV0{BlSpl: 3, TeeSpl: 0, SnpSpl: 0x1e, UcodeSpl: 0xd5}, nil))
	_, err = world.verify(world.expected())
	requireAttestChecks(t, err, AttestTeeCheckFirmware)
}
