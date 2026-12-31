//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// TEE-3, TEE-7 and TEE-8. A broker cannot add a custodian, change an
// interactive price using a second representation, or claim another pin.
func TestTeePlacementCatalog(t *testing.T) {
	policy, err := testAttestVerify(t, "policy.json.sig", false)
	if err != nil {
		t.Fatal(err)
	}
	provider := policy.Provider("teetest")
	model := provider.Model("test-model-27b")
	model.Weights = "test-27b-fp8"
	wire := testInferCatalogAnswerModel(provider.Id, model.Model, protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "A1")
	wire.ProviderModelId = model.ProviderModelId
	wire.Holder = inferTeeCustodian
	wire.Custodian = "Unproven Cloud"
	wire.Region = "Finland"
	wire.Weights = model.Weights
	interactive := &protocol.InferCatalogTier{Name: inferTierInteractive, InputNanoUsdPerMillion: wire.GetInputNanoUsdPerMillion(), OutputNanoUsdPerMillion: wire.GetOutputNanoUsdPerMillion(), CachedInputNanoUsdPerMillion: wire.GetCachedInputNanoUsdPerMillion()}
	batch := &protocol.InferCatalogTier{Name: inferTierBatch, WindowSeconds: 300, InputNanoUsdPerMillion: 600000000}
	wire.Tiers = []*protocol.InferCatalogTier{interactive, batch}
	read := func(input *protocol.InferCatalogModel) *InferCatalogEntry {
		rows, faults, err := InferCatalogAnswerEntries(&protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{input}}, DefaultInferSettings())
		if err != nil || len(faults) != 0 || len(rows) != 1 {
			t.Fatalf("catalog %v %v", faults, err)
		}
		return inferJoinCatalogEntry(rows[0], policy, testAttestNow)
	}
	entry := read(wire)
	if entry == nil || entry.Remote.Holder != inferTeeAnonymous || entry.Remote.RegionClaim != "Finland" || entry.Remote.Weights != model.Weights || len(entry.Remote.Tiers) != 2 {
		t.Fatalf("unexpected placement %+v", entry)
	}
	entry.clone().Remote.Tiers[0].Name = "changed"
	if entry.Remote.Tiers[0].Name != inferTierInteractive {
		t.Fatal("shared a tier backing array")
	}
	for _, version := range []string{"legacy", "other pin", "other weights"} {
		input := proto.Clone(wire).(*protocol.InferCatalogModel)
		switch version {
		case "legacy":
			input.Tiers = nil
			input.Weights = ""
			input.Region = ""
			input.Custodian = ""
			input.Holder = ""
		case "other pin":
			input.ProviderModelId = "other"
		case "other weights":
			input.Weights = "test-27b-fp4"
		}
		if got := read(input); got == nil || got.Remote.Weights != "" || len(got.Remote.Tiers) != 0 || got.Remote.Holder != inferTeeAnonymous {
			t.Fatalf("%s joined a new placement", version)
		}
	}
	for _, tiers := range [][]*protocol.InferCatalogTier{{batch}, {interactive, interactive}, {nil}, {interactive, {Name: inferTierBatch, WindowSeconds: -1}}, {interactive, {Name: "premium"}}, {{Name: inferTierInteractive, InputNanoUsdPerMillion: 1}}} {
		wire.Tiers = tiers
		if err := inferCatalogModelEntry(wire).readPlacementClaims(wire, DefaultInferSettings()); err == nil {
			t.Fatal("accepted malformed or incompatible prices")
		}
	}
}

// TEE-4 and TEE-5. The evidence, provider policy and actual physical
// identity must coincide. Claims never satisfy a residence requirement.
func TestTeePlacementRules(t *testing.T) {
	now := testAttestNow
	policy, err := testAttestVerify(t, "policy.json.sig", false)
	if err != nil {
		t.Fatal(err)
	}
	placement := inferTeePlacement{network: `{"allow":["EU/EEA"]}`, member: `"custodian"`}
	custody := &inferTeeCustody{name: "Facility", place: "Frankfurt", country: "DE", eea: true, chipKind: "test", chipId: "one", policy: policy, expires: now.Add(time.Hour)}
	pass := &AttestPass{ChipKind: "test", ChipId: "one"}
	if !custody.valid(pass, policy, now) || placement.refusal(custody) != "" || custody.valid(pass, policy, now.Add(time.Hour)) || custody.valid(pass, &ComputePolicy{}, now) {
		t.Fatal("invalid evidence freshness or issuer")
	}
	pass.ChipId = "other"
	if custody.valid(pass, policy, now) {
		t.Fatal("custody attached to a different chip")
	}
	outside := *custody
	outside.country = "US"
	outside.eea = false
	if placement.refusal(&outside) == "" || placement.refusal(nil) == "" {
		t.Fatal("member choice widened the network")
	}
	noProof := &inferTeeVerifiedInvocation{attestation: &protocol.AttestationResult{Holder: inferTeeAnonymous, RegionClaim: "Germany", Label: "AP"}}
	if err := (&InferCall{placement: placement}).placementAllows(t.Context(), noProof, now); err == nil {
		t.Fatal("a region claim satisfied residence")
	}
	if err := (&InferCall{Floor: ComputeLabelA2}).placementAllows(t.Context(), noProof, now); err == nil {
		t.Fatal("an anonymous holder met A2")
	}
	check := inferTeePlacement{private: true, privateNamedOnly: true}
	if !strings.Contains(check.refusal(nil), "holder isn't named") {
		t.Fatal("private work sent to an anonymous holder")
	}
	check.privateNamedOnly = false
	if !strings.Contains(check.refusal(nil), "anonymous_eu") {
		t.Fatal("private waiver widened billing rule")
	}
	check.anonymousEu = true
	if check.refusal(nil) != "" {
		t.Fatal("both independent exceptions ignored")
	}
	if line := InferHolderLine(ComputeLabelAp, noProof.attestation); !strings.Contains(line, "anonymous holder") || !strings.Contains(line, "seller says") || InferHolderLine(ComputeLabelNone, noProof.attestation) != "" {
		t.Fatalf("misleading holder %s", line)
	}
}

// A constrained member blocks direct inference and an unsupported broker.
func TestTeePlacementMemberPolicy(t *testing.T) {
	key, _, err := ParseHarnessModelsKey([]byte(`{"residency":{"deny":["US"]}}`), true, DefaultModelsKeySettings(), DefaultInferSettings())
	if err != nil || key.Residency.AllowsCustodian("US", false) || !key.Residency.AllowsCustodian("DE", true) {
		t.Fatalf("read: %v", err)
	}
	gate := NewComputeModelGate(nil, &HarnessModelsKeyRead{Key: key}, nil)
	if gate.Allows("directtest-helper-high", ComputeLabelNone) == nil {
		t.Fatal("direct model admitted under a restriction")
	}
	network := DefaultComputeNetworkModels()
	network.Residency = `"custodian"`
	gate = NewComputeModelGate(network, nil, nil)
	if gate.Allows("teetest-helper-high", ComputeLabelAp) == nil {
		t.Fatal("unsupported projection accepted")
	}
	network.ResidencyEnforced = true
	gate = NewComputeModelGate(network, nil, nil)
	if err := gate.Allows("teetest-helper-high", ComputeLabelAp); err != nil {
		t.Fatal(err)
	}
}

// Unknown billing, an unsigned preference, and an unapproved Admin edit
// each keep the anonymous exception closed. Both positive paths are
// independent of what the seller and the member claim.
func TestTeePlacementAnonymousBilling(t *testing.T) {
	on := true
	admin := NewComputePolicyView(&AclComputeBlock{AnonymousEu: &on}, true).NetworkModels()
	for _, network := range []*ComputeNetworkModels{nil, DefaultComputeNetworkModels(), admin} {
		if reason := inferTeePlacementOf(network, nil).refusal(nil); !strings.Contains(reason, "anonymous_eu") {
			t.Fatalf("missing affirmative outcome: %s", reason)
		}
	}
	if !admin.AnonymousEu {
		t.Fatal("signed preference lost")
	}
	admin.ownerApprovedAnonymousEu = true
	if reason := inferTeePlacementOf(admin, nil).refusal(nil); reason != "" {
		t.Fatal(reason)
	}
	admin.AnonymousEu = false
	if inferTeePlacementOf(admin, nil).refusal(nil) == "" {
		t.Fatal("stale waiver after policy cleared")
	}
	admin.outsideEuAndUk = true
	if reason := inferTeePlacementOf(admin, nil).refusal(nil); reason != "" {
		t.Fatal(reason)
	}
	private := inferTeePlacementOf(admin, nil)
	private.private, private.privateNamedOnly = true, true
	if !strings.Contains(private.refusal(nil), "holder isn't named") {
		t.Fatal("billing outcome overrode a private mark")
	}
	admin.Residency = `"custodian"`
	if !strings.Contains(inferTeePlacementOf(admin, nil).refusal(nil), "where models may run") {
		t.Fatal("billing outcome overrode residency")
	}
}
