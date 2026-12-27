//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"math"
	"testing"
)

// Synthetic catalog with distinct model families. No provider is contacted.
func testHarnessReviewModel(name, family string, kind InferCatalogKind) *InferCatalogResolution {
	entry := testInferRemoteEntry("example", name, ComputeLabelA1, InferEffortHigh)
	entry.Family = family
	entry.Kind = kind
	return &InferCatalogResolution{Entry: entry, Name: entry.Name(InferEffortHigh), Effort: InferEffortHigh}
}

// The resolver checks the whole program, including fields outside the
// manifest hash. A changed goal does not retain the reviewed approval.
func TestHarnessReviewProgramDefinition(t *testing.T) {
	current := testProgramDefinition()
	if err := checkReviewDefinition(current.clone(), current); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*Program){
		func(p *Program) { p.Description += " another goal" },
		func(p *Program) { p.Trusted = !p.Trusted },
		func(p *Program) { p.Agents[0].Spec.Reviewer = &HarnessReviewer{Model: "auto"} },
	} {
		next := current.clone()
		edit(next)
		if checkReviewDefinition(next, current) == nil {
			t.Fatal("a replacement borrowed the prior quote")
		}
	}
}

// An installed or proposed program binds the concrete model and charge.
// A stale disclosure or unrepresentable double hold cannot be confirmed.
func TestHarnessReviewProgramQuote(t *testing.T) {
	selected := testHarnessReviewModel("reviewer", "family", InferCatalogKindTee)
	pick := &harnessReviewPick{selection: selected, sameFamily: true}
	choice := HarnessReviewer{Model: "auto", On: true}
	card, err := programReviewCard(choice, pick, nil, 800)
	if err != nil || card.Choice != "auto" || card.Model != selected.Name || !card.SameFamily || card.WorstCaseNanoUsd != 800 || card.DisclosureId != "" {
		t.Fatalf("auto %#v %v", card, err)
	}
	if _, err := programReviewCard(choice, pick, nil, math.MaxUint64); err == nil {
		t.Fatal("overflow accepted")
	}
	choice.Model = selected.Name
	selected.Entry.Kind = InferCatalogKindDirect
	selected.Entry.Label = ComputeLabelNone
	proof := &HarnessReviewDisclosure{Model: selected.Name, Id: selected.Entry.DisclosureId(), Version: 3, Label: string(ComputeLabelNone)}
	card, err = programReviewCard(choice, pick, proof, 800)
	if err != nil || card.Choice != "named" || card.DisclosureId != proof.Id || card.DisclosureVersion != 3 {
		t.Fatalf("named %#v %v", card, err)
	}
	for _, bad := range []*HarnessReviewDisclosure{nil, {Id: proof.Id, Label: proof.Label, Model: selected.Name}, {Id: proof.Id, Label: proof.Label, Model: "different", Version: 3}} {
		if _, err := programReviewCard(choice, pick, bad, 800); !errors.Is(err, ErrHarnessReviewAcknowledgment) {
			t.Fatalf("missing exact disclosure: %v", err)
		}
	}
	off := &HarnessAgentSpec{Reviewer: &HarnessReviewer{Model: "auto", On: false}}
	card, err = (&Sidecar{}).programReviewer(t.Context(), nil, off, nil)
	if err != nil || card != (ProgramStandingReviewer{Choice: "none"}) {
		t.Fatalf("off %#v %v", card, err)
	}
}

// One listing of an enclave's models reads its sponsor's picks once, and the next one reads them again.
func TestProgramReviewersEnclaveConfig(t *testing.T) {
	device, other := &Sidecar{settings: DefaultSidecarSettings()}, &Sidecar{settings: DefaultSidecarSettings()}
	reads, fail := 0, errors.New("away")
	read := func(config *MemberHarnessConfigRead, err error) func() (*MemberHarnessConfigRead, error) {
		return func() (*MemberHarnessConfigRead, error) {
			reads++
			return config, err
		}
	}
	ctx := device.withModelEnclaveConfigCheck(t.Context())
	check := ctx.Value(modelEnclaveConfigCheckKey{}).(*modelEnclaveConfigCheck)
	if config, err := check.config(read(nil, fail)); config != nil || !errors.Is(err, fail) {
		t.Fatalf("a failed read answers %v, %v", config, err)
	}
	first := &MemberHarnessConfigRead{Version: 3}
	for range 3 {
		if config, err := check.config(read(first, nil)); err != nil || config != first {
			t.Fatalf("the check reads %v, %v", config, err)
		}
	}
	if config, err := device.modelEnclaveConfig(ctx); err != nil || config != first || reads != 2 {
		t.Fatalf("a step of the check reads %v, %v after %d reads", config, err, reads)
	}
	// another device's step and the next check take nothing from it
	if config, err := other.modelEnclaveConfig(ctx); err == nil {
		t.Fatalf("another device reads %v", config)
	}
	if config, err := device.modelEnclaveConfig(device.withModelEnclaveConfigCheck(ctx)); err == nil {
		t.Fatalf("the next check reads %v", config)
	}
}
