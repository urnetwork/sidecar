//go:build !ios_extension && !sidecar_http

// A draft comparison is part of its own approval even if a matched offer
// costs no balance. Test closed choices through the person's install flow.
package sidecar_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Off makes no private quote request. A separate recipient, even under
// an existing worker's run limit, needs its own confirmed disclosure.
func TestProgramTemplateDraftApproval(t *testing.T) {
	world, standing, host, request := templateService(t)
	request.Template = "evals"
	request.DraftModel = "none-model"
	if _, err := standing.PreviewTemplate(t.Context(), request); err == nil {
		t.Fatal("missing offer")
	}
	offer := sidecar.ProgramTemplateDraftQuote{Model: "none-model", Label: "none", DisclosureId: "inference:example", DisclosureVersion: 3}
	calls := 0
	host.snapshot.DraftQuote = func(model string) (sidecar.ProgramTemplateDraftQuote, error) {
		calls++
		if model != offer.Model {
			t.Fatal("wrong model")
		}
		return offer, nil
	}
	request.DraftModel = ""
	off, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil || off.Drafts != nil || calls != 0 {
		t.Fatal("drafts off", err)
	}
	request.DraftModel = offer.Model
	preview, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil || preview.Drafts == nil || *preview.Drafts != offer || preview.PreviewSha256 == off.PreviewSha256 || !preview.CanInstall {
		t.Fatal("reviewed quote", err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	offer.DisclosureVersion++
	if _, err := standing.InstallTemplate(t.Context(), request, true); err == nil || len(world.gate.presented) != 0 {
		t.Fatal("stale disclosure reached approval")
	}
	offer.DisclosureVersion--
	offer.ExtraNanoUsd = ^uint64(0)
	if _, err := standing.InstallTemplate(t.Context(), request, true); err == nil || len(world.gate.presented) != 0 {
		t.Fatal("overflow reached approval")
	}
	offer.ExtraNanoUsd = 0
	result, err := standing.InstallTemplate(t.Context(), request, true)
	if err != nil || result.Pending == "" || len(world.gate.presented) != 1 || host.opens != 0 {
		t.Fatal("private approval", err)
	}
	card, err := sidecar.ParseProgramScheduleAction(world.gate.presented[0], nil)
	if err != nil || card.Template == nil || card.Template.Drafts == nil || *card.Template.Drafts != offer || card.Template.PreviewSha256.String() != preview.PreviewSha256 ||
		!strings.Contains(strings.Join(card.Lines(), " "), "inference:example version 3") {
		t.Fatal("draft recipient missing", err)
	}
	version, err := world.store.Get(t.Context(), result.Program)
	if err != nil || version.Program.Template.Selection.DraftModel != offer.Model {
		t.Fatal("choice not installed", err)
	}
	before, err := sidecar.ProgramManifestSha256(version.Program)
	if err != nil {
		t.Fatal(err)
	}
	version.Program.Template.Selection.DraftModel = ""
	after, err := sidecar.ProgramManifestSha256(version.Program)
	if err != nil || after == before {
		t.Fatal("choice not covered", err)
	}
	card.Template.Drafts = nil
	altered, err := sidecar.NewProgramScheduleAction(card, nil)
	if err != nil || bytes.Equal(altered.Bytes, world.gate.presented[0]) {
		t.Fatal("quote absent from the action", err)
	}
}

// A worker model, an auto suggestion or a non-eval template can never be
// used as a private drafting offer. A missing disclosure is not a fallback.
func TestProgramTemplateDraftRefusals(t *testing.T) {
	_, standing, host, request := templateService(t)
	request.DraftModel = "none-model"
	calls := 0
	host.snapshot.DraftQuote = func(model string) (sidecar.ProgramTemplateDraftQuote, error) {
		calls++
		return sidecar.ProgramTemplateDraftQuote{Model: model, Label: "none"}, nil
	}
	if _, err := standing.PreviewTemplate(t.Context(), request); err == nil || calls != 0 {
		t.Fatal("drafting on guardrails")
	}
	request.Template = "evals"
	for _, model := range []string{"auto", "none", "   ", " none-model", "none-model ", "none- model"} {
		request.DraftModel = model
		if _, err := standing.PreviewTemplate(t.Context(), request); err == nil || calls != 0 {
			t.Fatal("implicit choice", model)
		}
	}
	request.DraftModel = "none-model"
	if _, err := standing.PreviewTemplate(t.Context(), request); err == nil || calls != 1 {
		t.Fatal("no separate disclosure")
	}
}
