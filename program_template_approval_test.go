//go:build !ios_extension && !sidecar_http

// The approved reviewer acts only for the selected program. Starting
// a setup is a read. A changed quote requires a new preview.
package sidecar_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Exercise the member's actual preview, save, gate, activation and restart checks.
func TestProgramTemplateReviewerNamed(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx := t.Context()
	model := "recipient-model"
	request.ReviewerModel = model
	request.ReviewerQuote = strings.Repeat("a", 64)
	quote := &sidecar.HarnessReviewerPreview{
		Template: true, Choice: sidecar.HarnessReviewer{On: true, Model: model}, Quote: request.ReviewerQuote, WorstCaseNanoUsd: 17,
		Disclosure: &sidecar.HarnessReviewDisclosure{Id: "inference:recipient", Model: model, Label: "none", Version: 5},
	}
	card := &sidecar.ProgramStandingReviewer{Choice: "named", Model: model, Label: "none", DisclosureId: quote.Disclosure.Id, DisclosureVersion: 5, WorstCaseNanoUsd: 17}
	if _, err := standing.PreviewTemplate(ctx, request); err == nil {
		t.Fatal("no template quote resolver")
	}
	sidecar.TemplateReviewersForTest(standing, quote, card)
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil || !preview.CanInstall || len(preview.Reviewers) == 0 || preview.Drafts != nil {
		t.Fatal("review", err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	reject := func(reason string) {
		t.Helper()
		_, err := standing.InstallTemplate(ctx, request, true)
		versions, readErr := world.store.List(ctx)
		if err == nil || readErr != nil || len(versions) != 1 || versions[0].EntryId != world.ref.EntryId || len(world.gate.presented) != 0 || host.opens != 0 {
			t.Fatal(reason, err, readErr)
		}
	}
	quote.Template = false
	reject("not a template")
	quote.Template = true
	quote.Quote = strings.Repeat("b", 64)
	reject("changed enrollment")
	quote.Quote = request.ReviewerQuote
	card.SameFamily = true
	reject("changed family")
	card.SameFamily = false
	card.DisclosureVersion++
	reject("changed disclosure")
	card.DisclosureVersion--
	card.WorstCaseNanoUsd++
	reject("changed price")
	card.WorstCaseNanoUsd--
	request.ReviewerModel = ""
	reject("missing choice")
	request.ReviewerModel = model
	request.ReviewerQuote = ""
	reject("missing quote")
	request.ReviewerQuote = quote.Quote
	world.gate.approved = true
	result, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || len(world.gate.presented) != 1 || host.opens != 1 {
		t.Fatal("approved setup", err)
	}
	approval, err := sidecar.ParseProgramScheduleAction(world.gate.presented[0], nil)
	if err != nil || len(approval.Agents) != len(preview.Reviewers) || !strings.Contains(strings.Join(approval.Lines(), " "), "inference:recipient version 5") {
		t.Fatal("disclosure absent", err)
	}
	for _, agent := range approval.Agents {
		if agent.Reviewer != *card || preview.Reviewers[agent.Name] != *card {
			t.Fatal("wrong agent")
		}
	}
	installed, err := world.store.Get(ctx, result.Program)
	if err != nil {
		t.Fatal(err)
	}
	for _, agent := range installed.Program.Agents {
		if agent.Spec.Reviewer == nil || *agent.Spec.Reviewer != quote.Choice || agent.Spec.ReviewerDisclosure == nil ||
			*agent.Spec.ReviewerDisclosure != *quote.Disclosure || agent.Spec.Task != preview.Task {
			t.Fatal("lost confirmed model or task")
		}
	}
}

// Missing differs from explicit off. New installations default to Auto.
// The next release keeps the person's earlier off switch unchanged.
func TestProgramTemplateReviewerUpdate(t *testing.T) {
	world, standing, _, request := templateService(t)
	ctx := t.Context()
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil || len(preview.Reviewers) == 0 {
		t.Fatal("new setup", err)
	}
	for _, reviewer := range preview.Reviewers {
		if reviewer.Choice != "auto" {
			t.Fatal("new setup not Auto")
		}
	}
	quote := &sidecar.HarnessReviewerPreview{Template: true, Choice: sidecar.HarnessReviewer{Model: "auto"}, Quote: strings.Repeat("a", 64)}
	card := &sidecar.ProgramStandingReviewer{Choice: "none"}
	sidecar.TemplateReviewersForTest(standing, quote, card)
	if _, err := standing.PreviewTemplate(ctx, request); err == nil {
		t.Fatal("turned off without personal choice")
	}
	request.ReviewerModel, request.ReviewerQuote = "none", quote.Quote
	preview, err = standing.PreviewTemplate(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	request.PreviewSha256 = preview.PreviewSha256
	world.gate.approved = true
	installed, err := standing.InstallTemplate(ctx, request, true)
	if err != nil {
		t.Fatal(err)
	}
	before, err := world.store.Get(ctx, installed.Program)
	if err != nil {
		t.Fatal(err)
	}
	old := before.Program
	old.Template.Version = "0.9"
	old.Template.Selection.Original = ""
	digest, err := sidecar.ProgramManifestSha256(old)
	if err != nil {
		t.Fatal(err)
	}
	old.Template.Selection.Original = sidecar.ProgramSha256(digest).String()
	world.put(old, &before.EntryId, sidecar.RecordSourceApprover)
	request.Update = true
	request.PreviewSha256, request.ReviewerModel, request.ReviewerQuote = "", "", ""
	updated, err := standing.PreviewTemplate(ctx, request)
	if err != nil || !updated.CanInstall || len(updated.Reviewers) == 0 {
		t.Fatal("update", err)
	}
	for _, reviewer := range updated.Reviewers {
		if reviewer != *card {
			t.Fatal("previous off was lost")
		}
	}
}

// The digest binds the original dependency locks, but the reviewer and
// the returned JSON must never receive a copy of those private files.
func TestProgramTemplateReviewerLocks(t *testing.T) {
	_, standing, host, request := templateService(t)
	host.snapshot.Files["go.sum"] = "private original"
	first, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil || first.Lockfiles["go.sum"] == (sidecar.ProgramSha256{}) {
		t.Fatal("missing original", err)
	}
	raw, err := json.Marshal(first)
	if err != nil || strings.Contains(string(raw), "private original") {
		t.Fatal("copied private lock", err)
	}
	host.snapshot.Files["go.sum"] = "private replacement"
	second, err := standing.PreviewTemplate(t.Context(), request)
	if err != nil || second.PreviewSha256 == first.PreviewSha256 {
		t.Fatal("changed lock retained its digest", err)
	}
}
