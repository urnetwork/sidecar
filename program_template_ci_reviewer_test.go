//go:build !ios_extension && !sidecar_http

// The CI template's personal setup and its kind 29 action share the same
// reviewer, two-check expense and limits. All effects use the in-memory host.
package sidecar_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Exercise Auto on the actual sealed CI recipe. Neither a proposed off
// switch nor a changed price can replace the original approved terms.
func TestProgramTemplateCiReviewer(t *testing.T) {
	world, standing, host, request := templateService(t)
	ctx := t.Context()
	request.Template = "ci-gate"
	host.snapshot.Files = map[string]string{"go.mod": ""}
	card := &sidecar.ProgramStandingReviewer{Choice: "auto", Model: "fixture/reviewer", Label: "A1", WorstCaseNanoUsd: 150_000_000}
	sidecar.TemplateReviewersForTest(standing, nil, card)
	preview, err := standing.PreviewTemplate(ctx, request)
	if err != nil || preview == nil || !preview.CanInstall || preview.Template != request.Template || preview.Task != "ops" ||
		preview.Trigger != "weekly mon 06:00" || preview.Prefix != "ur/ci-gate/" ||
		preview.RunNanoUsd != 2_000_000_000 || preview.MonthNanoUsd != 20_000_000_000 || preview.Drafts != nil {
		t.Fatal("unexpected CI setup", err)
	}
	const words = "Independent review before delivery uses fixture/reviewer (auto, A1). Up to $0.15 a check. Two checks hold $0.30."
	if len(preview.Reviewers) != 1 || preview.Reviewers["fixer"] != *card || strings.Count(strings.Join(preview.ReviewLines(), "\n"), words) != 1 {
		t.Fatal("missing CI reviewer or expense")
	}
	request.PreviewSha256 = preview.PreviewSha256
	change := *request
	change.ReviewerModel = "none"
	change.ReviewerQuote = strings.Repeat("a", 64)
	if _, err := standing.InstallTemplate(ctx, &change, true); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) {
		t.Fatal("an unverified switch reached approval", err)
	}
	card.WorstCaseNanoUsd++
	if _, err := standing.InstallTemplate(ctx, request, true); !errors.Is(err, sidecar.ErrProgramInvalid) {
		t.Fatal("a changed expense kept the prior preview", err)
	}
	card.WorstCaseNanoUsd--
	if _, err := standing.InstallTemplate(ctx, request, false); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
		t.Fatal("unconfirmed installation", err)
	}
	if len(world.gate.presented) != 0 || host.opens != 0 {
		t.Fatal("a refused preview opened the host or asked for approval")
	}
	pending, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || pending == nil || pending.Pending == "" || len(world.gate.presented) != 1 || host.opens != 0 {
		t.Fatal("missing personal kind 29 decision", err)
	}
	first := world.gate.presented[0]
	approval, err := sidecar.ParseProgramScheduleAction(first, nil)
	if err != nil || approval == nil || approval.Template == nil || approval.Template.Id != request.Template ||
		approval.Template.PreviewSha256.String() != preview.PreviewSha256 || approval.Template.Repository != request.Repository ||
		approval.Template.Prefix != preview.Prefix || approval.Template.Drafts != nil ||
		approval.Schedule.Trigger != preview.Trigger || approval.Schedule.CheapestBy ||
		approval.RunBudget.Amount != preview.RunNanoUsd || approval.MonthBudget.Amount != preview.MonthNanoUsd ||
		len(approval.Scope.MailRecipients) != 0 || len(approval.Scope.MailDomains) != 0 {
		t.Fatal("CI approval changed its terms", err)
	}
	if len(approval.Agents) != 1 || approval.Agents[0] == nil || approval.Agents[0].Name != "fixer" ||
		approval.Agents[0].Reviewer != *card || strings.Count(strings.Join(approval.Lines(), "\n"), words) != 1 {
		t.Fatal("kind 29 lost the specific reviewer or its two holds")
	}
	world.gate.approved = true
	result, err := standing.InstallTemplate(ctx, request, true)
	if err != nil || result == nil || result.Program != pending.Program || len(world.gate.presented) != 2 ||
		!bytes.Equal(first, world.gate.presented[1]) || host.opens != 1 || len(world.schedules(result.Schedule)) != 1 {
		t.Fatal("approval replay changed the action or schedule", err)
	}
	installed, err := world.store.Get(ctx, result.Program)
	if err != nil || installed == nil || installed.Program == nil || installed.Program.Kind != sidecar.ProgramKindTemplate ||
		len(installed.Program.Agents) != 1 || installed.Program.Agents[0].Spec.Reviewer != nil {
		t.Fatal("the implicit choice was replaced on installation", err)
	}
	installed.Program.Agents[0].Spec.Reviewer = &sidecar.HarnessReviewer{Model: "auto"}
	attempt := &sidecar.ProgramPutArgs{Source: sidecar.RecordSourceObserved, Program: installed.Program, Replaces: &installed.EntryId}
	if _, err := testProgramPut(ctx, world.store, attempt); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
		t.Fatal("an observed definition turned off the personal reviewer", err)
	}
	current, err := world.store.Get(ctx, result.Program)
	if err != nil || current == nil || current.EntryId != installed.EntryId || current.Program == nil ||
		len(current.Program.Agents) != 1 || current.Program.Agents[0].Spec.Reviewer != nil ||
		len(world.schedules(result.Schedule)) != 1 || host.opens != 1 {
		t.Fatal("the refused replacement changed the verified program", err)
	}
}
