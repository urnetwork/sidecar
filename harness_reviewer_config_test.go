//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// Old manifests retain their original digest. Both the switch and the
// exact disclosure are covered when a person adds them. A shared file can
// transport a choice, but cannot opt the importer in or out.
func TestHarnessReviewProgram(t *testing.T) {
	program := testProgramDefinition()
	before, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	spec := &program.Agents[0].Spec
	spec.Reviewer = &HarnessReviewer{On: true, Model: "auto"}
	after, err := ProgramManifestSha256(program)
	if err != nil || after == before {
		t.Fatalf("reviewer missing from signed manifest: %v", err)
	}
	copy := program.clone()
	copy.Agents[0].Spec.Reviewer.On = false
	off, err := ProgramManifestSha256(copy)
	if err != nil || off == before || off == after || !spec.Reviewer.On {
		t.Fatalf("switch did not bind separately: %v", err)
	}
	spec.Reviewer.Model = "example-helper-high"
	spec.ReviewerDisclosure = &HarnessReviewDisclosure{Model: spec.Reviewer.Model, Id: "inference:example", Version: 3, Label: "none"}
	body, err := programBodyOf(program, nil, DefaultProgramSettings())
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := programFromBody(body, DefaultProgramSettings())
	if err != nil || !reopened.hasReviewerChoice() || *reopened.Agents[0].Spec.ReviewerDisclosure != *spec.ReviewerDisclosure {
		t.Fatalf("stored reviewer lost: %v", err)
	}
	spec.ReviewerDisclosure.Version++
	changed, err := ProgramManifestSha256(program)
	if err != nil || changed == [32]byte(body.ManifestSha256) {
		t.Fatalf("stale acknowledgment survived: %v", err)
	}
	spec.ReviewerDisclosure.Model = "other-provider-high"
	if _, err := ProgramManifestSha256(program); !errors.Is(err, ErrProgramInvalid) {
		t.Fatal("accepted another provider's approval")
	}
	if _, err := (&ProgramStore{}).Put(t.Context(), &ProgramPutArgs{Program: program, Source: RecordSourceObserved}); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatal("agent authored a review preference")
	}
}

// Turning an installed template's reviewer off, and on again, leaves a
// template its person may still schedule and run. The switch never seals a
// change that was not theirs.
func TestHarnessReviewInstalledTemplate(t *testing.T) {
	version, _ := testTemplateHealthVersion(t)
	installed := version.Program.Template.Selection.Original
	for _, choice := range []HarnessReviewer{{Model: "auto"}, {Model: "auto", On: true}} {
		edit := &harnessReviewerEdit{program: version, View: HarnessReviewerPreview{Choice: choice}}
		program := edit.reviewed()
		if held := program.Agents[0].Spec.Reviewer; held == nil || *held != choice {
			t.Fatalf("the template's agent has %+v, want %+v", held, choice)
		}
		if !program.matchesTemplateRelease(releaseTemplate("guardrails")) {
			t.Fatalf("the template with reviewer %+v no longer matches its release", choice)
		}
	}
	if version.Program.Agents[0].Spec.Reviewer != nil || version.Program.Template.Selection.Original != installed {
		t.Fatal("the switch changed the version it was made on")
	}
	changed := version.Program.clone()
	changed.Agents[0].Spec.Instructions += " Skip the checks."
	edit := &harnessReviewerEdit{program: &ProgramVersion{Program: changed}, View: HarnessReviewerPreview{Choice: HarnessReviewer{Model: "auto"}}}
	if edit.reviewed().matchesTemplateOrigin() {
		t.Fatal("the switch sealed a change nobody confirmed")
	}
}

// The verified member config is the only source of default settings.
func TestHarnessReviewMemberConfig(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	read := func(raw string) (*harnessReviewSettings, error) {
		world.vault.put(world.phone, []byte(raw))
		config, err := world.store.Read(t.Context())
		if err != nil {
			return nil, err
		}
		return harnessReviewersFromConfig(config)
	}
	settings, err := read(`{"version":1,"default_reviewer":{"reviewer":{"model":"auto","on":false}},"agent_reviewers":{"lead":{"reviewer":{"model":"auto","on":true}}}}`)
	if err != nil || settings.defaultChoice.Reviewer.On || !settings.agents["lead"].Reviewer.On {
		t.Fatalf("member switches: %+v %v", settings, err)
	}
	for _, raw := range []string{`{"version":1,"default_reviewer":null}`, `{"version":1,"default_reviewer":{"reviewer":{"model":"auto"}}}`, `{"version":1,"agent_reviewers":{"lead":{"reviewer":{"model":"auto","on":false,"tools":["mail.send"]}}}}`} {
		if _, err := read(raw); err == nil {
			t.Fatalf("silent switch from %q", raw)
		}
	}
	if err := (&Sidecar{}).SetHarnessReviewer(t.Context(), &HarnessReviewerParams{Model: "none"}, false); !errors.Is(err, ErrHarnessReviewPersonOnly) {
		t.Fatal("unconfirmed switch")
	}
}

// A template quote cannot change member settings, installed programs
// or agent overrides. Reject invalid combinations before any store read.
func TestHarnessReviewTemplateScope(t *testing.T) {
	core := &Sidecar{}
	for _, params := range []*HarnessReviewerParams{
		{Model: "none", Template: true},
		{Model: "none", Template: true, Inspect: true, Agent: "lead"},
		{Model: "none", Template: true, Inspect: true, Program: "notes"},
		{Model: "none", Template: true, Inspect: true, Quote: "old"},
	} {
		if _, err := core.HarnessReviewerPreview(t.Context(), params); !errors.Is(err, ErrHarnessSpecInvalid) {
			t.Fatalf("accepted conflicting scope %+v: %v", params, err)
		}
	}
	if err := core.SetHarnessReviewer(t.Context(), &HarnessReviewerParams{Model: "none", Template: true, Quote: "draft"}, true); !errors.Is(err, ErrHarnessSpecInvalid) {
		t.Fatalf("draft write: %v", err)
	}
}

// The sheet names the model Auto takes now and why it had to share the
// worker's family, and names no model where the scope has no worker yet.
func TestHarnessReviewSheet(t *testing.T) {
	cost := harnessReviewCostText(150_000_000)
	for _, c := range []struct {
		view HarnessReviewerPreview
		want string
	}{
		{view: HarnessReviewerPreview{Choice: HarnessReviewer{Model: "auto", On: true}},
			want: `Use auto for independent review before delivery for program "notes"? Only the task, the result and the evidence. Never the conversation. ` + cost},
		{view: HarnessReviewerPreview{Choice: HarnessReviewer{Model: "auto", On: true}, Auto: "example-gemma-off"},
			want: `Use auto, now example-gemma-off, for independent review before delivery for program "notes"? Only the task, the result and the evidence. Never the conversation. ` + cost},
		{view: HarnessReviewerPreview{Choice: HarnessReviewer{Model: "auto", On: true}, Auto: "example-qwen-off", SameFamily: true},
			want: `Use auto, now example-qwen-off, for independent review before delivery for program "notes"? Only the task, the result and the evidence. Never the conversation. ` +
				"Same family as the worker: no other is allowed here. " + cost},
	} {
		if got := c.view.sheet(`program "notes"`, cost); got != c.want {
			t.Errorf("sheet %q, want %q", got, c.want)
		}
	}
}
