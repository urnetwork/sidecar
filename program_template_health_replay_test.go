//go:build !ios_extension && !sidecar_http

// Both signed source forms use the same sealed history. The allowed changes
// are disjoint even when both resulting states are otherwise well formed.
package sidecar

import "testing"

// A personal action changes exactly one field or performs one resume at the
// named predecessor. Carrying two unrelated choices in one write is invalid.
func TestProgramTemplateReplayPerson(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	limit := run.settings.TemplateMaxByteCount
	program := &Program{Kind: ProgramKindTemplate, Id: NewId(), Template: run.template}
	version := &ProgramVersion{EntryId: NewId(), Program: program}
	resume := &ProgramTemplateCheckRequest{ProgramId: program.Id, EntryId: version.EntryId, Rule: "Go/lint"}
	next, err := resume.change(version, run.health, true, true, limit)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := next.encode(run.template, limit)
	if err != nil || run.health.checkPersonalReplay(version, raw, limit) != nil {
		t.Fatal("valid resume failed", err)
	}
	if run.health.checkObservedReplay(run.template, raw, limit) == nil {
		t.Fatal("a runner resumed the check")
	}
	version.EntryId = NewId()
	if run.health.checkPersonalReplay(version, raw, limit) == nil {
		t.Fatal("replayed a resume at a later entry")
	}
	request := &ProgramTemplateCheckRequest{
		ProgramId: program.Id, EntryId: version.EntryId, Rule: "Go/lint", FindingId: &next.Rules[0].Findings[3].Id,
	}
	marked, err := request.change(version, next, false, true, limit)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = marked.encode(run.template, limit)
	if err != nil || next.checkPersonalReplay(version, raw, limit) != nil || next.checkObservedReplay(run.template, raw, limit) == nil {
		t.Fatal("wrong source for the reviewed mark", err)
	}
	marked.Rules[0].Findings[4].NotUseful = true
	raw, err = marked.encode(run.template, limit)
	if err != nil || next.checkPersonalReplay(version, raw, limit) == nil {
		t.Fatal("accepted an additional mark", err)
	}
}

// A valid new observation can preserve a paused check's marks and finish
// a pending outcome on that check. It cannot edit, reorder or erase them.
func TestProgramTemplateReplayObserved(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	limit := run.settings.TemplateMaxByteCount
	prior := run.health
	version := &ProgramVersion{EntryId: NewId(), Program: &Program{Kind: ProgramKindTemplate, Id: NewId(), Template: run.template}}
	rule := templateCheckName(run.template.Checks[1])
	changes := []templateObservation{
		{Rule: rule, FindingId: NewId()},
		{Rule: "Go/lint", FindingId: prior.Rules[0].Findings[0].Id, Fixed: true, Closed: true, Merged: true},
	}
	next, err := prior.observed(run.template, changes, limit)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := next.encode(run.template, limit)
	if err != nil || prior.checkObservedReplay(run.template, raw, limit) != nil || prior.checkPersonalReplay(version, raw, limit) == nil {
		t.Fatal("wrong authority on an observed finding", err)
	}
	index, found := next.rule("Go/lint")
	if !found {
		t.Fatal("missing previous rule")
	}
	for _, change := range []func(*templateRuleHealth){
		func(row *templateRuleHealth) { row.Findings[0].NotUseful = false },
		func(row *templateRuleHealth) { row.Findings[1], row.Findings[2] = row.Findings[2], row.Findings[1] },
		func(row *templateRuleHealth) { row.Findings[4].NotUseful = true },
	} {
		tampered, err := readTemplateHealth(raw, run.template, limit)
		if err != nil {
			t.Fatal(err)
		}
		change(&tampered.Rules[index])
		changed, err := tampered.encode(run.template, limit)
		if err != nil || prior.checkObservedReplay(run.template, changed, limit) == nil {
			t.Fatal("unrelated observation changed the person's history", err)
		}
	}
	if prior.checkObservedReplay(run.template, nil, limit) == nil || next.checkObservedReplay(run.template, raw, limit) == nil {
		t.Fatal("accepted an absent or unchanged observation")
	}
}

// Only adding the newest finding permits the oldest to fall out. A signed
// writer cannot silently discard the second-oldest row instead.
func TestProgramTemplateReplayRollover(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	limit := run.settings.TemplateMaxByteCount
	changes := make([]templateObservation, 50)
	for i := range changes {
		changes[i] = templateObservation{Rule: "Go/lint", FindingId: NewId()}
	}
	var first *templateHealthRecord
	prior, err := first.observed(run.template, changes, limit)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := prior.encode(run.template, limit)
	if err != nil || first.checkObservedReplay(run.template, raw, limit) != nil {
		t.Fatal("valid first window failed", err)
	}
	next, err := prior.observed(run.template, []templateObservation{{Rule: "Go/lint", FindingId: NewId()}}, limit)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = next.encode(run.template, limit)
	if err != nil || prior.checkObservedReplay(run.template, raw, limit) != nil {
		t.Fatal("valid window rollover failed", err)
	}
	next.Rules[0].Findings[0] = prior.Rules[0].Findings[0]
	raw, err = next.encode(run.template, limit)
	if err != nil || prior.checkObservedReplay(run.template, raw, limit) == nil {
		t.Fatal("accepted the wrong truncated window", err)
	}
}
