//go:build !ios_extension && !sidecar_http

// A stale tap cannot restart a different check. A runner cannot use a real
// observation to erase a person's existing marks on another rule.
package sidecar

import (
	"bytes"
	"errors"
	"testing"
)

// The entry and finding shown by the app are both part of the confirmation.
func TestProgramTemplateCheckTap(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	limit := run.settings.TemplateMaxByteCount
	version := &ProgramVersion{EntryId: NewId(), Program: &Program{Kind: ProgramKindTemplate, Id: NewId(), Template: run.template}}
	request := &ProgramTemplateCheckRequest{ProgramId: version.Program.Id, EntryId: version.EntryId, Rule: "Go/lint"}
	resumed, err := request.change(version, run.health, true, true, limit)
	if err != nil || resumed.Rules[0].Paused || *resumed.Rules[0].ResumedAt != version.EntryId || !run.health.Rules[0].Paused {
		t.Fatal("confirmed resume changed its predecessor", err)
	}
	for _, resume := range []bool{true, false} {
		if !resume {
			id := resumed.Rules[0].Findings[3].Id
			request.FindingId = &id
		}
		if _, err := request.change(version, run.health, resume, false, limit); !errors.Is(err, ErrProgramConfirmationRequired) {
			t.Fatal("missing confirmation", err)
		}
		if _, err := request.change(version, run.health, !resume, true, limit); err == nil {
			t.Fatal("accepted a different tap")
		}
		stale := *version
		stale.EntryId = NewId()
		if _, err := request.change(&stale, run.health, resume, true, limit); !errors.Is(err, ErrProgramVersionConflict) {
			t.Fatal("accepted a newer version")
		}
	}
	version.EntryId = NewId()
	request.EntryId = version.EntryId
	marked, err := request.change(version, resumed, false, true, limit)
	if err != nil || !marked.Rules[0].Paused || marked.Rules[0].report(false).NotUseful != 4 || resumed.Rules[0].Paused {
		t.Fatal("a new mark did not pause", err)
	}
	unknown := NewId()
	request.FindingId = &unknown
	if _, err := request.change(version, resumed, false, true, limit); !errors.Is(err, ErrProgramNotFound) {
		t.Fatal("marked a finding that was never shown")
	}
}

// The installed revision and complete predecessor constrain every new outcome.
func TestProgramTemplateCheckObservations(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	limit := run.settings.TemplateMaxByteCount
	prior := run.health
	marked := prior.Rules[0].Findings[0].Id
	current := templateObservation{Rule: "Go/lint", FindingId: marked, Fixed: true, Merged: true, Closed: true}
	other := templateObservation{Rule: templateCheckName(run.template.Checks[1]), FindingId: NewId()}
	before, err := prior.encode(run.template, limit)
	if err != nil {
		t.Fatal(err)
	}
	next, err := prior.observed(run.template, []templateObservation{current, other}, limit)
	if err != nil {
		t.Fatal(err)
	}
	after, err := next.encode(run.template, limit)
	if err != nil || prior.checkReplacement(run.template, next, after, limit) != nil {
		t.Fatal("valid step rejected", err)
	}
	index, found := next.rule(current.Rule)
	if !found || !next.Rules[index].Paused || next.Rules[index].report(false).NotUseful != 3 || next.Rules[index].report(false).ActedOn != 1 {
		t.Fatal("lost existing mark or pause")
	}
	unchanged, err := prior.encode(run.template, limit)
	if err != nil || !bytes.Equal(unchanged, before) {
		t.Fatal("mutated parent", err)
	}
	for _, bad := range [][]byte{nil, before, bytes.Replace(after, []byte(`"not_useful":true`), []byte(`"not_useful":false`), 1)} {
		if prior.checkReplacement(run.template, next, bad, limit) == nil {
			t.Fatal("accepted stale replay or altered mark")
		}
	}
	for _, bad := range [][]templateObservation{
		nil, {other, other}, {{Rule: "missing", FindingId: NewId()}},
		{{Rule: current.Rule, FindingId: NewId()}},
		{{Rule: current.Rule, FindingId: marked}},
		{{Rule: other.Rule, FindingId: marked}},
		{{Rule: other.Rule, FindingId: NewId(), Merged: true}},
	} {
		if _, err := next.observed(run.template, bad, limit); err == nil {
			t.Fatalf("accepted invalid observation %v", bad)
		}
	}
}

// An evicted mark cannot be silently recycled as a new finding in the same run.
func TestProgramTemplateCheckObservationWindow(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	limit := run.settings.TemplateMaxByteCount
	rule := "Go/lint"
	var empty *templateHealthRecord
	var changes []templateObservation
	for range 50 {
		changes = append(changes, templateObservation{Rule: rule, FindingId: NewId()})
	}
	full, err := empty.observed(run.template, changes, limit)
	if err != nil {
		t.Fatal(err)
	}
	newest := templateObservation{Rule: rule, FindingId: NewId()}
	next, err := full.observed(run.template, []templateObservation{newest}, limit)
	if err != nil || len(next.Rules[0].Findings) != 50 || next.Rules[0].Findings[0].Id != changes[1].FindingId || next.Rules[0].Findings[49].Id != newest.FindingId {
		t.Fatal("lost window order", err)
	}
	if _, err := full.observed(run.template, []templateObservation{newest, changes[0]}, limit); err == nil {
		t.Fatal("recycled evicted finding")
	}
}

// Marks made while a check had fewer than twenty findings pause it with the run that brings it there, however many
// findings that run has, and never refuse the run, which a check at seventeen would then do every week.
func TestProgramTemplateCheckObservationReachesTheWindowInOneRun(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	limit := run.settings.TemplateMaxByteCount
	const rule = "Go/lint"
	observations := func(count int) []templateObservation {
		var changes []templateObservation
		for range count {
			changes = append(changes, templateObservation{Rule: rule, FindingId: NewId()})
		}
		return changes
	}
	for _, row := range []struct {
		found    int
		reported int
		marked   int
		paused   bool
	}{
		{found: 2, reported: 19, marked: 3},
		{found: 3, reported: 20, marked: 3, paused: true},
		{found: 4, reported: 21, marked: 3, paused: true},
		{found: 12, reported: 29, marked: 3, paused: true},
		// three of thirty is ten percent, which doesn't pass it
		{found: 13, reported: 30, marked: 3},
		{found: 33, reported: 50, marked: 3},
		// the marks have left the window
		{found: 200, reported: 50},
	} {
		var empty *templateHealthRecord
		prior, err := empty.observed(run.template, observations(17), limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, finding := range prior.Rules[0].Findings[:3] {
			if err := prior.Rules[0].mark(finding.Id, true); err != nil {
				t.Fatal(err)
			}
		}
		next, err := prior.observed(run.template, observations(row.found), limit)
		if err != nil {
			t.Errorf("a run's %d findings: %v", row.found, err)
			continue
		}
		if stats := next.Rules[0].report(false); stats.Reported != row.reported || stats.NotUseful != row.marked || stats.Paused != row.paused {
			t.Errorf("a run's %d findings: got %+v, want %+v", row.found, stats, row)
		}
		// another device that reads the entry comes to the same
		raw, err := next.encode(run.template, limit)
		if err != nil {
			t.Fatal(err)
		}
		if err := prior.checkObservedReplay(run.template, raw, limit); err != nil {
			t.Errorf("a run's %d findings read again: %v", row.found, err)
		}
	}
}
