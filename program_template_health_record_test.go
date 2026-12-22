//go:build !ios_extension && !sidecar_http

// A sealed window, copied across a verified installation edit. Only synthetic
// rule identities and synthetic findings enter this fixture.
package sidecar

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"
)

// A paused lint rule and a separate suite using a different tool.
func testTemplatePausedRun(t *testing.T) (*templateRun, *templateTestRunWork) {
	t.Helper()
	run, work := testTemplateRepair("clean")
	for i := range run.checks {
		run.checks[i].Language = "Go"
	}
	run.template.Checks = slices.Clone(run.checks)
	revisions, err := templateCheckRevisions(run.template)
	if err != nil {
		t.Fatal(err)
	}
	rule := templateRuleHealth{Rule: "Go/lint", Revision: revisions["Go/lint"]}
	for range 20 {
		if err := rule.observe(templateHealthFinding{Id: NewId()}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 3 {
		if err := rule.mark(rule.Findings[i].Id, true); err != nil {
			t.Fatal(err)
		}
	}
	run.health = &templateHealthRecord{Rules: []templateRuleHealth{rule}}
	return run, work
}

// Pause skips the fixing and reporting path without bypassing CI itself.
func TestProgramTemplatePausedRun(t *testing.T) {
	run, work := testTemplatePausedRun(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	result, err := run.run(ctx)
	if err != nil || result == nil || result.tree != nil || result.fixed != 0 || result.left != 0 || !slices.Equal(result.paused, []string{"Go/lint"}) ||
		work.checks != 2 || len(work.requests) != 0 {
		t.Fatalf("paused lint leaked or skipped CI %+v, %v", result, err)
	}
	if err := run.health.Rules[0].resume(NewId(), true); err != nil {
		t.Fatal(err)
	}
	result, err = run.run(ctx)
	if err != nil || result == nil || result.fixed != 1 || len(result.paused) != 0 || len(work.requests) != 1 {
		t.Fatalf("confirmed resume did not reach fixer %+v, %v", result, err)
	}
}

// Only a verified change to the rule can clear its state.
func TestProgramTemplateHealthRecord(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	record := run.health
	template := run.template
	limit := run.settings.TemplateMaxByteCount
	raw, err := record.encode(template, limit)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := readTemplateHealth(raw, template, limit)
	if err != nil || !loaded.Rules[0].Paused || loaded.Rules[0].report(false).NotUseful != 3 {
		t.Fatalf("lost marks %+v, %v", loaded, err)
	}
	if _, err := readTemplateHealth(raw, template, len(raw)-1); err == nil {
		t.Fatal("accepted oversized health")
	}
	for _, corrupted := range [][]byte{
		{}, []byte("null"), []byte("{}"), []byte(`{"rules":[]}`),
		append([]byte(" "), raw...),
		bytes.Replace(raw, []byte(`{"rules":`), []byte(`{"extra":4,"rules":`), 1),
		bytes.Replace(raw, []byte(`{"rules":`), []byte(`{"rules":[],"rules":`), 1),
		bytes.Replace(raw, []byte("Go/lint"), []byte("other"), 1),
		bytes.Replace(raw, []byte(`"paused":true,`), nil, 1),
	} {
		if _, err := readTemplateHealth(corrupted, template, limit); err == nil {
			t.Fatal("accepted invalid check health")
		}
	}
	edited := *template
	edited.Checks = slices.Clone(template.Checks)
	edited.Checks[1].Version = "2"
	if _, err := record.carry(template, &edited, false, limit); err == nil {
		t.Fatal("unconfirmed rule update")
	}
	retained, err := record.carry(template, &edited, true, limit)
	if err != nil || retained == nil || !retained.Rules[0].Paused {
		t.Fatal("unrelated edit cleared pause", err)
	}
	retained.Rules[0].Findings[0].NotUseful = false
	if !record.Rules[0].Findings[0].NotUseful {
		t.Fatal("replacement shared state")
	}
	edited.Checks[0].Version = "2"
	if _, err := readTemplateHealth(raw, &edited, limit); err == nil {
		t.Fatal("stale revision accepted")
	}
	if cleared, err := record.carry(template, &edited, true, limit); err != nil || cleared != nil {
		t.Fatal("verified rule change left marks", err)
	}
}
