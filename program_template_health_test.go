//go:build !ios_extension && !sidecar_http

// Synthetic histories exercise the strict pause threshold and bounded window.
package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// Two of twenty remains advisory. Three of twenty-one pauses until the
// person explicitly resumes it, and an unrelated release preserves the marks.
func TestProgramTemplateHealth(t *testing.T) {
	rule := templateRuleHealth{Rule: "gocritic", Revision: strings.Repeat("1", 64)}
	for i := 0; i < 21; i++ {
		if err := rule.observe(templateHealthFinding{Id: NewId(), Fixed: true, Merged: i%2 == 0, Closed: true}); err != nil {
			t.Fatal(err)
		}
		if i == 19 {
			if err := rule.mark(rule.Findings[0].Id, false); !errors.Is(err, ErrProgramConfirmationRequired) {
				t.Fatalf("unconfirmed mark %v", err)
			}
			for _, finding := range rule.Findings[:2] {
				if err := rule.mark(finding.Id, true); err != nil {
					t.Fatal(err)
				}
			}
			stats := rule.report(true)
			if !stats.Measured || stats.Paused || stats.NotUseful != 2 || stats.ActedOn != 10 || stats.Holds {
				t.Fatalf("two marks %+v", stats)
			}
		}
	}
	third := rule.Findings[2].Id
	if err := rule.mark(third, true); err != nil {
		t.Fatal(err)
	}
	if err := rule.updateRevision(rule.Revision); err != nil {
		t.Fatal(err)
	}
	if stats := rule.report(true); !stats.Paused || stats.Reported != 21 || stats.NotUseful != 3 || stats.ActedOn != 11 || stats.Holds {
		t.Fatalf("three marks %+v", stats)
	}
	if err := rule.validate(); err != nil {
		t.Fatal(err)
	}
	if rule.observe(templateHealthFinding{Id: NewId()}) == nil || rule.resume(NewId(), false) == nil || !rule.Paused {
		t.Fatal("paused rule advanced")
	}
	if err := rule.resume(NewId(), true); err != nil {
		t.Fatal(err)
	}
	if err := rule.mark(third, true); err != nil || rule.Paused || rule.ResumedAt == nil {
		t.Fatalf("duplicate mark after resume %v", err)
	}
	for range 50 {
		if err := rule.observe(templateHealthFinding{Id: NewId()}); err != nil {
			t.Fatal(err)
		}
	}
	if stats := rule.report(true); stats.Reported != 50 || stats.NotUseful != 0 || !stats.Holds || rule.report(false).Holds {
		t.Fatalf("bounded window %+v", stats)
	}
	if !errors.Is(rule.mark(third, true), ErrProgramNotFound) {
		t.Fatal("expired finding marked")
	}
	if err := rule.updateRevision(strings.Repeat("2", 64)); err != nil || len(rule.Findings) != 0 || rule.ResumedAt != nil {
		t.Fatalf("revision reset %v", err)
	}
}

// Previously marked findings count as soon as a check reaches the minimum
// window. A runner cannot inject a mark or rewrite a closed pull request.
func TestProgramTemplateHealthEarlyMarks(t *testing.T) {
	rule := templateRuleHealth{Rule: "gocritic", Revision: strings.Repeat("1", 64)}
	if rule.observe(templateHealthFinding{Id: NewId(), NotUseful: true}) == nil {
		t.Fatal("injected mark")
	}
	for i := range 20 {
		id := NewId()
		if err := rule.observe(templateHealthFinding{Id: id, Closed: true}); err != nil {
			t.Fatal(err)
		}
		if i < 3 {
			if err := rule.mark(id, true); err != nil {
				t.Fatal(err)
			}
		}
		if i < 19 && rule.Paused {
			t.Fatal("early pause")
		}
	}
	if !rule.Paused || rule.observe(templateHealthFinding{Id: rule.Findings[0].Id, Closed: true, Merged: true}) == nil {
		t.Fatal("missing pause or edited outcome")
	}
	rule.Paused = false
	if rule.validate() == nil {
		t.Fatal("unproved resume")
	}
}
