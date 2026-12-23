//go:build !ios_extension && !sidecar_http

// Checked arithmetic keeps a quote under both limits.
package sidecar

import "testing"

// The final nanodollar fits, the next one requires a separate budget change.
func TestProgramTemplateDraftBudget(t *testing.T) {
	quote := &ProgramTemplateDraftQuote{Model: "fixture", Label: "A1", ExtraNanoUsd: 7}
	for _, limits := range [][2]uint64{{11, 12}, {12, 11}, {12, 12}} {
		preview := ProgramTemplatePreview{RunNanoUsd: 5, MonthNanoUsd: limits[0]}
		err := preview.includeDrafts(quote, limits[1])
		if limits[0] == 12 && limits[1] == 12 {
			if err != nil || preview.RunNanoUsd != 12 || preview.MonthNanoUsd != 12 || preview.Drafts != quote {
				t.Fatal(err)
			}
		} else if err == nil || preview.RunNanoUsd != 5 || preview.Drafts != nil {
			t.Fatal("changed the limit")
		}
	}
}

// The phone names the drafts' price in whole cents that hold all they can cost.
func TestProgramTemplateDraftCents(t *testing.T) {
	for nanoUsd, want := range map[uint64]uint64{0: 10_000_000, 1: 10_000_000, 8_990_000_000: 8_990_000_000, 8_990_000_001: 9_000_000_000} {
		if cents := templateDraftCents(nanoUsd); cents != want {
			t.Errorf("%d nano-dollars are offered as %d, not %d", nanoUsd, cents, want)
		}
	}
}
