//go:build !ios_extension && !sidecar_http

// Checked arithmetic keeps a run under both limits, whatever its drafts cost.
package sidecar

import "testing"

// A run's budget takes the quote in up to the lower limit and never past it, also where it stands at that limit already,
// as an eval suite's does under the default budgets. A quote that no approval could carry is refused.
func TestProgramTemplateDraftBudget(t *testing.T) {
	for _, limits := range []struct{ month, ceiling, extra, run uint64 }{
		{month: 12, ceiling: 12, extra: 7, run: 12}, {month: 20, ceiling: 20, extra: 7, run: 12}, {month: 11, ceiling: 12, extra: 7, run: 11}, {month: 12, ceiling: 11, extra: 7, run: 11}, {month: 40, ceiling: 5, extra: 4, run: 5}, {month: 40, ceiling: 5, extra: 5, run: 5},
		{month: 40, ceiling: 5, extra: 6, run: 0}, {month: 6, ceiling: 40, extra: 7, run: 0}, {month: 40, ceiling: 4, extra: 1, run: 0}, {month: 12, ceiling: 12, extra: 1<<64 - 1, run: 0},
	} {
		quote := &ProgramTemplateDraftQuote{Model: "fixture", Label: "A1", ExtraNanoUsd: limits.extra}
		preview := ProgramTemplatePreview{RunNanoUsd: 5, MonthNanoUsd: limits.month}
		err := preview.includeDrafts(quote, limits.ceiling)
		if limits.run == 0 {
			if err == nil || preview.RunNanoUsd != 5 || preview.Drafts != nil {
				t.Errorf("%+v let a run cost %d", limits, preview.RunNanoUsd)
			}
		} else if err != nil || preview.RunNanoUsd != limits.run || preview.MonthNanoUsd != limits.month || preview.Drafts != quote {
			t.Errorf("%+v let a run cost %d: %v", limits, preview.RunNanoUsd, err)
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
