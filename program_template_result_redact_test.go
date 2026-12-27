//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"
)

// What a template's run found is redacted before the record holds it, and whole before it is cut to the record's length. So
// it is where the runner keeps a run's end for a record that cannot take it yet.
func TestTemplateResultIsRedactedBeforeItIsKept(t *testing.T) {
	_, _, spool := newTestSpool(t, testSpoolSettings())
	spoolTestTexts(t, spool, "results")
	settings := DefaultProgramSettings()
	record := &SidecarRecord{writer: &recordWriter{spool: spool}}
	kept, err := newTestPagePresenceStore(t).Directory("template-ends", "template-runs")
	if err != nil {
		t.Fatal(err)
	}
	scheduler := &ProgramScheduler{kept: kept, Standing: &ProgramStanding{program: *settings, record: func() (*SidecarRecord, error) { return record, nil }}}
	secret := "ur_sk_" + strings.Repeat("ab", 16)
	// 8 characters of the second stand before the cut
	for _, text := range []string{"found " + secret + " here", strings.Repeat("x", settings.TemplateResultTextMaxCharCount-10) + " " + secret + " again"} {
		review := templateTestVerdict(false)
		review.Verdict.Reasons[0].Finding, review.Verdict.Reasons[0].Evidence = "It logs "+secret, text
		result := &ProgramTemplateRunResult{State: ProgramTemplateRunFailed, Words: text, Failures: []string{text}, Refusals: []string{text},
			Notes:    []ProgramTemplateRunNote{{Kind: ProgramTemplateNoteOwner, Rule: "secret", Place: "api/user.go:42", Text: text, Reason: text}},
			Delivery: &ProgramTemplateRunDelivery{Title: text, Review: review, Findings: []ProgramTemplateDeliveredFinding{{Check: "lint", Text: text}}}}
		raw, err := result.redactedFor(record).encode(settings)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "ur_sk_") || strings.Count(string(raw), "[REDA") != 9 {
			t.Errorf("the record holds %s", raw)
		}
		if read := (&ProgramTemplateRunResult{}); json.Unmarshal(raw, read) != nil || !read.Delivery.Review.valid() {
			t.Errorf("a reader refuses the review in %s", raw)
		}
		if result.Words != text || result.Notes[0].Text != text || result.Failures[0] != text || result.Delivery.Title != text || review.Verdict.Reasons[0].Evidence != text {
			t.Error("the run's own result changed")
		}

		schedule, run := NewId(), NewId()
		if err := scheduler.keepEnd(schedule, run, ProgramScheduleStopped, &ProgramTemplateRunResult{State: ProgramTemplateRunFailed, Words: text}); err != nil {
			t.Fatal(err)
		}
		end, err := scheduler.keptEnd(schedule, run)
		if err != nil || end == nil {
			t.Fatalf("the kept end: %v", err)
		}
		if strings.Contains(end.Template.Words, "ur_sk_") || !strings.Contains(end.Template.Words, "[REDA") {
			t.Errorf("the runner keeps %q", end.Template.Words)
		}
	}
	if raw, err := (*ProgramTemplateRunResult)(nil).redactedFor(record).encode(settings); err != nil || raw != nil {
		t.Errorf("a run with no result is kept as %s, %v", raw, err)
	}
}
