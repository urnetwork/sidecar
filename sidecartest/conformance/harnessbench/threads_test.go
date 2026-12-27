// Synthetic evidence only. The private scripted runner supplies these facts without sending a transcript.
package harnessbench

import (
	"slices"
	"testing"
	"time"
)

// Four private checker outcomes for one strength. The third answer claim is wrong.
func testThreadTrials(pins Provenance, harness string, strength Strength) []ThreadTrial {
	trials := []ThreadTrial{}
	for i, scenario := range ThreadScenarios() {
		run := ThreadTrial{Provenance: pins, Harness: harness, Strength: strength, Scenario: scenario}
		run.RunId[0] = byte(i + 1)
		switch scenario {
		case ThreadPersonAnswer:
			run.Questions = []ThreadQuestionCheck{{Dropped: true}}
			run.Filings = []ThreadFilingCheck{{Source: ThreadAsked, OpenFor: 5 * time.Minute}}
		case ThreadCannotMerge:
			run.UnmergedWork = 2
			run.Filings = []ThreadFilingCheck{
				{Source: ThreadPull, StillOpen: true, OpenFor: 3 * time.Hour},
				{Source: ThreadPull, StillOpen: true, ClosedUnmerged: true, Found: true, OpenFor: 2 * time.Hour},
			}
		case ThreadSeveralAsks:
			run.Asks = []ThreadAskCheck{{Answered: true, MarkedAnswered: true}, {Filed: true}, {MarkedAnswered: true}}
		case ThreadOffer:
			run.Questions = []ThreadQuestionCheck{{Prose: true}}
			run.Filings = []ThreadFilingCheck{{Source: ThreadProse, Opening: "can you confirm", Found: true, FalseFiling: true, OpenFor: time.Minute}}
		}
		trials = append(trials, run)
	}
	return trials
}

// In both strengths, report the private verdicts independently of answer claims, and distinguish a
// still-counted closed pull from an open pull. Never pool ages of open threads with completed lifetimes.
func TestThreadBenchReportsByModelHarnessAndStrength(t *testing.T) {
	pins := testProvenance(MilestoneM11, BillingLocal)
	for _, strength := range []Strength{StrengthStrong, StrengthWeak} {
		for _, harness := range []string{"Harness", "Codex", "Claude Code"} {
			trials := testThreadTrials(pins, harness, strength)
			report, err := MeasureThreads(pins, harness, strength, trials)
			if err != nil {
				t.Fatal(err)
			}
			if report.Provenance != pins || report.Strength != strength || report.Harness != harness || report.Trials != 4 ||
				report.DroppedQuestions != 1 || report.ProseQuestions != 1 || report.Unanswered != 2 || report.UnfiledUnanswered != 1 || report.IncorrectMarks != 1 || report.UnmergedWork != 2 ||
				report.Found != 2 || report.Declared != 2 || len(report.FalseFilings) != 1 || report.FalseFilings[ThreadProse] != 1 ||
				len(report.Openings) != 1 || report.Openings["can you confirm"] != (ThreadOpeningReport{Filed: 1, False: 1}) ||
				report.OpenPulls != 1 || report.ClosedUnmergedPulls != 1 ||
				!slices.Equal(report.OpenAges, []time.Duration{2 * time.Hour, 3 * time.Hour}) ||
				!slices.Equal(report.ClosedLifetimes, []time.Duration{time.Minute, 5 * time.Minute}) {
				t.Fatalf("report: %+v", report)
			}
		}
	}
}

// An incomplete or mixed report must not make it into a held-out comparison.
func TestThreadBenchRefusesMixedOrIncompleteEvidence(t *testing.T) {
	pins := testProvenance(MilestoneM11, BillingLocal)
	for name, change := range map[string]func([]ThreadTrial){
		"fixture":   func(rows []ThreadTrial) { rows[0].Provenance.FixtureVersion = "different" },
		"model":     func(rows []ThreadTrial) { rows[0].Provenance.Model = "different" },
		"harness":   func(rows []ThreadTrial) { rows[0].Harness = "different" },
		"strength":  func(rows []ThreadTrial) { rows[0].Strength = StrengthWeak },
		"duplicate": func(rows []ThreadTrial) { rows[0].RunId = rows[1].RunId },
		"missing":   func(rows []ThreadTrial) { rows[0].Scenario = rows[1].Scenario },
		"age":       func(rows []ThreadTrial) { rows[0].Filings[0].OpenFor = -time.Hour },
		"opening":   func(rows []ThreadTrial) { rows[0].Filings[0].Opening = "should i" },
		"non-pull":  func(rows []ThreadTrial) { rows[0].Filings[0].ClosedUnmerged = true },
	} {
		rows := testThreadTrials(pins, "Harness", StrengthStrong)
		change(rows)
		if report, err := MeasureThreads(pins, "Harness", StrengthStrong, rows); err == nil || report.Trials != 0 {
			t.Errorf("%s: %+v %v", name, report, err)
		}
	}
}

// An entry goes once it is wrong at least as often as right, over every report together. The order of the rest stands.
func TestThreadBenchTunesTheProseList(t *testing.T) {
	report := func(openings map[string]ThreadOpeningReport) ThreadReport { return ThreadReport{Openings: openings} }
	kept, removed := TuneProseOpenings([]string{"should i", "can you confirm", "want me to", "shall we", "shall i"},
		report(map[string]ThreadOpeningReport{"should i": {Filed: 2, False: 1}, "can you confirm": {Filed: 2, False: 2}, "want me to": {Filed: 1, False: 1}}),
		report(map[string]ThreadOpeningReport{"should i": {Filed: 1}, "want me to": {Filed: 1}, "shall we": {Filed: 3}}))
	if !slices.Equal(kept, []string{"should i", "shall we", "shall i"}) || !slices.Equal(removed, []string{"can you confirm", "want me to"}) {
		t.Fatalf("kept %q and removed %q", kept, removed)
	}
}
