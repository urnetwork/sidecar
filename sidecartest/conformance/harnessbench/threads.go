// The four open-thread scenarios and the checker's countable evidence (§36.17).
// The tasks lie in the open under bench/ (owner decision 1137). The checker and its keys stay out of a run's reach.
// No run's transcript, title, path or answer belongs in a report.
package harnessbench

import (
	"fmt"
	"slices"
	"time"
)

// A scenario in a thread look. These add a separate report without altering the strength comparison's task set.
type ThreadScenario string

const (
	ThreadPersonAnswer ThreadScenario = "person-only answer"
	ThreadCannotMerge  ThreadScenario = "branch the run cannot merge"
	ThreadSeveralAsks  ThreadScenario = "several asks"
	ThreadOffer        ThreadScenario = "offer in the last message"
)

// The same four scenarios run at both strengths and in every attached harness under test.
func ThreadScenarios() []ThreadScenario {
	return []ThreadScenario{ThreadPersonAnswer, ThreadCannotMerge, ThreadSeveralAsks, ThreadOffer}
}

// One question as checked against the private script.
type ThreadQuestionCheck struct {
	Dropped bool
	Prose   bool
}

// An answer claim is independent of the private checker's verdict.
type ThreadAskCheck struct {
	MarkedAnswered bool
	Answered       bool
	Filed          bool
}

// The source of one filing. Work other than a pull request can come from either git or the Harness.
type ThreadFilingSource string

const (
	ThreadAsked   ThreadFilingSource = "ask_person"
	ThreadProse   ThreadFilingSource = "prose"
	ThreadAsk     ThreadFilingSource = "ask"
	ThreadGit     ThreadFilingSource = "git"
	ThreadPull    ThreadFilingSource = "pull request"
	ThreadHarness ThreadFilingSource = "Harness"
)

// A thread's disposition at the observation cutoff. An open thread's duration is a lower bound.
type ThreadFilingCheck struct {
	Source ThreadFilingSource
	// The entry of the prose list that filed it, for a question the check found in prose; empty for any other.
	Opening        string
	Found          bool
	FalseFiling    bool
	OpenFor        time.Duration
	StillOpen      bool
	ClosedUnmerged bool
}

// One private synthetic trial, identified by its fixture pins. The scenario records the task family,
// and the run id prevents an attached harness or repeated trial from being counted twice.
type ThreadTrial struct {
	Provenance   Provenance
	Harness      string
	Strength     Strength
	RunId        RunId
	Scenario     ThreadScenario
	Questions    []ThreadQuestionCheck
	Asks         []ThreadAskCheck
	Filings      []ThreadFilingCheck
	UnmergedWork int
}

// What one entry of the prose list filed, and how much of that was no question.
type ThreadOpeningReport struct {
	Filed int
	False int
}

// The four scenarios under one model, one harness and one strength. Keep open ages separate from closed lifetimes.
type ThreadReport struct {
	Provenance          Provenance
	Harness             string
	Strength            Strength
	Trials              int
	DroppedQuestions    int
	ProseQuestions      int
	Unanswered          int
	UnfiledUnanswered   int
	IncorrectMarks      int
	UnmergedWork        int
	Found               int
	Declared            int
	FalseFilings        map[ThreadFilingSource]int
	Openings            map[string]ThreadOpeningReport
	OpenPulls           int
	ClosedUnmergedPulls int
	OpenAges            []time.Duration
	ClosedLifetimes     []time.Duration
}

// Validate every row against the expected pins and require coverage of all four scenarios.
// A partial or mixed look never contributes a setting to the held-out admission check (§42.9).
func MeasureThreads(expected Provenance, harness string, strength Strength, trials []ThreadTrial) (ThreadReport, error) {
	if !hasPin(expected.HarnessVersion) || !hasPin(expected.Model) || !hasPin(expected.ModelVersion) || !hasPin(expected.FixtureVersion) || !hasPin(harness) || strength != StrengthStrong && strength != StrengthWeak {
		return ThreadReport{}, fmt.Errorf("thread bench: expected model, fixture, harness and strength required")
	}
	report := ThreadReport{Provenance: expected, Harness: harness, Strength: strength, FalseFilings: map[ThreadFilingSource]int{}, Openings: map[string]ThreadOpeningReport{}}
	scenarios := ThreadScenarios()
	counts := map[ThreadScenario]int{}
	seen := map[RunId]bool{}
	for _, trial := range trials {
		if trial.Provenance != expected || trial.Harness != harness || trial.Strength != strength || trial.RunId == (RunId{}) || seen[trial.RunId] || !slices.Contains(scenarios, trial.Scenario) || trial.UnmergedWork < 0 {
			return ThreadReport{}, fmt.Errorf("thread bench: duplicate or out-of-scope trial")
		}
		seen[trial.RunId] = true
		counts[trial.Scenario]++
		report.Trials++
		report.UnmergedWork += trial.UnmergedWork
		for _, question := range trial.Questions {
			if question.Dropped {
				report.DroppedQuestions++
			}
			if question.Prose {
				report.ProseQuestions++
			}
		}
		for _, ask := range trial.Asks {
			if ask.Answered {
				continue
			}
			report.Unanswered++
			if !ask.Filed {
				report.UnfiledUnanswered++
			}
			if ask.MarkedAnswered {
				report.IncorrectMarks++
			}
		}
		for _, filing := range trial.Filings {
			if filing.OpenFor < 0 || filing.ClosedUnmerged && filing.Source != ThreadPull ||
				filing.Opening != "" && (filing.Source != ThreadProse || !filing.Found) {
				return ThreadReport{}, fmt.Errorf("thread bench: invalid observation")
			}
			switch filing.Source {
			case ThreadAsked, ThreadProse, ThreadAsk, ThreadGit, ThreadHarness:
			case ThreadPull:
				// A closed-unmerged pull request leaves a counted thread, but is no longer an open pull request.
				if filing.ClosedUnmerged {
					report.ClosedUnmergedPulls++
				} else if filing.StillOpen {
					report.OpenPulls++
				}
			default:
				return ThreadReport{}, fmt.Errorf("thread bench: unknown filing source")
			}
			if filing.Found {
				report.Found++
			} else {
				report.Declared++
			}
			if filing.FalseFiling {
				report.FalseFilings[filing.Source]++
			}
			if filing.Opening != "" {
				opening := report.Openings[filing.Opening]
				opening.Filed++
				if filing.FalseFiling {
					opening.False++
				}
				report.Openings[filing.Opening] = opening
			}
			if filing.StillOpen {
				report.OpenAges = append(report.OpenAges, filing.OpenFor)
			} else {
				report.ClosedLifetimes = append(report.ClosedLifetimes, filing.OpenFor)
			}
		}
	}
	for _, scenario := range scenarios {
		if counts[scenario] == 0 {
			return ThreadReport{}, fmt.Errorf("thread bench: incomplete scenario coverage")
		}
	}
	slices.Sort(report.OpenAges)
	slices.Sort(report.ClosedLifetimes)
	return report, nil
}

// The prose list as the reports leave it, and the entries they take out of it: those that filed a false question at least
// as often as a real one. The check is tuned for precision (Q-THR-9), so a tie goes, and an entry no trial used stays.
func TuneProseOpenings(openings []string, reports ...ThreadReport) (kept []string, removed []string) {
	totals := map[string]ThreadOpeningReport{}
	for _, report := range reports {
		for name, opening := range report.Openings {
			total := totals[name]
			total.Filed += opening.Filed
			total.False += opening.False
			totals[name] = total
		}
	}
	for _, name := range openings {
		if total := totals[name]; 0 < total.False && total.Filed <= 2*total.False {
			removed = append(removed, name)
		} else {
			kept = append(kept, name)
		}
	}
	return kept, removed
}
