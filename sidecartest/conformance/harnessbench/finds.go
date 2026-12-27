// The find tasks (DESIGN-COMPUTE.md §39.21): what each model's finds put first, how soon a change is found, and whether
// a save that crosses another loses an edit. A trial says where the wanted file stood, never its path or the words.
package harnessbench

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// What a find task asks for.
type FindTask string

const (
	FindDescription FindTask = "description"
	FindName        FindTask = "name"
	FindRenamed     FindTask = "renamed file"
	FindFresh       FindTask = "file made a moment ago"
	FindIgnored     FindTask = "ignored file"
)

// Every find task, in the report's order.
func FindTasks() []FindTask {
	return []FindTask{FindDescription, FindName, FindRenamed, FindFresh, FindIgnored}
}

// The targets a measured release is held to.
type FindSettings struct {
	// The least share of finds, in percent, whose wanted file comes first. Zero asks for none.
	FirstPercent int
	// How many results count as the top ones, and the least share of finds, in percent, with the wanted file there.
	TopCount   int
	TopPercent int
	// The longest a change may stay unfound, at this percentile of its windows.
	StaleWindow     time.Duration
	StalePercentile int
	// The fewest windows of one source that make a percentile. Fewer refuse the report.
	StaleCount int
}

// §39.21's targets.
func DefaultFindSettings() *FindSettings {
	return &FindSettings{FirstPercent: 80, TopCount: 5, TopPercent: 95, StaleWindow: 2 * time.Second, StalePercentile: 99, StaleCount: 100}
}

// One find of one model.
type FindTrial struct {
	Provenance Provenance
	Strength   Strength
	// The task's own name in the fixture. No model runs one twice.
	TaskId string
	Task   FindTask
	// Where the wanted file stands in the results, from 1. Zero is not found.
	Place int
	// A link from history served the find.
	Linked bool
}

// How many finds of a kind there were, and in how many the wanted file came first and among the top ones.
type FindShare struct {
	Finds, First, Top int
}

func (self *FindShare) add(place, topCount int) {
	self.Finds++
	if place == 1 {
		self.First++
	}
	if 0 < place && place <= topCount {
		self.Top++
	}
}

// Whether the share reaches the targets. No find reaches none.
func (self FindShare) meets(settings *FindSettings) bool {
	return self.Finds != 0 && settings.FirstPercent*self.Finds <= 100*self.First && settings.TopPercent*self.Finds <= 100*self.Top
}

// One model's finds.
type FindReport struct {
	Provenance Provenance
	Strength   Strength
	Tasks      map[FindTask]FindShare
	// By description, and by any form of the file's name.
	Described, Named FindShare
	// The finds a history link served, and those of them whose wanted file came first.
	Linked, LinkedFirst int
}

// The share of the model's finds that a history link served, in percent.
func (self *FindReport) LinkedPercent() float64 {
	if all := self.Described.Finds + self.Named.Finds; all != 0 {
		return 100 * float64(self.Linked) / float64(all)
	}
	return 0
}

// What of the targets the model's finds miss.
func (self *FindReport) Misses(settings *FindSettings) []string {
	missed := []string{}
	for _, group := range []struct {
		name  string
		share FindShare
	}{{name: "description", share: self.Described}, {name: "name", share: self.Named}} {
		if !group.share.meets(settings) {
			missed = append(missed, fmt.Sprintf("by %s %d of %d first and %d in the first %d, want %d%% and %d%%", group.name, group.share.First, group.share.Finds,
				group.share.Top, settings.TopCount, settings.FirstPercent, settings.TopPercent))
		}
	}
	return missed
}

// One model's report. It needs every task, each run once, all under the expected pins.
func MeasureFinds(expected Provenance, strength Strength, trials []FindTrial, settings *FindSettings) (*FindReport, error) {
	if !hasPin(expected.HarnessVersion) || !hasPin(expected.Model) || !hasPin(expected.ModelVersion) || !hasPin(expected.FixtureVersion) ||
		strength != StrengthStrong && strength != StrengthWeak || settings == nil || settings.TopCount < 1 {
		return nil, errors.New("find bench: a model, its strength, the fixture and the targets are required")
	}
	report := &FindReport{Provenance: expected, Strength: strength, Tasks: map[FindTask]FindShare{}}
	seen := map[string]bool{}
	for _, trial := range trials {
		if trial.Provenance != expected || trial.Strength != strength || trial.TaskId == "" || seen[trial.TaskId] || trial.Place < 0 || !slices.Contains(FindTasks(), trial.Task) {
			return nil, errors.New("find bench: a trial is run twice, is of another model or fixture, or is of no known task")
		}
		seen[trial.TaskId] = true
		share := report.Tasks[trial.Task]
		share.add(trial.Place, settings.TopCount)
		report.Tasks[trial.Task] = share
		if trial.Task == FindDescription {
			report.Described.add(trial.Place, settings.TopCount)
		} else {
			report.Named.add(trial.Place, settings.TopCount)
		}
		if trial.Linked {
			report.Linked++
			if trial.Place == 1 {
				report.LinkedFirst++
			}
		}
	}
	for _, task := range FindTasks() {
		if report.Tasks[task].Finds == 0 {
			return nil, fmt.Errorf("find bench: no trial of a %s", task)
		}
	}
	return report, nil
}

// Where a change the finder must hear of comes from.
type FindChange string

const (
	FindOutside FindChange = "another program's file"
	FindPushed  FindChange = "another device's push"
)

// The person's save crossed with an agent's write, and what became of both edits.
type FindCrossing struct {
	// The order their reads and writes came in, and whether both changed the same line.
	Order    string
	SameLine bool
	// The edits made, and those of them that no version, copy or draft holds.
	Edits, Lost int
}

// What the release as a whole does, whichever model is asked.
type FindReleaseReport struct {
	// By source, the window at the percentile.
	Stale     map[FindChange]time.Duration
	Crossings int
	Edits     int
	Lost      int
}

// The release's report. It needs enough windows of both sources, and every order crossed on one line and on two.
func MeasureFindRelease(windows map[FindChange][]time.Duration, orders []string, crossings []FindCrossing, settings *FindSettings) (*FindReleaseReport, error) {
	if settings == nil || settings.StaleCount < 1 || settings.StalePercentile < 1 || 100 < settings.StalePercentile || len(orders) == 0 {
		return nil, errors.New("find bench: the release's targets and orders are required")
	}
	report := &FindReleaseReport{Stale: map[FindChange]time.Duration{}, Crossings: len(crossings)}
	for _, source := range []FindChange{FindOutside, FindPushed} {
		held := slices.Sorted(slices.Values(windows[source]))
		if len(held) < settings.StaleCount || held[0] < 0 {
			return nil, fmt.Errorf("find bench: %d windows of %s, want %d", len(held), source, settings.StaleCount)
		}
		report.Stale[source] = held[(len(held)*settings.StalePercentile+99)/100-1]
	}
	type crossed struct {
		order    string
		sameLine bool
	}
	seen := map[crossed]bool{}
	for _, crossing := range crossings {
		if !slices.Contains(orders, crossing.Order) || crossing.Edits < 2 || crossing.Lost < 0 || crossing.Edits < crossing.Lost {
			return nil, errors.New("find bench: a crossing of no known order or with no two edits")
		}
		seen[crossed{order: crossing.Order, sameLine: crossing.SameLine}] = true
		report.Edits += crossing.Edits
		report.Lost += crossing.Lost
	}
	if len(seen) != 2*len(orders) {
		return nil, fmt.Errorf("find bench: %d of %d crossings were made", len(seen), 2*len(orders))
	}
	return report, nil
}

// What stops the release: a window past the target, or one edit lost.
func (self *FindReleaseReport) Misses(settings *FindSettings) []string {
	missed := []string{}
	for _, source := range []FindChange{FindOutside, FindPushed} {
		if settings.StaleWindow < self.Stale[source] {
			missed = append(missed, fmt.Sprintf("%s is found after %s at p%d, want %s", source, self.Stale[source], settings.StalePercentile, settings.StaleWindow))
		}
	}
	if self.Lost != 0 {
		missed = append(missed, fmt.Sprintf("%d of %d edits lost, want none", self.Lost, self.Edits))
	}
	return missed
}
