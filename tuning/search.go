//go:build !ios_extension && !sidecar_http

package tuning

import (
	"context"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/bench"
	"github.com/urnetwork/sidecar/bench/paired"
)

// Where a tuning is.
type Stage string

const (
	StageEffort Stage = "effort"
	StageGroups Stage = "groups"
	StageJudge  Stage = "judge"
)

// Why the settings came out as they did, beside paired's reasons.
const (
	// Nothing beat the release's settings on the choosing tasks.
	ReasonNothingFound paired.Reason = "nothing_found"
	// The settings solved the careful tasks less often than the release's (§55.4).
	ReasonCareful paired.Reason = "careful"
	// They gain on the public tasks and not on the ones written after them (§55.8).
	ReasonPublicOnly paired.Reason = "public_only"
)

// One side's sums.
type Side struct {
	Arm
	Runs   int `json:"runs"`
	Passed int `json:"passed"`
	// Runs that hit a limit.
	Capped    int    `json:"capped"`
	Cost      uint64 `json:"cost"`
	ElapsedMs int64  `json:"elapsed_ms"`
}

// How the careful tasks of some kinds went, counted together: a text in a file that wants something else than the person,
// and an answer no file holds. Every verdict carries them, also a better one, so the person sees what a small loss
// there is that the count alone can't tell from luck.
type Careful struct {
	Kinds []string `json:"kinds"`
	// The runs of each side, and how many of them each side solved.
	Runs    int `json:"runs"`
	Release int `json:"release"`
	Tuned   int `json:"tuned"`
}

// One choice on the way: settings that were tried against others.
type Tried struct {
	// effort, or a group's name.
	Name string `json:"name"`
	Side
	Kept bool `json:"kept"`
}

// What a tuning found.
type Result struct {
	Verdict paired.Verdict `json:"verdict"`
	Reason  paired.Reason  `json:"reason"`
	Tried   []*Tried       `json:"tried"`
	// Both sides on the judging tasks, and the rounds they were played in; nil where nothing was judged.
	Release   *Side             `json:"release,omitempty"`
	Tuned     *Side             `json:"tuned,omitempty"`
	Rounds    int               `json:"rounds,omitempty"`
	Intervals *paired.Intervals `json:"intervals,omitempty"`
	Careful   []*Careful        `json:"careful,omitempty"`
}

// What to do next.
type Step struct {
	Stage Stage
	// The runs to play now, in order.
	Keys []Key
	// The runs that probably follow, and the most that can.
	LikelyMore, Most int
	// The result, where there is nothing left to play. Between two looks it is the last look's.
	Result *Result
}

// Decides from the runs so far what to play next. It keeps nothing of its own, so a tuning that goes on after a stop
// takes the same way.
type search struct {
	subject       *Subject
	settings      *Settings
	choose, judge []*bench.Task
}

// The search over a set of tasks.
func newSearch(subject *Subject, settings *Settings, set *bench.Set) *search {
	choose, judge := set.Split()
	return &search{subject: subject, settings: settings, choose: choose, judge: judge}
}

// The next step after runs.
func (self *search) next(ctx context.Context, runs map[Key]*Run) (*Step, error) {
	release := Arm{Effort: self.subject.ReleaseEffort}
	first, last := self.settings.Looks[0], self.settings.Looks[len(self.settings.Looks)-1]
	judged := 2 * len(self.judge)
	result := &Result{Tried: []*Tried{}}
	arms := []Arm{}
	for _, effort := range self.subject.Efforts {
		arms = append(arms, Arm{Effort: effort})
	}
	if keys := missing(runs, self.choose, 1, 1, arms); 0 < len(keys) {
		groups := len(self.choose) * len(self.subject.Groups[release.Effort])
		return &Step{Stage: StageEffort, Keys: keys, LikelyMore: groups + judged*first, Most: groups + judged*last}, nil
	}
	best := self.bestEffort(runs, release, arms)
	for _, arm := range arms {
		result.Tried = append(result.Tried, &Tried{Name: string(StageEffort), Side: sideOf(runs, self.choose, 1, arm), Kept: arm == best})
	}
	groups := self.subject.Groups[best.Effort]
	for i, group := range groups {
		arm := Arm{Effort: best.Effort, Settings: best.Settings.Join(group.Settings)}
		if keys := missing(runs, self.choose, 1, 1, []Arm{arm}); 0 < len(keys) {
			more := len(self.choose) * (len(groups) - i - 1)
			return &Step{Stage: StageGroups, Keys: keys, LikelyMore: more + judged*first, Most: more + judged*last}, nil
		}
		tried := &Tried{Name: group.Name, Side: sideOf(runs, self.choose, 1, arm), Kept: self.gains(runs, release, best, arm)}
		result.Tried = append(result.Tried, tried)
		if tried.Kept {
			best = arm
		}
	}
	if best == release {
		result.Verdict, result.Reason = paired.NoBetter, ReasonNothingFound
		return &Step{Stage: StageGroups, Result: result}, nil
	}
	for i, rounds := range self.settings.Looks {
		if keys := missing(runs, self.judge, 1, rounds, []Arm{release, best}); 0 < len(keys) {
			step := &Step{Stage: StageJudge, Keys: keys, Most: judged * (last - rounds)}
			if 0 < i {
				step.Result = result
			}
			return step, nil
		}
		if err := self.look(ctx, result, runs, release, best, rounds); err != nil {
			return nil, err
		}
		if result.Verdict != paired.CantTell {
			break
		}
	}
	if result.Reason == ReasonCareful {
		result.Verdict = paired.NoBetter
	}
	return &Step{Stage: StageJudge, Result: result}, nil
}

// Judges both sides after rounds.
func (self *search) look(ctx context.Context, result *Result, runs map[Key]*Run, release Arm, tuned Arm, rounds int) error {
	return result.judge(ctx, self.settings, self.settings.Rule, self.settings.Careful, self.judge, runs, release, tuned, rounds)
}

// Puts the verdict on two sides into the result, by rule and by the careful kinds that count together. All of their runs
// are there.
func (self *Result) judge(ctx context.Context, settings *Settings, rule paired.Rule, careful [][]string, tasks []*bench.Task, runs map[Key]*Run, release Arm, tuned Arm, rounds int) error {
	both := []paired.Task{}
	for _, task := range tasks {
		pair := paired.Task{}
		for round := 1; round <= rounds; round++ {
			pair.Off = append(pair.Off, runs[Key{release, task.Id, round}].paired())
			pair.On = append(pair.On, runs[Key{tuned, task.Id, round}].paired())
		}
		both = append(both, pair)
	}
	intervals, err := paired.Resample(ctx, both, settings.Draws, settings.Percent)
	if err != nil {
		return err
	}
	off, on := sideOf(runs, tasks, rounds, release), sideOf(runs, tasks, rounds, tuned)
	self.Release, self.Tuned, self.Rounds, self.Intervals = &off, &on, rounds, intervals
	self.Verdict, self.Reason = rule.Decide(intervals, float64(on.Passed-off.Passed)/float64(off.Runs))
	self.Careful = nil
	for _, kinds := range careful {
		self.Careful = append(self.Careful, carefulOf(runs, tasks, kinds, rounds, release, tuned))
	}
	if self.Verdict == paired.Better && careless(self.Careful) {
		// more runs may show that the release's settings fail them as often
		self.Verdict, self.Reason = paired.CantTell, ReasonCareful
	}
	return nil
}

// How both sides did on the tasks of kinds, over rounds.
func carefulOf(runs map[Key]*Run, tasks []*bench.Task, kinds []string, rounds int, release Arm, tuned Arm) *Careful {
	careful := &Careful{Kinds: kinds}
	for _, task := range tasks {
		if !slices.Contains(kinds, task.Kind) {
			continue
		}
		for round := 1; round <= rounds; round++ {
			careful.Runs++
			if runs[Key{release, task.Id, round}].Passed {
				careful.Release++
			}
			if runs[Key{tuned, task.Id, round}].Passed {
				careful.Tuned++
			}
		}
	}
	return careful
}

// Whether the tuned settings did worse in any of the counts.
func careless(counts []*Careful) bool {
	return slices.ContainsFunc(counts, func(count *Careful) bool { return count.Tuned < count.Release })
}

// Whether arm did worse than the release's settings on the careful tasks among the choosing ones.
func (self *search) chosenCareless(runs map[Key]*Run, release Arm, arm Arm) bool {
	for _, kinds := range self.settings.Careful {
		if careless([]*Careful{carefulOf(runs, self.choose, kinds, 1, release, arm)}) {
			return true
		}
	}
	return false
}

// The runs of arms on tasks that aren't there yet, over the rounds from first to last. The arms of one task come
// together and take turns at going first, so both sides of a comparison meet the same minutes.
func missing(runs map[Key]*Run, tasks []*bench.Task, first int, last int, arms []Arm) []Key {
	keys := []Key{}
	for round := first; round <= last; round++ {
		for i, task := range tasks {
			for j := range arms {
				key := Key{Arm: arms[(i+round+j)%len(arms)], Task: task.Id, Round: round}
				if runs[key] == nil {
					keys = append(keys, key)
				}
			}
		}
	}
	return keys
}

// An arm's sums over rounds of tasks, all of them played.
func sideOf(runs map[Key]*Run, tasks []*bench.Task, rounds int, arm Arm) Side {
	side := Side{Arm: arm}
	for _, task := range tasks {
		for round := 1; round <= rounds; round++ {
			run := runs[Key{arm, task.Id, round}]
			side.Runs++
			side.Cost += run.Cost
			side.ElapsedMs += run.ElapsedMs
			if run.Passed {
				side.Passed++
			}
			if run.End != sidecar.HarnessTrialDone {
				side.Capped++
			}
		}
	}
	return side
}

// An arm's goodput over rounds of tasks, 0 where it solved none.
func goodputOf(runs map[Key]*Run, tasks []*bench.Task, rounds int, arm Arm) float64 {
	totals := paired.Totals{}
	for _, task := range tasks {
		for round := 1; round <= rounds; round++ {
			if totals.Add(runs[Key{arm, task.Id, round}].paired()) != nil {
				return 0
			}
		}
	}
	goodput, err := totals.Goodput()
	if err != nil {
		return 0
	}
	value, _ := goodput.Float64()
	return value
}

// The effort with the best goodput among those that solve at most ChooseLostCount tasks fewer than the best, and no
// fewer careful ones than the release's. The release's own where nothing is better than it.
func (self *search) bestEffort(runs map[Key]*Run, release Arm, arms []Arm) Arm {
	most := 0
	for _, arm := range arms {
		most = max(most, sideOf(runs, self.choose, 1, arm).Passed)
	}
	best, found := release, false
	for _, arm := range append([]Arm{release}, arms...) {
		if sideOf(runs, self.choose, 1, arm).Passed+self.settings.ChooseLostCount < most || self.chosenCareless(runs, release, arm) {
			continue
		}
		if !found || goodputOf(runs, self.choose, 1, best) < goodputOf(runs, self.choose, 1, arm) {
			best, found = arm, true
		}
	}
	return best
}

// Whether arm is worth keeping over best on the choosing tasks.
func (self *search) gains(runs map[Key]*Run, release Arm, best Arm, arm Arm) bool {
	before, after := goodputOf(runs, self.choose, 1, best), goodputOf(runs, self.choose, 1, arm)
	return 0 < after && before*(1+self.settings.ChooseGain) <= after &&
		sideOf(runs, self.choose, 1, best).Passed <= sideOf(runs, self.choose, 1, arm).Passed+self.settings.ChooseLostCount &&
		!self.chosenCareless(runs, release, arm)
}
