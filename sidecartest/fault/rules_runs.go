// A registered case's rules (rules.go) as runs made one at a time, by any process that links the case, each written down
// as it ends: what a case needs whose runs take more hours than one process should hold them, such as FS-1 on T3, whose
// every write is lost once over real stores. The runs are checkRules' own, no more and no fewer: the fixed run, which is
// the unknown rule's dry run too; its twin; each explorer's first seed, which says whether the other seeds have anything
// to order (explore.go); then the other seeds, each write's rerun with its answer lost, and each committed trace's
// replay. Runs says which can be made from what is written down so far, Run makes one, and Report puts what is written
// down together as CheckRow would have.
//
// Nothing here reruns a run that ended, whatever it left (R-TEST-9): one is made again only when its caller wrote nothing
// of it, as when the machine stopped under it.

package fault

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

// The names of a case's first runs. The others are "seed 7", "twin seed 7", "put write 17", "replay 3" and
// "twin replay 3", a replay named by its trace's seed.
const (
	FixedRunName = "fixed"
	TwinRunName  = "twin"
)

// One run of a case, as Runs names it.
type RowRun struct {
	Name string
	Twin bool
	// The explorer's seed, zero for any other run.
	Seed int64
	// The write whose answer it loses, nil for any other run.
	Lost *LostWrite
	// That write's place among those the fixed run shows.
	LostIndex int
	// It follows a committed trace.
	Replay bool

	// nil for the fixed run and the twin
	rule *ruleRun
}

// What one run left, as its caller writes it down.
type RowRunRecord struct {
	Row  string `json:"row"`
	Case string `json:"case,omitempty"`
	Run  string `json:"run"`
	// How long it took in real time, its Net's setup and close included.
	Took   time.Duration    `json:"took"`
	Result *ruleChildResult `json:"result,omitempty"`
	// Where a failing seed's trace was written.
	TracePath string `json:"trace_path,omitempty"`
	// What failed beside the schedule, such as its Net's close or the process it ran in.
	Problems []string `json:"problems,omitempty"`

	// The fixed run's: whether it names a twin and is forged, and the writes the unknown rule loses, one rerun each.
	HasTwin    bool        `json:"has_twin,omitempty"`
	Forged     bool        `json:"forged,omitempty"`
	LostWrites []LostWrite `json:"lost_writes,omitempty"`
	// An explorer's first seed's: every other seed takes the same order (QD-1151), so none is run.
	OneOrder bool `json:"one_order,omitempty"`
}

func (self *RowRunRecord) Failed() bool {
	return self.Result == nil || self.Result.Failed || 0 < len(self.Problems)
}

// What failed, or empty.
func (self *RowRunRecord) Failure() string {
	text := ""
	if self.Result != nil && self.Result.Failed {
		result := self.Result.result()
		result.TracePath = self.TracePath
		text = result.String()
	}
	for _, problem := range self.Problems {
		text += problem + "\n"
	}
	if text == "" && self.Result == nil {
		text = "the run left no result\n"
	}
	return text
}

// A case's runs and what is written down of them. Not safe for concurrent use.
type RowRuns struct {
	registration *Registration
	testCase     *Case
	settings     *RuleSettings
	traces       []*Trace
	twinTraces   []*Trace
	records      map[string]*RowRunRecord
	// the fixed schedule as built for a run of the twin, which names the twin
	fixed *Schedule
}

// registration's case under settings, nothing written down yet. settings' Net may be nil where no run is made.
func NewRowRuns(registration *Registration, settings *RuleSettings) (*RowRuns, error) {
	testCase := DefaultCatalog().Case(registration.Row, registration.Case)
	if testCase == nil {
		return nil, fmt.Errorf("%s names no case the catalog holds", registration)
	}
	if err := checkRuleSettings(settings); err != nil {
		return nil, err
	}
	traces, err := Traces(settings.SeedsDirectory, testCase.String())
	if err != nil {
		return nil, err
	}
	twinTraces, err := Traces(settings.SeedsDirectory, testCase.String()+" twin")
	if err != nil {
		return nil, err
	}
	return &RowRuns{
		registration: registration,
		testCase:     testCase,
		settings:     settings,
		traces:       traces,
		twinTraces:   twinTraces,
		records:      map[string]*RowRunRecord{},
	}, nil
}

func (self *RowRuns) Case() *Case {
	return self.testCase
}

// Takes one run's record, made here or read from where it was written down. The first of a run stands.
func (self *RowRuns) Record(record *RowRunRecord) {
	if _, ok := self.records[record.Run]; !ok {
		self.records[record.Run] = record
	}
}

// The run's record, or nil.
func (self *RowRuns) Recorded(name string) *RowRunRecord {
	return self.records[name]
}

// Every run the rules make that the records so far show, made or not, in the order CheckRow makes them. The fixed run
// shows the twin, the first seed, the writes and the replays; an explorer's first seed shows its other seeds. More is
// true while a run not yet made may show others.
func (self *RowRuns) Runs() (runs []*RowRun, more bool) {
	runs = []*RowRun{{Name: FixedRunName}}
	fixed := self.records[FixedRunName]
	if fixed == nil {
		return runs, true
	}
	seedRun := func(twin bool, seed int64) *RowRun {
		name := fmt.Sprintf("seed %d", seed)
		if twin {
			name = "twin " + name
		}
		return &RowRun{Name: name, Twin: twin, Seed: seed, rule: &ruleRun{Twin: twin, Seed: seed}}
	}
	explorers := []bool{false}
	if fixed.HasTwin {
		runs = append(runs, &RowRun{Name: TwinRunName, Twin: true})
		explorers = append(explorers, true)
	}
	rest := []*RowRun{}
	for _, twin := range explorers {
		first := seedRun(twin, self.settings.Seeds[0])
		runs = append(runs, first)
		record := self.records[first.Name]
		if record == nil {
			more = more || 1 < len(self.settings.Seeds)
			continue
		}
		if record.OneOrder {
			continue
		}
		for _, seed := range self.settings.Seeds[1:] {
			rest = append(rest, seedRun(twin, seed))
		}
	}
	runs = append(runs, rest...)
	for index, lost := range fixed.LostWrites {
		runs = append(runs, &RowRun{Name: fmt.Sprintf("%s write %d", lost.Op, lost.Nth), Lost: &lost, LostIndex: index, rule: &ruleRun{Lost: &lost}})
	}
	for _, trace := range self.traces {
		runs = append(runs, &RowRun{Name: fmt.Sprintf("replay %d", trace.Seed), Replay: true, rule: &ruleRun{Replay: trace}})
	}
	if fixed.HasTwin {
		for _, trace := range self.twinTraces {
			runs = append(runs, &RowRun{Name: fmt.Sprintf("twin replay %d", trace.Seed), Twin: true, Replay: true, rule: &ruleRun{Twin: true, Replay: trace}})
		}
	}
	return runs, more
}

// Whether run can be made now: the first seed over the twin waits for the twin's own run, whose order it is held to.
func (self *RowRuns) Ready(run *RowRun) bool {
	return !run.Twin || run.Seed != self.settings.Seeds[0] || self.records[TwinRunName] != nil
}

// Makes run, on a Net of its own from netSettings, and returns its record, which the caller writes down and Records. A first
// seed is held to the fixed run's record, or the twin's, and without it never says that the other seeds take its order.
func (self *RowRuns) Run(ctx context.Context, run *RowRun, netSettings *sidecartest.NetSettings) (*RowRunRecord, error) {
	builder := caseBuilder(self.registration, self.testCase)
	record := &RowRunRecord{Row: self.registration.Row, Case: self.registration.Case, Run: run.Name}
	started := time.Now()
	var result *Result
	switch {
	case run.Name == FixedRunName:
		func() {
			net := sidecartest.NewNet(ctx, netSettings)
			defer net.Close()
			schedule := builder(net)
			result = Run(ctx, schedule, net)
			record.HasTwin = schedule.Twin != nil
			record.Forged = schedule.Forged
			if self.testCase.Row.Unknown && result.Err == nil {
				record.LostWrites = everyWriteLosses(everyWriteResults(net))
			}
		}()
	case run.Name == TwinRunName:
		fixed, err := self.fixedSchedule(ctx, netSettings)
		if err != nil {
			return nil, err
		}
		func() {
			net := sidecartest.NewNet(ctx, netSettings)
			defer net.Close()
			result = runTwinOn(ctx, fixed, net)
		}()
	default:
		if run.Twin {
			fixed, err := self.fixedSchedule(ctx, netSettings)
			if err != nil {
				return nil, err
			}
			builder = twinBuilder(fixed)
		}
		if run.Seed == self.settings.Seeds[0] {
			heldTo := self.records[FixedRunName]
			if run.Twin {
				heldTo = self.records[TwinRunName]
			}
			var schedule *Schedule
			result = runBuilt(ctx, builder, netSettings, func(built *Schedule) {
				built.Seed = run.Seed
				schedule = built
			})
			record.OneOrder = heldTo != nil && heldTo.Result != nil && exploreOneOrder(schedule, heldTo.Result.result(), result)
		} else {
			result = run.rule.run(ctx, self.testCase.String(), builder, func() (Builder, error) { return builder, nil }, netSettings)
		}
	}
	record.Took = time.Since(started)
	record.Result = newRuleChildResult(0, record.Took, result)
	if result.Err != nil && run.Seed != 0 && self.settings.WriteTraces {
		path, err := (&traceDestination{named: self.settings.TraceDirectory}).write(TraceOf(result))
		if err != nil {
			record.Problems = append(record.Problems, fmt.Sprintf("its trace was not written: %v", err))
		}
		record.TracePath = path
	}
	return record, nil
}

// The fixed schedule as built on a Net of its own, which names the twin, as a rule child reads it (rules_processes.go).
func (self *RowRuns) fixedSchedule(ctx context.Context, netSettings *sidecartest.NetSettings) (*Schedule, error) {
	if self.fixed == nil {
		func() {
			net := sidecartest.NewNet(ctx, netSettings)
			defer net.Close()
			self.fixed = caseBuilder(self.registration, self.testCase)(net)
		}()
	}
	if self.fixed.Twin == nil {
		return nil, fmt.Errorf("%s names no twin", self.testCase)
	}
	return self.fixed, nil
}

// How many barrier events the record of a failed run keeps, from its end: a failing seed's trace file holds them all, and
// so does the run made again.
const rowRunFailureEventCount = 200

// Lets go of the barrier events its readers do not need, so a long row's records stay small: a run that passed keeps
// none and one that failed its last ones. The fixed run and the twin keep theirs, which the first seeds are held to.
func (self *RowRunRecord) Trim() {
	if self.Run == FixedRunName || self.Run == TwinRunName || self.Result == nil {
		return
	}
	keep := 0
	if self.Failed() {
		keep = min(rowRunFailureEventCount, len(self.Result.Events))
	}
	self.Result.Events = self.Result.Events[len(self.Result.Events)-keep:]
}

// The records' runs together as CheckRow reports a case, over the runs written down alone.
func (self *RowRuns) Report() *RowReport {
	report := &RowReport{Case: self.testCase, Tier: self.settings.Tier}
	resultOf := func(record *RowRunRecord) *Result {
		if record.Result == nil {
			return nil
		}
		result := record.Result.result()
		result.TracePath = record.TracePath
		return result
	}
	fail := func(record *RowRunRecord) {
		if record.Result != nil && record.Result.Failed {
			report.Failures = append(report.Failures, resultOf(record))
		}
		for _, problem := range record.Problems {
			report.Errors = append(report.Errors, fmt.Errorf("%s, %s: %s", self.testCase, record.Run, problem))
		}
		if record.Result == nil && len(record.Problems) == 0 {
			report.Errors = append(report.Errors, fmt.Errorf("%s, %s left no result", self.testCase, record.Run))
		}
	}
	explorers := map[bool]*ExploreReport{}
	runs, _ := self.Runs()
	for _, run := range runs {
		record := self.records[run.Name]
		if record == nil {
			continue
		}
		fail(record)
		result := resultOf(record)
		switch {
		case run.Name == FixedRunName:
			report.Fixed = result
			report.Costs.Fixed.add(1, record.Took)
			if record.Forged && !record.HasTwin {
				report.Errors = append(report.Errors, fmt.Errorf("%s is forged, and its twin, which runs on T3, is missing", self.testCase))
			}
		case run.Name == TwinRunName:
			report.Twin = result
			report.Costs.Twin.add(1, record.Took)
		case run.Seed != 0:
			explore := explorers[run.Twin]
			if explore == nil {
				explore = &ExploreReport{Id: self.testCase.String()}
				if run.Twin {
					explore.Id += " twin"
				}
				explorers[run.Twin] = explore
			}
			explore.Seeds = append(explore.Seeds, run.Seed)
			explore.OneOrder = explore.OneOrder || record.OneOrder
			if result != nil && result.Err != nil {
				explore.Failures = append(explore.Failures, result)
				explore.TracePaths = append(explore.TracePaths, record.TracePath)
			}
			if run.Twin {
				report.Costs.ExploreTwin.add(1, record.Took)
			} else {
				report.Costs.Explore.add(1, record.Took)
			}
		case run.Lost != nil:
			report.LostWrites = append(report.LostWrites, *run.Lost)
			report.Costs.EveryWrite.add(1, record.Took)
		case run.Replay:
			report.Replays = append(report.Replays, result)
			report.Costs.Replays.add(1, record.Took)
		}
	}
	report.Explore = explorers[false]
	report.ExploreTwin = explorers[true]
	if sidecartest.HooksLinked && Lookup(self.registration.Row, self.registration.Case, self.settings.Tier) == self.registration {
		report.Errors = append(report.Errors, report.oneOrderErrors(self.testCase)...)
	}
	return report
}

// The run named name, as Runs names it, whether or not the records so far show it: what repeats one run alone.
func (self *RowRuns) Named(name string) (*RowRun, error) {
	switch name {
	case FixedRunName:
		return &RowRun{Name: name}, nil
	case TwinRunName:
		return &RowRun{Name: name, Twin: true}, nil
	}
	fields := strings.Fields(name)
	run := &RowRun{Name: name}
	if 0 < len(fields) && fields[0] == TwinRunName {
		run.Twin = true
		fields = fields[1:]
	}
	unknown := fmt.Errorf("%s has no run named %q", self.testCase, name)
	if len(fields) < 2 {
		return nil, unknown
	}
	number, err := strconv.ParseInt(fields[len(fields)-1], 10, 64)
	if err != nil || number < 1 {
		return nil, unknown
	}
	switch kind := strings.Join(fields[:len(fields)-1], " "); {
	case kind == "seed":
		run.Seed = number
		run.rule = &ruleRun{Twin: run.Twin, Seed: number}
	case kind == "replay":
		traces := self.traces
		if run.Twin {
			traces = self.twinTraces
		}
		index := slices.IndexFunc(traces, func(trace *Trace) bool { return trace.Seed == number })
		if index < 0 {
			return nil, unknown
		}
		run.Replay = true
		run.rule = &ruleRun{Twin: run.Twin, Replay: traces[index]}
	case !run.Twin && len(fields) == 3 && fields[1] == "write" && slices.Contains(everyWriteOps, fields[0]):
		run.Lost = &LostWrite{Op: fields[0], Nth: int(number)}
		run.rule = &ruleRun{Lost: run.Lost}
	default:
		return nil, unknown
	}
	return run, nil
}
