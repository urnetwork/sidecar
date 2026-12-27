//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Two reports from the runs of every pair. The writer's is for whoever rewrites a description, and is made from the
// rewriting half alone: nothing of the other half is even read for it. The judging one has each skill's rate against
// the goal, what the check cost and what isn't known, and no word of any request.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

// The folders of a check beside its pairs' own.
const (
	writerFolder  = "for-writer"
	judgingFolder = "judging"
)

// How often something opened, among the runs where that is known.
type openingRate struct {
	Opened   int `json:"opened"`
	Known    int `json:"known"`
	NotKnown int `json:"not_known"`
}

func (self *openingRate) add(opening sidecar.SkillOpening) {
	switch opening {
	case sidecar.SkillOpened:
		self.Opened++
		self.Known++
	case sidecar.SkillNotOpened:
		self.Known++
	default:
		self.NotKnown++
	}
}

func (self *openingRate) merge(other *openingRate) {
	self.Opened += other.Opened
	self.Known += other.Known
	self.NotKnown += other.NotKnown
}

func (self *openingRate) String() string {
	return fmt.Sprintf("%d of %d (%d not known)", self.Opened, self.Known, self.NotKnown)
}

// One skill's rates in one half or both, on one pair or over all of them.
type skillRates struct {
	Need     openingRate `json:"need"`
	NearMiss openingRate `json:"near_miss"`
	// The runs that needed the skill and opened only another one that serves the request too.
	OtherServed int `json:"other_served"`
	// The runs whose prompt lacked the skill's description, which no wording can help.
	Undescribed int `json:"undescribed"`
}

func (self *skillRates) add(record *runRecord) {
	opening := record.opening()
	if record.Kind == kindNearMiss {
		self.NearMiss.add(opening)
	} else {
		self.Need.add(opening)
		if opening == sidecar.SkillOpened && record.Openings[record.Skill] != sidecar.SkillOpened {
			self.OtherServed++
		}
	}
	if slices.Contains(record.Undescribed, record.Skill) {
		self.Undescribed++
	}
}

// Adds another skill's, for a sum over skills.
func (self *skillRates) merge(other *skillRates) {
	self.Need.merge(&other.Need)
	self.NearMiss.merge(&other.NearMiss)
	self.OtherServed += other.OtherServed
	self.Undescribed += other.Undescribed
}

// Whether the rates meet the goal, or that no known run says.
func (self *skillRates) verdict(settings *openingSettings) string {
	if self.Need.Known == 0 || self.NearMiss.Known == 0 {
		return "not known"
	}
	var misses []string
	if float64(self.Need.Opened) < settings.NeedGoal*float64(self.Need.Known) {
		misses = append(misses, "opened too seldom")
	}
	if settings.NearMissGoal*float64(self.NearMiss.Known) < float64(self.NearMiss.Opened) {
		misses = append(misses, "opened when it isn't needed")
	}
	if len(misses) == 0 {
		return "met"
	}
	return "missed: " + strings.Join(misses, ", ")
}

// One pair's folder, as a report reads it.
type pairRuns struct {
	plan    *checkPlan
	records []*runRecord
	spent   nanoUsd
	limit   bool
}

// Reads every pair's folder in a check's, and refuses to put together runs of other requests or numbers of runs.
func readPairRuns(folder string) ([]*pairRuns, error) {
	paths, err := filepath.Glob(filepath.Join(folder, "*", "plan.json"))
	if err != nil {
		return nil, err
	}
	var pairs []*pairRuns
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		pair := &pairRuns{plan: &checkPlan{}}
		if err := json.Unmarshal(data, pair.plan); err != nil {
			return nil, err
		}
		if pair.records, err = readRunRecords(filepath.Dir(path)); err != nil {
			return nil, err
		}
		ledger, err := openMoneyLedger(filepath.Join(filepath.Dir(path), "ledger.jsonl"), 0)
		if err != nil {
			return nil, err
		}
		pair.spent, _ = ledger.state()
		if err := ledger.close(); err != nil {
			return nil, err
		}
		if 0 < len(pairs) && (pairs[0].plan.Requests != pair.plan.Requests || pairs[0].plan.RunCount != pair.plan.RunCount) {
			return nil, errors.New("the pairs in this folder were checked with different requests")
		}
		pairs = append(pairs, pair)
	}
	if len(pairs) == 0 {
		return nil, errors.New("no pair has been checked in this folder")
	}
	return pairs, nil
}

// Rates by skill over the runs of these halves.
func ratesOf(records []*runRecord, halves ...requestHalf) map[string]*skillRates {
	nameRates := map[string]*skillRates{}
	for _, name := range areaSkillNames() {
		nameRates[name] = &skillRates{}
	}
	for _, record := range records {
		if slices.Contains(halves, record.Half) && nameRates[record.Skill] != nil {
			nameRates[record.Skill].add(record)
		}
	}
	return nameRates
}

// The rates by skill in the judging half, which the goal is for, in the rewriting half, and in both together.
type halvesRates struct {
	Judge   map[string]*skillRates `json:"judge"`
	Rewrite map[string]*skillRates `json:"rewrite"`
	Both    map[string]*skillRates `json:"both"`
}

func halvesRatesOf(records []*runRecord) *halvesRates {
	return &halvesRates{
		Judge:   ratesOf(records, halfJudge),
		Rewrite: ratesOf(records, halfRewrite),
		Both:    ratesOf(records, halfJudge, halfRewrite),
	}
}

// Writes a table with a row for each skill and one for their sum, in each half and in both. columns are the heads of more
// columns, and more answers a skill's cells for them.
func (self *halvesRates) write(text *strings.Builder, columns []string, more func(name string) []string) {
	heads := append([]string{"Skill", "Needed, judging half", "rewriting half", "both", "Near miss, judging half", "rewriting half", "both"}, columns...)
	fmt.Fprintf(text, "| %s |\n|%s\n", strings.Join(heads, " | "), strings.Repeat("---|", len(heads)))
	row := func(name string, judge *skillRates, rewrite *skillRates, both *skillRates, cells []string) {
		cells = append([]string{name, judge.Need.String(), rewrite.Need.String(), both.Need.String(),
			judge.NearMiss.String(), rewrite.NearMiss.String(), both.NearMiss.String()}, cells...)
		fmt.Fprintf(text, "| %s |\n", strings.Join(cells, " | "))
	}
	judge, rewrite, both := &skillRates{}, &skillRates{}, &skillRates{}
	for _, name := range areaSkillNames() {
		var cells []string
		if more != nil {
			cells = more(name)
		}
		row(name, self.Judge[name], self.Rewrite[name], self.Both[name], cells)
		judge.merge(self.Judge[name])
		rewrite.merge(self.Rewrite[name])
		both.merge(self.Both[name])
	}
	row("all of them", judge, rewrite, both, make([]string, len(columns)))
}

// How often the core skill was opened in the runs that need any area, where a session has to open it.
func coreRateOf(records []*runRecord, halves ...requestHalf) *openingRate {
	rate := &openingRate{}
	for _, record := range records {
		if slices.Contains(halves, record.Half) && record.Kind == kindNeed {
			rate.add(record.Openings[sidecar.SkillName])
		}
	}
	return rate
}

// The runs made of one half.
func recordsOf(records []*runRecord, half requestHalf) []*runRecord {
	return slices.DeleteFunc(slices.Clone(records), func(record *runRecord) bool { return record.Half != half })
}

// What a description's writer is given of one request.
type writerRequest struct {
	*openingRequest
	Runs []*writerRun `json:"runs"`
}

// One run of it.
type writerRun struct {
	Pair    string               `json:"pair"`
	Opening sidecar.SkillOpening `json:"opening"`
	// Every skill the run opened, the core one too.
	Opened []string `json:"opened,omitempty"`
}

// What a description's writer is given of one skill.
type writerSkill struct {
	Name string `json:"name"`
	// The two texts that make a model open it, which change together.
	Description string                 `json:"description"`
	WhenToRead  string                 `json:"when_to_read"`
	Rates       map[string]*skillRates `json:"rates"`
	All         *skillRates            `json:"all"`
	Requests    []*writerRequest       `json:"requests"`
}

// Writes the report for whoever rewrites descriptions. It is given the rewriting half and its runs, and nothing else.
func writeWriterReport(folder string, requests []*openingRequest, pairs []*pairRuns) error {
	var skills []*writerSkill
	for _, skill := range releaseSkills() {
		if skill.Name == sidecar.SkillName {
			continue
		}
		description, err := skill.Description()
		if err != nil {
			return err
		}
		report := &writerSkill{Name: skill.Name, Description: description, WhenToRead: skill.WhenToRead, Rates: map[string]*skillRates{}, All: &skillRates{}}
		for place, request := range requests {
			if request.Skill != skill.Name {
				continue
			}
			row := &writerRequest{openingRequest: request}
			for _, pair := range pairs {
				for _, record := range recordsOf(pair.records, halfRewrite) {
					if record.Place != place {
						continue
					}
					run := &writerRun{Pair: pair.plan.Pair.Name, Opening: record.opening()}
					for _, name := range sortedKeys(record.Openings) {
						if record.Openings[name] == sidecar.SkillOpened {
							run.Opened = append(run.Opened, name)
						}
					}
					for _, name := range record.Others {
						run.Opened = append(run.Opened, name+" (the harness's own)")
					}
					row.Runs = append(row.Runs, run)
					report.All.add(record)
				}
			}
			report.Requests = append(report.Requests, row)
		}
		for _, pair := range pairs {
			report.Rates[pair.plan.Pair.Name] = ratesOf(recordsOf(pair.records, halfRewrite), halfRewrite)[skill.Name]
		}
		skills = append(skills, report)
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	if err := writeJson(filepath.Join(folder, "report.json"), skills); err != nil {
		return err
	}
	var text strings.Builder
	text.WriteString("# How often each skill was opened, for whoever rewrites a description\n\n" +
		"These are the requests you may learn from. Others, which you don't see, judge what you write. Write the goals a person\n" +
		"would state, in their words. Name the kind of goal, never one of these requests, and claim nothing the skill's text\n" +
		"doesn't give. Both texts of a skill change together: the description in its SKILL.md, and its line in skill_set.go.\n")
	for _, skill := range skills {
		fmt.Fprintf(&text, "\n## %s\n\n- Description: %s\n- Line in the core skill: Read %s %s.\n", skill.Name, skill.Description, skill.Name, skill.WhenToRead)
		fmt.Fprintf(&text, "- Opened where it was needed: %s. Opened where it wasn't: %s.\n", &skill.All.Need, &skill.All.NearMiss)
		if 0 < skill.All.Undescribed {
			fmt.Fprintf(&text, "- In %d runs the harness left the description out of the model's prompt.\n", skill.All.Undescribed)
		}
		for _, request := range skill.Requests {
			kind := "Needs it"
			if request.Kind == kindNearMiss {
				kind = "Doesn't need it"
			}
			fmt.Fprintf(&text, "\n%s: %q\n\n", kind, request.Request)
			for _, run := range request.Runs {
				opened := "nothing"
				if 0 < len(run.Opened) {
					opened = strings.Join(run.Opened, ", ")
				}
				fmt.Fprintf(&text, "- %s: %s. It opened %s.\n", run.Pair, run.Opening, opened)
			}
		}
	}
	return os.WriteFile(filepath.Join(folder, "report.md"), []byte(text.String()), 0o600)
}

// One pair in the judging report.
type judgingPair struct {
	Plan    *checkPlan   `json:"plan"`
	Runs    int          `json:"runs"`
	Planned int          `json:"planned"`
	Rates   *halvesRates `json:"rates"`
	// Over both halves.
	Core      *openingRate `json:"core,omitempty"`
	Usage     *modelUsage  `json:"usage"`
	SpentUsd  string       `json:"spent"`
	Broken    int          `json:"calls_without_usage"`
	Disagreed int          `json:"disagreed"`
	TimedOut  int          `json:"timed_out"`
	// The calls of our tools over all runs, and those that came back as errors.
	Tools toolUse `json:"tools"`
	// The runs with any such error, and those where most answers were errors, whose openings are not known.
	ToolErrorRuns  int `json:"tool_error_runs"`
	BrokenToolRuns int `json:"broken_tool_runs"`
}

// The judging report.
type judgingReport struct {
	Pairs []*judgingPair `json:"pairs"`
	Rates *halvesRates   `json:"rates"`
	// Whether each skill meets the goal: in the judging half, which decides, and in both halves together.
	Verdicts     map[string]string `json:"verdicts"`
	BothVerdicts map[string]string `json:"both_verdicts"`
	// Over both halves.
	Core *openingRate `json:"core"`
}

// Writes the judging report, and answers its text.
func writeJudgingReport(folder string, settings *openingSettings, plannedCount int, pairs []*pairRuns) (string, error) {
	report := &judgingReport{Verdicts: map[string]string{}, BothVerdicts: map[string]string{}, Core: &openingRate{}}
	var all []*runRecord
	for _, pair := range pairs {
		row := &judgingPair{Plan: pair.plan, Runs: len(pair.records), Planned: plannedCount, Rates: halvesRatesOf(pair.records),
			Usage: &modelUsage{}, SpentUsd: pair.spent.String()}
		for _, record := range pair.records {
			for _, call := range record.Calls {
				if call.Usage == nil {
					row.Broken++
				} else {
					row.Usage.add(call.Usage)
				}
			}
			if 0 < len(record.Disagreed) {
				row.Disagreed++
			}
			if record.TimedOut {
				row.TimedOut++
			}
			row.Tools.merge(&record.Tools)
			if 0 < record.Tools.Errors {
				row.ToolErrorRuns++
			}
			if record.Tools.broken(settings) {
				row.BrokenToolRuns++
			}
		}
		if pair.plan.OpensCore {
			row.Core = coreRateOf(pair.records, halfJudge, halfRewrite)
			report.Core.merge(row.Core)
		}
		report.Pairs = append(report.Pairs, row)
		all = append(all, pair.records...)
	}
	report.Rates = halvesRatesOf(all)
	var text strings.Builder
	fmt.Fprintf(&text, "# The skills' opening check\n\nThe goal, on the judging half and over all pairs: opened in at least %.0f%% of the runs that need the skill, and in at\n"+
		"most %.0f%% of the near misses. A miss is reported and fixed, and holds no release. %d of the 6 pairs are here.\n\n"+
		"A cell says in how many runs the skill was opened. Whoever rewrites a description learns from the rewriting half, so\n"+
		"that half and the sum can look better than the skill is.\n\n",
		100*settings.NeedGoal, 100*settings.NearMissGoal, len(pairs))
	columns := []string{"Another that serves", "No description in the prompt", "Goal, judging half", "Goal, both halves"}
	report.Rates.write(&text, columns, func(name string) []string {
		both := report.Rates.Both[name]
		report.Verdicts[name], report.BothVerdicts[name] = report.Rates.Judge[name].verdict(settings), both.verdict(settings)
		return []string{fmt.Sprint(both.OtherServed), fmt.Sprint(both.Undescribed), report.Verdicts[name], report.BothVerdicts[name]}
	})
	core := "always read, since it is in the prompt of every pair here"
	if slices.ContainsFunc(pairs, func(pair *pairRuns) bool { return pair.plan.OpensCore }) {
		core = report.Core.String() + ", in the harnesses where a session has to open it"
	}
	fmt.Fprintf(&text, "\nThe core skill, in the runs of both halves that need any area: %s.\n", core)
	for _, pair := range report.Pairs {
		fmt.Fprintf(&text, "\n## %s: %s with %s\n\n", pair.Plan.Pair.Name, pair.Plan.Release, pair.Plan.Pair.Model)
		fmt.Fprintf(&text, "- Installed %s.\n- %d of %d runs are made. The others are not known.\n", pair.Plan.Installed, pair.Runs, pair.Planned)
		fmt.Fprintf(&text, "- Cost: %s. Tokens: %d fresh, %d written to a cache, %d read from one, %d written by the model.\n", pair.SpentUsd,
			pair.Usage.Input, pair.Usage.CacheWrite+pair.Usage.CacheWriteLong, pair.Usage.CacheRead, pair.Usage.Output)
		if 0 < pair.Broken {
			fmt.Fprintf(&text, "- %d calls never said what they used, and count as the most they could have cost.\n", pair.Broken)
		}
		if 0 < pair.Disagreed {
			fmt.Fprintf(&text, "- In %d runs the harness's record and the requests it sent disagree. Those openings are not known: read their records.\n", pair.Disagreed)
		}
		if 0 < pair.TimedOut {
			fmt.Fprintf(&text, "- %d runs ran out of time.\n", pair.TimedOut)
		}
		fmt.Fprintf(&text, "- Our tools answered %d calls, %d of them with an error, in %d runs", pair.Tools.Calls, pair.Tools.Errors, pair.ToolErrorRuns)
		if 0 < pair.Tools.Errors {
			fmt.Fprintf(&text, ": %s. In %d runs most answers were errors, and their openings are not known", pair.Tools.failures(), pair.BrokenToolRuns)
		}
		text.WriteString(".\n")
		if pair.Core != nil {
			fmt.Fprintf(&text, "- The core skill: %s.\n", pair.Core)
		} else {
			text.WriteString("- The core skill: always read.\n")
		}
		text.WriteByte('\n')
		pair.Rates.write(&text, nil, nil)
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", err
	}
	if err := writeJson(filepath.Join(folder, "report.json"), report); err != nil {
		return "", err
	}
	return text.String(), os.WriteFile(filepath.Join(folder, "report.md"), []byte(text.String()), 0o600)
}

// Writes both reports of a check's folder and answers the judging one's text.
func writeReports(folder string, settings *openingSettings, requests *openingRequests) (string, error) {
	pairs, err := readPairRuns(folder)
	if err != nil {
		return "", err
	}
	if pairs[0].plan.Requests != requests.digest {
		return "", errPlanChanged
	}
	if err := writeWriterReport(filepath.Join(folder, writerFolder), requests.halfRequests[halfRewrite], pairs); err != nil {
		return "", err
	}
	plannedCount := settings.RunCount * (len(requests.halfRequests[halfRewrite]) + len(requests.halfRequests[halfJudge]))
	return writeJudgingReport(filepath.Join(folder, judgingFolder), settings, plannedCount, pairs)
}
