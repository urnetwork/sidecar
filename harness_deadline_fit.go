//go:build !ios_extension && !sidecar_http

// Correct a plan by the device's observations and keep the reserve private.
// No check, dependency of a retained step or skeleton may be silently cut.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// A card reports the fitted path and its cuts. The agent never sees spare
// review time as additional time to spend.
type HarnessDeadlineFit struct {
	EstimateMinutes int              `json:"estimate_minutes"`
	ForecastMinutes int              `json:"forecast_minutes"`
	ReviewMinutes   int              `json:"review_minutes"`
	BehindMinutes   int              `json:"behind_minutes"`
	Fits            bool             `json:"fits"`
	SkeletonWorking bool             `json:"skeleton_working"`
	SkeletonLate    bool             `json:"skeleton_late,omitempty"`
	Cuts            []HarnessPlanCut `json:"cuts,omitempty"`
}

// A cut moves a low-ranked deliverable to later. It never weakens done.
// BehindMinutes is how far the forecast missed the deadline when the agent
// cut it. Back marks the person's own return of the step to the first pass.
type HarnessPlanCut struct {
	Step          string    `json:"step"`
	Title         string    `json:"title,omitempty"`
	Why           string    `json:"why"`
	BehindMinutes int       `json:"behind_minutes,omitempty"`
	Back          bool      `json:"back,omitempty"`
	At            time.Time `json:"at"`
}

// The one line every surface shows. The step's own words stay display text.
func (self HarnessPlanCut) Line() string {
	name := HarnessSanitizeLine(cmp.Or(strings.TrimSpace(self.Title), self.Step))
	if self.Back {
		return "Moved back: " + name + " → first pass"
	}
	line := "Cut: " + name + " → later"
	if self.BehindMinutes > 0 {
		line += fmt.Sprintf("; %d min behind", self.BehindMinutes)
	}
	if why := HarnessSanitizeLine(self.Why); why != "" {
		line += " · " + why
	}
	return line
}

// A device keeps separate samples by model, host and kind.
type harnessDurationKey struct {
	Model string `json:"model"`
	Host  string `json:"host"`
	Kind  string `json:"kind"`
}

// A native record of elapsed time. A running step has no end yet.
type harnessDurationSample struct {
	Key      harnessDurationKey `json:"key"`
	Step     string             `json:"step"`
	Estimate int                `json:"estimate"`
	Start    time.Time          `json:"start"`
	End      time.Time          `json:"end,omitzero"`
}

// One bounded series for each measured task family on the device. The device
// keeps it across restarts.
type harnessDurationHistory struct {
	lock    sync.Mutex
	log     *harnessDurationLog
	samples map[harnessDurationKey][]harnessDurationRow
	seen    map[string]bool
	reviews []time.Duration
	runs    []int
}

// Use fixed host-side labels, independent of model claims about the cost.
func (self *harnessAgent) durationKey(step AgentWorkStep) harnessDurationKey {
	kind := "write"
	switch {
	case step.Agent != nil:
		kind = "child"
	case harnessCheckStep().MatchString(step.Title):
		kind = "check"
	case harnessInvestigation().MatchString(step.Title):
		kind = "investigate"
	case len(step.Makes) == 0:
		kind = "read"
	}
	return harnessDurationKey{Model: self.currentModel(), Host: string(self.profile), Kind: kind}
}

// The original test list and any required integrated checks stay in pass one.
var harnessCheckStep = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(test|tests|check|checks|verify|verification|validate|validation|lint|assert|audit|review|smoke)\b`)
})

// Reopening a journal cannot double count a step already measured here.
func (self *harnessDurationHistory) add(id string, sample harnessDurationSample, count int) {
	if sample.Start.IsZero() || !sample.End.After(sample.Start) || sample.Estimate < 1 || count < 1 {
		return
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	self.loadWithLock(count)
	rows := self.samples[sample.Key]
	// a reopened run can bring back a step the full series has already let go
	if self.seen[id] || len(rows) >= count && sample.End.Before(rows[0].End) {
		return
	}
	if self.samples == nil {
		self.samples = map[harnessDurationKey][]harnessDurationRow{}
	}
	if self.seen == nil {
		self.seen = map[string]bool{}
	}
	self.seen[id] = true
	percent := int(math.Ceil(100 * sample.End.Sub(sample.Start).Minutes() / float64(sample.Estimate)))
	rows = append(slices.Clone(rows), harnessDurationRow{Id: id, End: sample.End, Percent: max(1, percent)})
	slices.SortStableFunc(rows, func(a, b harnessDurationRow) int { return a.End.Compare(b.End) })
	self.samples[sample.Key] = rows[max(0, len(rows)-count):]
	self.saveWithLock()
}

// Keep the latest review times and run percentages, count of each.
func (self *harnessDurationHistory) addRun(percent, count int) {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.loadWithLock(count)
	self.runs = append(self.runs, percent)
	self.runs = self.runs[max(0, len(self.runs)-count):]
	self.saveWithLock()
}

// The same for the time a person took to review a delivery.
func (self *harnessDurationHistory) addReview(elapsed time.Duration, count int) {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.loadWithLock(count)
	self.reviews = append(self.reviews, elapsed)
	self.reviews = self.reviews[max(0, len(self.reviews)-count):]
	self.saveWithLock()
}

// Until the device has a full series, use the catalog's correction.
func (self *harnessDurationHistory) correction(key harnessDurationKey, count, bench int) int {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.loadWithLock(count)
	values := []int{}
	for _, row := range self.samples[key] {
		values = append(values, row.Percent)
	}
	if count <= 0 || len(values) < count {
		return bench
	}
	slices.Sort(values)
	return values[len(values)/2]
}

// Review and actual run times are pooled across the device. Only a complete
// history replaces the initial review allowance and safety factor.
func (self *harnessDurationHistory) allowances(settings HarnessDeadlineSettings, span time.Duration) (time.Duration, int) {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.loadWithLock(settings.HistoryCount)
	review := span / 100 * time.Duration(settings.ReviewTimePercent)
	reserve := settings.BufferPercent
	if settings.HistoryCount > 0 && len(self.reviews) >= settings.HistoryCount {
		values := slices.Sorted(slices.Values(self.reviews))
		review = values[len(values)/2]
	}
	if settings.HistoryCount > 0 && len(self.runs) >= settings.HistoryCount {
		values := slices.Sorted(slices.Values(self.runs))
		ratio := values[(len(values)*80+99)/100-1]
		if ratio > 0 {
			reserve = max(settings.MinimumBufferPercent, 100-10000/ratio)
		}
	}
	return review, min(99, max(0, reserve))
}

// A person's review is tied to a real, delivered run and accepted once.
func (self *Harness) ReviewedFirstPass(agentId, runId Id) error {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return err
	}
	return self.reviewedFirstPass(agent.lifeCtx, agentId, runId, 0)
}

// A display acquired before a new prompt cannot confirm the next delivery.
func (self *Harness) reviewedFirstPass(ctx context.Context, agentId, runId Id, revision uint64) error {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return err
	}
	if err := agent.journalDeadlines(ctx); err != nil {
		return err
	}
	reading, err := agent.recordFirstReview(ctx, revision)
	if err != nil {
		return err
	}
	count := self.settings.Deadline.HistoryCount
	elapsed := self.clock.Now().Sub(reading.FirstReady)
	if elapsed > 0 && count > 0 {
		self.durations.addReview(elapsed, count)
	}
	return nil
}

// Add one sample when a first pass is checked. Never use the model's
// estimate of its own score, cost or elapsed time.
func (self *harnessAgent) recordDeliveryTime(reading HarnessDeadline) {
	count := self.harness.settings.Deadline.HistoryCount
	if reading.EstimateMinutes <= 0 || reading.Due.IsZero() || count < 1 || !reading.FirstReady.After(reading.Requested) {
		return
	}
	self.harness.durations.addRun(int(math.Ceil(reading.FirstReady.Sub(reading.Requested).Minutes()*100/float64(reading.EstimateMinutes))), count)
}

// Timestamp starts and completions from committed reports. A changed estimate
// halfway through a step cannot rewrite its prediction.
func (self *harnessAgent) observeDeadlineSteps(ctx context.Context) error {
	plan, _ := self.run.work.deadlinePlan()
	if plan == nil {
		return nil
	}
	now := self.harness.clock.Now()
	state := &self.deadline
	for _, step := range plan.Steps {
		key := self.durationKey(step)
		state.lock.Lock()
		sample, active := state.started[step.Id]
		switch {
		case step.State == AgentWorkDoing && step.Estimate > 0 && !active:
			sample = harnessDurationSample{Key: key, Step: step.Id, Estimate: step.Estimate, Start: now}
			if state.started == nil {
				state.started = map[string]harnessDurationSample{}
			}
			state.started[step.Id] = sample
		case active && step.State.finished():
			sample.End = now
			delete(state.started, step.Id)
		default:
			state.lock.Unlock()
			continue
		}
		state.lock.Unlock()
		data, err := json.Marshal(sample)
		if err != nil {
			return err
		}
		self.stateLock.Lock()
		leaf := self.leafNodeId
		self.stateLock.Unlock()
		entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), leaf, now, "ur_step_duration", data)
		if err := self.appendJournalNode(ctx, entry, nil, false, "", nil); err != nil {
			return err
		}
		self.harness.durations.add(entry.Id(), sample, self.harness.settings.Deadline.HistoryCount)
	}
	return nil
}

// When the one step the agent itself has under way should end: its estimate from the step's start, corrected as the
// forecast's is. Zero where it has no such step or several, where the step names no estimate, and once it has run past
// it: nothing then says how long the agent's wait on its work lasts.
func (self *harnessAgent) stepDue(now time.Time) time.Time {
	if self.run == nil {
		return time.Time{}
	}
	plan, _ := self.run.work.deadlinePlan()
	if plan == nil {
		return time.Time{}
	}
	doing := []string{}
	for _, step := range plan.Steps {
		if step.State == AgentWorkDoing && step.Agent == nil {
			doing = append(doing, step.Id)
		}
	}
	if len(doing) != 1 {
		return time.Time{}
	}
	sample, started := func() (harnessDurationSample, bool) {
		self.deadline.lock.Lock()
		defer self.deadline.lock.Unlock()
		sample, started := self.deadline.started[doing[0]]
		return sample, started
	}()
	if !started {
		return time.Time{}
	}
	percent := self.harness.durations.correction(sample.Key, self.harness.settings.Deadline.HistoryCount, self.controls.DeadlineEstimatePercent)
	due := sample.Start.Add(harnessCorrectedMinutes(sample.Estimate, percent))
	if !due.After(now) {
		return time.Time{}
	}
	return due
}

// A clone preserves the model's original graph for the plan and its checks.
func (self *harnessAgent) correctedPath(plan *AgentWorkPlan) time.Duration {
	if plan == nil || len(plan.Steps) == 0 {
		return 0
	}
	fitted := &AgentWorkPlan{Goal: plan.Goal, Steps: slices.Clone(plan.Steps)}
	for i, step := range fitted.Steps {
		percent := self.harness.durations.correction(self.durationKey(step), self.harness.settings.Deadline.HistoryCount, self.controls.DeadlineEstimatePercent)
		fitted.Steps[i].Estimate = harnessDueMinutes(harnessCorrectedMinutes(step.Estimate, percent))
	}
	if self.harness.hostPool() != nil {
		return self.fittedMinutes(fitted)
	}
	graph, err := fitted.Graph()
	if err != nil {
		return time.Duration(math.MaxInt64)
	}
	return harnessCorrectedMinutes(graph.Estimate, 100)
}

// Recompute the fit against an absolute clock. No cut grants time.
func (self *harnessAgent) deadlineFit(at time.Time) HarnessDeadlineFit {
	reading := self.deadlineSnapshot(at)
	plan := self.remainingPass()
	corrected := self.correctedPath(plan)
	fit := HarnessDeadlineFit{EstimateMinutes: harnessDueMinutes(corrected), Fits: true}
	state := &self.deadline
	state.lock.Lock()
	fit.Cuts = slices.Clone(state.cuts)
	fit.SkeletonWorking = state.skeleton
	state.lock.Unlock()
	if reading.Due.IsZero() || !reading.FirstReady.IsZero() || len(plan.Steps) == 0 {
		return fit
	}
	review, reserve := self.harness.durations.allowances(self.harness.settings.Deadline, max(0, reading.Due.Sub(reading.Requested)))
	fit.ReviewMinutes = harnessDueMinutes(review)
	forecast := time.Duration(math.MaxInt64)
	if corrected/time.Duration(100-reserve) < time.Duration(math.MaxInt64/100) {
		forecast = corrected / time.Duration(100-reserve) * 100
	}
	fit.ForecastMinutes = harnessDueMinutes(forecast)
	left := reading.Due.Sub(at) - review
	fit.Fits = forecast <= left
	if !fit.Fits {
		fit.BehindMinutes = harnessDueMinutes(forecast - max(0, left))
	}
	if late := self.skeletonLate(reading, plan, at); late > 0 {
		fit.Fits, fit.SkeletonLate = false, true
		fit.BehindMinutes = max(fit.BehindMinutes, harnessDueMinutes(late))
	}
	return fit
}

// How far the skeleton is past its mark at the first check of the fit
// (§35.11). A cut since that check answers it, and so does a plan with
// nothing left to cut. The forecast alone then says whether the plan fits.
func (self *harnessAgent) skeletonLate(reading HarnessDeadline, remaining *AgentWorkPlan, at time.Time) time.Duration {
	settings := self.harness.settings.Deadline
	part := reading.Due.Sub(reading.Requested) / 100
	check := reading.Requested.Add(part * time.Duration(settings.ReviewPercent))
	if settings.SkeletonPercent <= 0 || settings.ReviewPercent <= 0 || at.Before(check) {
		return 0
	}
	state := &self.deadline
	state.lock.Lock()
	answered := state.skeleton || slices.ContainsFunc(state.cuts, func(cut HarnessPlanCut) bool { return !cut.At.Before(check) })
	state.lock.Unlock()
	if answered || !slices.ContainsFunc(remaining.Steps, func(step AgentWorkStep) bool { return !step.kept() }) {
		return 0
	}
	plan, _ := self.run.work.deadlinePlan()
	if plan == nil || !slices.ContainsFunc(plan.Steps, func(step AgentWorkStep) bool { return step.Skeleton }) {
		return 0
	}
	return at.Sub(reading.Requested.Add(part * time.Duration(settings.SkeletonPercent)))
}

// The skeleton and the checks stay in the first pass at every cut.
func (self *AgentWorkStep) kept() bool {
	return self.Skeleton || harnessCheckStep().MatchString(self.Title)
}

// A local card reads the latest fit and the complete order of the cuts.
func (self *Harness) DeadlineFit(agentId, runId Id) (HarnessDeadlineFit, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return HarnessDeadlineFit{}, err
	}
	return agent.deadlineFit(self.clock.Now()), nil
}

// A cut is permitted only on the lowest-ranked open leaf while the forecast
// fails. A later step never becomes the prerequisite of a retained item, and an
// item the person moved back stays, so a cut makes its room elsewhere.
func (self *harnessAgent) permittedCuts(current, next *AgentWorkPlan, at time.Time) map[string]bool {
	allowed := map[string]bool{}
	if current == nil || next == nil || self.deadlineFit(at).Fits {
		return allowed
	}
	revisions := map[string]AgentWorkStep{}
	required := self.run.work.restoredSteps()
	for _, step := range next.Steps {
		revisions[step.Id] = step
		if step.Pass != AgentWorkLater {
			for _, id := range step.After {
				required[id] = true
			}
		}
	}
	for _, step := range current.Steps {
		if step.Pass == AgentWorkLater && step.State == AgentWorkDoing && revisions[step.Id].State == AgentWorkDoing {
			return allowed
		}
	}
	for i := len(current.Steps) - 1; i >= 0; i-- {
		step := current.Steps[i]
		if step.Pass == AgentWorkLater || step.State.finished() || step.kept() || required[step.Id] {
			continue
		}
		changed, ok := revisions[step.Id]
		if !ok || changed.Pass != AgentWorkLater || changed.State != AgentWorkTodo {
			break
		}
		allowed[step.Id] = true
	}
	return allowed
}

// Publish the reason for each cut after the receipt, and once only.
func (self *harnessAgent) planCuts(before *AgentWorkPlan) {
	for _, cut := range self.run.work.newCuts(before) {
		self.deadline.lock.Lock()
		self.deadline.cuts = append(self.deadline.cuts, cut)
		self.deadline.lock.Unlock()
		self.emitClockEvent(newHarnessEventOf(HarnessEventPlanCut, "cut", cut))
	}
}

// Whether any first-pass step has started, after which a new fit never holds work back.
func (self *harnessAgent) firstPassBegun() bool {
	plan, _ := self.run.work.deadlinePlan()
	return plan != nil && slices.ContainsFunc(plan.Steps, func(step AgentWorkStep) bool {
		return step.Pass != AgentWorkLater && step.State != AgentWorkTodo
	})
}

// The next model request, once per quarter, step completion or overrun,
// receives a fit reminder only where the corrected forecast actually fails.
func (self *harnessAgent) reviewFit(at time.Time) string {
	reading := self.deadlineSnapshot(at)
	if reading.Due.IsZero() || reading.Revision == 0 || !reading.FirstReady.IsZero() || self.weakHarness() || !self.controls.DeadlineReminders.enabled(true) {
		return ""
	}
	state := &self.deadline
	period := reading.Due.Sub(reading.Requested) / 100 * time.Duration(self.harness.settings.Deadline.ReviewPercent)
	if period <= 0 {
		return ""
	}
	quarter := int(at.Sub(reading.Requested) / period)
	state.lock.Lock()
	review := state.reviewNeeded || quarter > state.quarter
	state.reviewNeeded = false
	state.quarter = quarter
	for id, item := range state.started {
		estimate := self.correctedDuration(item.Estimate)
		elapsed := at.Sub(item.Start)
		if !state.overruns[id] && elapsed > estimate && elapsed-estimate >= estimate/2 {
			if state.overruns == nil {
				state.overruns = map[string]bool{}
			}
			state.overruns[id] = true
			review = true
		}
	}
	state.lock.Unlock()
	if !review {
		return ""
	}
	fit := self.deadlineFit(at)
	if fit.Fits {
		return ""
	}
	text := fmt.Sprintf("Cut the first pass to what fits: later work first, then the lowest-value first-pass items, never the checks. Or ask to move the deadline. The forecast is %d min behind.", fit.BehindMinutes)
	if fit.SkeletonLate {
		text += " The skeleton isn't working yet. Keep its steps and cut features."
	}
	return text
}
