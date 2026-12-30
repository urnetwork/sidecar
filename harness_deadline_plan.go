//go:build !ios_extension && !sidecar_http

// The first accepted plan fixes the scope. The run owns its time and
// counted results, including when a later plan repeats an old estimate.
package sidecar

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// An investigation cannot earn an unattended extension (§35.9).
var harnessInvestigation = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b(investigate|explore|find (out |why|whether)|diagnose|research|figure out|look into|discover)\b`)
})

// A private projection of accepted declarations, never a status publication.
func (self *agentWorkRun) deadlinePlan() (*AgentWorkPlan, *agentWorkIntent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.current == nil {
		return nil, nil
	}
	plan := &AgentWorkPlan{Goal: self.current.goal, OpenEnded: self.current.openEnded}
	for _, item := range self.current.steps {
		plan.Steps = append(plan.Steps, item.step)
	}
	return plan, self.current.intent.clone()
}

// Keep dependencies among the remaining nodes only. A step that the agent called done and whose own file doesn't parse
// is in hand still, since fixing it stays first-pass work (§35.7).
func (self *harnessAgent) remainingPass() *AgentWorkPlan {
	plan, _ := self.run.work.deadlinePlan()
	remaining := &AgentWorkPlan{}
	if plan == nil {
		return remaining
	}
	failed := self.failedSteps()
	open := map[string]bool{}
	for _, step := range plan.Steps {
		if step.State == AgentWorkDone && failed[step.Id] {
			step.State = AgentWorkDoing
		}
		if step.Pass != AgentWorkLater && step.State != AgentWorkDone {
			open[step.Id] = true
			remaining.Steps = append(remaining.Steps, step)
		}
	}
	for i, step := range remaining.Steps {
		remaining.Steps[i].After = slices.DeleteFunc(slices.Clone(step.After), func(id string) bool { return !open[id] })
	}
	return remaining
}

// The first pass's steps called done whose own files failed at the last check (checkStepOutputs).
func (self *harnessAgent) failedSteps() map[string]bool {
	self.deadline.lock.Lock()
	defer self.deadline.lock.Unlock()
	return self.deadline.failed
}

// Saturate when a declaration names more minutes than a duration can hold.
func (self *harnessAgent) correctedDuration(minutes int) time.Duration {
	return harnessCorrectedMinutes(minutes, self.controls.DeadlineEstimatePercent)
}

// Apply a measured percentage with saturation for untrusted minute counts.
func harnessCorrectedMinutes(minutes, percent int) time.Duration {
	if minutes <= 0 {
		return 0
	}
	if percent == 0 {
		percent = 100
	}
	if int64(minutes) > math.MaxInt64/int64(time.Minute/100)/int64(percent) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(minutes) * (time.Minute / 100) * time.Duration(percent)
}

// No model text can move a bound by restating it in work_plan. errors.Is finds it in every refusal of a write before the
// first plan (harnessFirstPlanRefusal), whose words name what that plan lacks.
var errHarnessFirstPass = errors.New("write what you understood first: work_plan's goal, done and first_pass")

// What an agent may do before its first plan, as the refusal of anything else says it.
const harnessBeforeFirstPlan = ". Reading, git clone and git fetch need no plan"

// A write that the run's first plan has to come before, with what the plan still lacks.
type harnessFirstPlanError struct {
	missing []string
	// A plan stands and lacks only those.
	planned bool
}

// What the plan still needs before the first outward act.
func (self *harnessFirstPlanError) Error() string {
	missing := harnessReadbackNames(self.missing)
	if self.planned {
		return "write what you understood first: your plan still needs " + missing + ", so send work_plan again, whole" + harnessBeforeFirstPlan
	}
	return "write what you understood first: work_plan's " + missing + harnessBeforeFirstPlan
}

// Counts as errHarnessFirstPass.
func (self *harnessFirstPlanError) Is(target error) bool { return target == errHarnessFirstPass }

// The members of the private declaration that a plan lacks, in the order its text names them, none once it is whole. A
// deadline is none of them: every run that has one has it before its plan does (harness_deadline.go), so a plan that names
// none is due when the run is, and work_plan's answer says so.
func harnessFirstPlanMissing(plan *AgentWorkPlan, intent *agentWorkIntent) []string {
	if intent == nil {
		intent = &agentWorkIntent{}
	}
	missing := []string{}
	if plan == nil || strings.TrimSpace(plan.Goal) == "" {
		missing = append(missing, "goal")
	}
	if strings.TrimSpace(intent.Done) == "" {
		missing = append(missing, "done")
	}
	if len(intent.FirstPass) == 0 {
		missing = append(missing, "first_pass")
	}
	return missing
}

// Whether the checked plan contains the minimum private declaration.
func harnessDeadlineIntent(plan *AgentWorkPlan, intent *agentWorkIntent) bool {
	return len(harnessFirstPlanMissing(plan, intent)) == 0
}

// The refusal of a write that comes before the first plan, by the plan that stands.
func harnessFirstPlanRefusal(plan *AgentWorkPlan, intent *agentWorkIntent) error {
	refusal := &harnessFirstPlanError{missing: harnessFirstPlanMissing(plan, intent), planned: plan != nil}
	if len(refusal.missing) == 0 {
		// a whole plan that the run did not take as its first, as one whose steps go in a circle
		refusal.missing, refusal.planned = harnessFirstPlanMissing(nil, nil), false
	}
	return refusal
}

// What work_plan's answer adds to a run's first plan: what the next write would still be refused for, or that the plan has
// the run's deadline where it names none. Empty for any other plan (CO-252).
func (self *harnessAgent) firstPlanNote(staged *agentWorkRun) string {
	reading := self.deadlineSnapshot(self.harness.clock.Now())
	plan, intent := staged.deadlinePlan()
	if plan == nil || self.firstPlanMissing(reading) == nil {
		return ""
	}
	missing := harnessFirstPlanMissing(plan, intent)
	switch {
	case len(missing) != 0:
	case !reading.Due.IsZero() && strings.TrimSpace(intent.Deadline) == "":
		return " It names no deadline, so the run's own holds."
	default:
		return ""
	}
	return " It still needs " + harnessReadbackNames(missing) + " before anything can be written: send it again, whole."
}

// A weak model keeps its own order only while the first pass remains on schedule.
func (self *harnessAgent) canStartStep(step AgentWorkStep, reading HarnessDeadline, now time.Time) error {
	if reading.Revision == 0 {
		return nil
	}
	if reading.Phase == "stop" || reading.Phase == "wrap-up" {
		return errors.New("finish the step in hand and deliver what works now")
	}
	if step.Pass != AgentWorkLater {
		return nil
	}
	if reading.Phase == "Overdue" || reading.Phase == "finalize" {
		return errors.New("leave later work for the next run")
	}
	if err := self.firstPassOpen(reading); err != nil {
		return err
	}
	if !reading.Due.IsZero() && (step.Estimate <= 0 || now.Add(self.correctedDuration(step.Estimate)).After(reading.FinalizeAt)) {
		return errors.New("this later item would not finish before finalize")
	}
	return nil
}

// The skeleton steps still to start that step must wait for (§35.11). What one
// of them needs, directly or through other steps, starts ahead of it. A blocked
// skeleton step holds back nothing, since no other step may ever free it.
func harnessSkeletonFirst(plan *AgentWorkPlan, step AgentWorkStep) []string {
	if plan == nil || step.Skeleton || step.Pass == AgentWorkLater {
		return nil
	}
	after := map[string][]string{}
	var waiting, needs []string
	for _, other := range plan.Steps {
		after[other.Id] = other.After
		if other.Skeleton && other.State == AgentWorkTodo {
			waiting = append(waiting, other.Id)
			needs = append(needs, other.After...)
		}
	}
	seen := map[string]bool{}
	for len(needs) > 0 {
		id := needs[len(needs)-1]
		needs = needs[:len(needs)-1]
		if id == step.Id {
			return nil
		}
		if !seen[id] {
			seen[id] = true
			needs = append(needs, after[id]...)
		}
	}
	return waiting
}

// A strong harness starts the thinnest working path before what thickens it.
func (self *harnessAgent) checkSkeletonFirst(plan *AgentWorkPlan, step AgentWorkStep) error {
	if self.weakHarness() {
		return nil
	}
	if waiting := harnessSkeletonFirst(plan, step); len(waiting) > 0 {
		return fmt.Errorf("start the skeleton first: steps %s are open", strings.Join(waiting, ", "))
	}
	return nil
}

// Why later work can't start in the first pass's place, nil where it may: once the first pass is delivered, and in a
// weak harness while it is still on time, unless the bench turned the refusal on for the model (§35.6).
func (self *harnessAgent) firstPassOpen(reading HarnessDeadline) error {
	if !reading.FirstReady.IsZero() {
		return nil
	}
	weak := self.weakHarness()
	if weak && reading.BehindMinutes > 0 {
		return errors.New("the first pass is due: deliver it before later work")
	}
	if weak && !self.controls.RefuseLater.enabled(false) {
		return nil
	}
	open := self.remainingPass()
	ids := make([]string, 0, len(open.Steps))
	for _, pending := range open.Steps {
		ids = append(ids, pending.Id)
	}
	if len(ids) == 0 {
		return errors.New("finish the first pass first: the checks are open")
	}
	return fmt.Errorf("finish the first pass first: %s open", harnessOpenSteps(ids))
}

// The open steps as a sentence names them: "step 1 is", or "steps 1, 2 and 3 are" (§35.6).
func harnessOpenSteps(ids []string) string {
	last := len(ids) - 1
	if last <= 0 {
		return "step " + strings.Join(ids, "") + " is"
	}
	return "steps " + strings.Join(ids[:last], ", ") + " and " + ids[last] + " are"
}

// Inspect the staged declaration before committing a receipt. A rejection
// preserves the visible plan and cannot satisfy the first-write gate.
func (self *harnessAgent) checkDeadlinePlan(next *agentWorkRun) error {
	now := self.harness.clock.Now()
	reading := self.deadlineSnapshot(now)
	if reading.Revision == 0 {
		return nil
	}
	plan, intent := next.deadlinePlan()
	current, _ := self.run.work.deadlinePlan()
	state := &self.deadline
	state.lock.Lock()
	scope, failed := state.scope, state.failed
	state.lock.Unlock()
	cuts := self.permittedCuts(current, plan, now)
	if scope != nil && intent != nil && len(intent.FirstPass) > 0 {
		items := slices.DeleteFunc(slices.Clone(scope.FirstPass), func(id string) bool { return cuts[id] })
		if !slices.Equal(scope.FirstPass, intent.FirstPass) && !slices.Equal(items, intent.FirstPass) {
			return errors.New("keep the agreed first-pass order")
		}
	}
	if scope != nil && (plan == nil || intent != nil && intent.Done != "" && intent.Done != scope.Done) {
		return errors.New("keep the agreed first pass and checks, or ask to change them")
	}
	if plan == nil {
		return nil
	}
	previous := map[string]AgentWorkStep{}
	if current != nil {
		for _, step := range current.Steps {
			previous[step.Id] = step
		}
	}
	for _, step := range plan.Steps {
		old := previous[step.Id]
		if step.State == AgentWorkDoing && old.State != AgentWorkDoing {
			if err := self.canStartStep(step, reading, now); err != nil {
				return err
			}
			if err := self.checkSkeletonFirst(plan, step); err != nil {
				return err
			}
		}
		if scope != nil && old.Skeleton && !step.Skeleton && !old.State.finished() {
			return errors.New("keep the agreed skeleton steps")
		}
		if scope != nil && old.Id != "" && old.Pass != AgentWorkLater &&
			(step.Pass == AgentWorkLater && !cuts[step.Id] || step.State == AgentWorkSkipped || !slices.Equal(step.Makes, old.Makes)) {
			return errors.New("keep the agreed first-pass outputs")
		}
		delete(previous, step.Id)
	}
	if scope != nil {
		for _, step := range previous {
			if step.Pass != AgentWorkLater && failed[step.Id] {
				return errors.New("keep each open first-pass step in the plan: step " + HarnessSanitizeLine(step.Id) + " made a file that doesn't parse")
			}
			if step.Pass != AgentWorkLater && step.State != AgentWorkDone {
				return errors.New("keep each open first-pass step in the plan")
			}
		}
	}
	return nil
}

// Only journaled work can release a first write or propose a time. Keep
// the corrected estimate independent of what the agent called its deadline.
func (self *harnessAgent) acceptDeadlinePlan(now time.Time) {
	plan, intent := self.run.work.deadlinePlan()
	if plan == nil {
		return
	}
	remaining := self.remainingPass()
	graph, err := remaining.Graph()
	if err != nil {
		return
	}
	pathEstimate := self.correctedPath(remaining)
	minutes := harnessDueMinutes(pathEstimate)
	settings := self.deadlineSettings()
	recheckChildren, reranked := false, false
	defer func() {
		if recheckChildren {
			for _, child := range self.boundDescendants(now) {
				// the person's other devices read the child's new time in its status, and one that waits writes none soon
				agentsHarnessTurnHook.noteWork(child)
			}
		}
	}()
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	reading := state.current
	if reading.Revision == 0 {
		return
	}
	if state.scope == nil && harnessDeadlineIntent(plan, intent) {
		state.scope = intent.clone()
		reading.FirstCount = len(intent.FirstPass)
		reading.LaterCount = len(intent.Later)
	}
	if reading.RemainingMinutes != minutes {
		state.reviewNeeded = true
	}
	if state.scope != nil && len(state.cuts) > 0 {
		state.scope = state.scope.clone()
		for _, cut := range state.cuts {
			state.scope.FirstPass = slices.DeleteFunc(state.scope.FirstPass, func(name string) bool { return name == cut.Step })
			// agreed work stays agreed: a cut the plan ranks under later is one of the run's later items (§35.11)
			step := AgentWorkStep{Id: cut.Step, Title: cut.Title}
			if intent != nil && harnessLaterPosition(state.scope.Later, step) == -1 {
				if i := harnessLaterPosition(intent.Later, step); i >= 0 {
					state.scope.Later = append(state.scope.Later, intent.Later[i])
				}
			}
		}
		reading.LaterCount = len(state.scope.Later)
		reading.FirstCount = len(state.scope.FirstPass)
		reading.FirstChecked = min(reading.FirstChecked, reading.FirstCount)
	}
	// The agent ranks what is left again as its time runs out, or as its mentor advises (§35.6). A move of the person's
	// may have landed since the report, so the order is the plan's as it is now.
	if _, latest := self.run.work.deadlinePlan(); state.scope != nil && latest != nil {
		left := state.scope.Later[state.laterTaken:]
		if ranked := harnessRankLater(left, latest.Later); !slices.Equal(ranked, left) {
			state.scope = state.scope.clone()
			state.scope.Later = append(state.scope.Later[:state.laterTaken], ranked...)
			reranked = true
		}
	}
	reading.RemainingMinutes = minutes
	if reading.EstimateMinutes == 0 && intent != nil && (intent.Estimate > 0 || minutes > 0) {
		estimate := pathEstimate
		if estimate <= 0 || intent.Estimate > 0 && graph.Estimate < intent.Estimate {
			estimate = self.correctedDuration(intent.Estimate)
		}
		reading.EstimateMinutes = harnessDueMinutes(estimate)
		if reading.RemainingMinutes == 0 && len(remaining.Steps) > 0 {
			reading.RemainingMinutes = reading.EstimateMinutes
		}
		if reading.Source == HarnessDeadlineDefault && settings.ProposalMultiple > 0 && settings.ProposalCap > 0 {
			window := settings.ProposalCap
			if estimate < window/time.Duration(settings.ProposalMultiple) {
				window = estimate * time.Duration(settings.ProposalMultiple)
			}
			reading.Due = reading.began().Add(window)
			reading.Source = HarnessDeadlineProposal
			recheckChildren = true
		}
	}
	if reranked || reading != state.current {
		self.setDeadlineWithLock(reading, now)
	}
}

// A tool that writes, with calls that only bring something into the agent's own workspace. Those come before the first
// plan, as a read does.
type harnessFetchingTool interface {
	fetches(args []byte) bool
}

// Resolve capability from the original authenticated profile (QD-2024).
// A smaller tool set selected by an agent cannot turn the gate off.
func (self *harnessAgent) needsFirstPlan() bool {
	if self.restrictedProgram || self.localWithoutPlan() || self.weakHarness() && !self.controls.RequirePasses.enabled(false) {
		return false
	}
	_, _, present := self.harness.tools.Tool(AgentToolWorkPlan, self.profile)
	return present
}

// Why nothing may be written yet, nil once the run has its first plan or where it needs none.
func (self *harnessAgent) firstPlanMissing(reading HarnessDeadline) error {
	state := &self.deadline
	state.lock.Lock()
	hasPlan := state.scope != nil
	state.lock.Unlock()
	if reading.Revision == 0 || hasPlan || !self.needsFirstPlan() {
		return nil
	}
	plan, intent := self.run.work.deadlinePlan()
	return harnessFirstPlanRefusal(plan, intent)
}

// Run this after resolving the tool's actual tier and any ur command. Reads
// remain available. Native work_plan itself is the route to the first receipt.
func (self *harnessAgent) deadlineTool(tier string, spec *HarnessToolSpec, tool HarnessTool) error {
	now := self.harness.clock.Now()
	reading := self.deadlineSnapshot(now)
	if reading.Revision == 0 {
		return nil
	}
	if reading.Phase == "stop" {
		return errors.New("the run reached its deadline")
	}
	if tier == HarnessToolTierRead {
		return nil
	}
	if item := self.activeItemClock(now); item.Phase == "stop" && !harnessWorkToolName(spec.Name) {
		return errors.New("the item deadline has passed, report its status and move to the next item")
	}
	if !reading.FirstReady.IsZero() {
		if native, ok := tool.(*harnessWorkTool); ok && native.name == AgentToolWorkPlan {
			return nil
		}
		if tier == HarnessToolTierWrite {
			switch spec.Name {
			case "write", "edit", "apply_patch":
				if self.checkingWorkspace() == self.workspace && !self.laterCheckout() {
					return errors.New("the first pass is checked, take the next later item before editing it")
				}
			}
		}
	}
	if tier != HarnessToolTierWrite {
		return nil
	}
	if native, ok := tool.(*harnessWorkTool); ok && native.name == AgentToolWorkPlan && spec.BuiltIn && spec.Name == AgentToolWorkPlan {
		return nil
	}
	// the end check's follow-up asks for this filing once the prompt is answered, and a follow-up asks for no plan (§33.6)
	files := spec.BuiltIn && spec.Name == HarnessToolThreadFile && self.threadCheck.followUpSent
	// the agent's own account of its work, asked for in the next turn, whatever that turn's prompt is (§20.6)
	reports := spec.BuiltIn && spec.Name == AgentToolSummary
	// a small model on this device looks around with scripts, and one asks by itself at its first change (harness_shell.go)
	script := self.onDevice && spec.BuiltIn && spec.Name == HarnessToolUrBash
	if !files && !reports && !script {
		if err := self.firstPlanMissing(reading); err != nil {
			return err
		}
	}
	if spec.Name == HarnessToolAgentLaunch && reading.Phase == "wrap-up" {
		return errors.New("finish the step in hand before delivery")
	}
	return nil
}
