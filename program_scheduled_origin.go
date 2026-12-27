//go:build !ios_extension && !sidecar_http

// The scheduler alone creates this origin after checking the approved
// program and durably claiming a run. It does not travel on an attach
// request. A child shares its parent's restrictions and monthly tally.
package sidecar

import (
	"context"
	"slices"
	"sync/atomic"
	"time"
)

// The approval's immutable limits. The host may inspect its copy of the
// approval without changing this record or enlarging a child's authority.
type programScheduledRun struct {
	// Bound only by a verified template claim, never by a caller of Start.
	templateScheduler *ProgramScheduler
	threads           programScheduledThreads
	cheapestBy        bool
	runner            *Sidecar
	runnerId          Id
	refresh           func(context.Context) (*ProgramScheduledStart, error)
	life              programScheduledExecution
	review            func(context.Context, *HarnessCall) (*programStandingDecision, error)
	fetchHosts        []string
	gitRepositories   []string
	clock             Clock
	deadline          time.Time
	pauseLimit        time.Duration
	program           Id
	approval          Id
	schedule          Id
	root              Id
	models            map[string]string
	// Whether models also names an evaluation's drafting model, which is no agent of the approval's (§41.19).
	drafts bool
	// The model each agent may move to when its checks keep failing, by agent (§31.9).
	fallbacks     map[string]ProgramStandingFallback
	disclosures   map[string]ProgramStandingAgent
	reviewers     map[string]ProgramStandingReviewer
	reviewGoal    string
	reviewTasks   map[string]string
	reviewWorkers []string
	manifest      ProgramSha256
	version       Id
	tools         []string
	runNanoUsd    uint64
	monthNanoUsd  uint64
	// What a person's yes to an evaluation's one request raised the run's cap to (kind 21), 0 for none.
	raisedNanoUsd atomic.Uint64
}

// Copy the checked terms before invoking the host. An approval by itself
// cannot install a standing origin from a tool, control or attach request.
func (self *ProgramScheduledStart) origin() *programScheduledRun {
	approval := self.Approval
	run := &programScheduledRun{cheapestBy: approval.Schedule.CheapestBy, deadline: self.Deadline, pauseLimit: time.Duration(approval.Schedule.PauseLimitMinutes) * time.Minute,
		runnerId: approval.Schedule.RunnerSidecarId, approval: self.ApprovalId, program: approval.Schedule.ProgramId, schedule: approval.Schedule.ScheduleId, root: self.RunId,
		models: map[string]string{}, disclosures: map[string]ProgramStandingAgent{}, manifest: approval.Schedule.ManifestSha256,
		tools: slices.Clone(approval.Tools), fetchHosts: slices.Clone(approval.Scope.FetchHosts), gitRepositories: slices.Clone(approval.Scope.GitRepositories), runNanoUsd: approval.RunBudget.Amount, monthNanoUsd: approval.MonthBudget.Amount}
	run.reviewers = map[string]ProgramStandingReviewer{}
	run.fallbacks = map[string]ProgramStandingFallback{}
	run.reviewTasks = map[string]string{}
	run.threads.grants = slices.Clone(approval.Scope.FinishThreads)
	if self.Version != nil {
		run.version = self.Version.EntryId
		if program := self.Version.Program; program != nil && program.Id == run.program {
			run.reviewGoal = program.Description
			for _, agent := range program.Agents {
				run.reviewTasks[agent.Spec.Name] = agent.Spec.Instructions
			}
		}
	}
	for _, agent := range approval.Agents {
		run.models[agent.Name] = agent.Model
		run.reviewers[agent.Name] = agent.Reviewer
		if agent.Fallback.Model != "" {
			run.fallbacks[agent.Name] = agent.Fallback
		}
		run.reviewWorkers = append(run.reviewWorkers, agent.Model)
		if agent.Label == string(ComputeLabelNone) {
			run.disclosures[agent.Name] = *agent
		}
	}
	if card := approval.Template; card != nil && card.Drafts != nil && run.models[templateDraftAgent] == "" {
		// the drafting model the same approval names, for the evaluation's own sessions (§41.19)
		run.models[templateDraftAgent], run.drafts = card.Drafts.Model, true
		if card.Drafts.Label == string(ComputeLabelNone) {
			run.disclosures[templateDraftAgent] = ProgramStandingAgent{Name: templateDraftAgent, Model: card.Drafts.Model, Label: card.Drafts.Label,
				DisclosureId: card.Drafts.DisclosureId, DisclosureVersion: card.Drafts.DisclosureVersion}
		}
	}
	return run
}

// The run's cap: the approval's, or what the person raised it to since.
func (self *programScheduledRun) runCap() uint64 {
	return max(self.runNanoUsd, self.raisedNanoUsd.Load())
}

// Takes a raise of the run the person approved. The schedule's month still holds every call.
func (self *programScheduledRun) raiseRun(capNanoUsd uint64) {
	for {
		held := self.raisedNanoUsd.Load()
		if capNanoUsd <= held || self.raisedNanoUsd.CompareAndSwap(held, capNanoUsd) {
			return
		}
	}
}

// The run's internal context survives the handoff from a terminal callback
// to the Harness worker. Ordinary non-scheduled callers retain their context.
func (self *programScheduledRun) bind(ctx context.Context) context.Context {
	if self == nil {
		return ctx
	}
	return context.WithValue(ctx, approvalScheduleContextKey{}, self)
}

// Whether the run has a model for each of agents, an approval's, and for nothing else but the evaluation's drafts.
func (self *programScheduledRun) namesAgents(agents []*ProgramStandingAgent) bool {
	count := len(self.models)
	if self.drafts {
		count--
	}
	return 0 < count && count == len(agents)
}

// Whether the approval names model for the agent: its own, or the fallback it moves to.
func (self *programScheduledRun) covers(name string, model string) bool {
	return model != "" && (self.models[name] == model || self.fallbacks[name].Model == model)
}

// The selected model is bound inside the checked launch path. It is
// never inferred from a provider's requested disclosure id.
type programScheduledModelKey struct{}

// Carry the single agent's selected model into its preflight and worker.
func (self *programScheduledRun) modelContext(ctx context.Context, model string) context.Context {
	if self == nil {
		return ctx
	}
	ctx = context.WithValue(self.bind(ctx), programScheduledReviewKey{}, programScheduledReview{})
	return context.WithValue(ctx, programScheduledModelKey{}, model)
}

// Preflight has the selected model but may precede agent registration.
// A shared model must have identical signed terms for every agent that
// selects it. No agent can supply another's missing acknowledgment.
func (self *programScheduledRun) modelDisclosure(model string) (ProgramStandingAgent, bool) {
	var result ProgramStandingAgent
	found := false
	for name, selected := range self.models {
		approved, ok := self.disclosures[name]
		if fallback := self.fallbacks[name]; selected != model {
			if fallback.Model != model {
				continue
			}
			approved, ok = ProgramStandingAgent{Name: name, Model: model, Label: fallback.Label,
				DisclosureId: fallback.DisclosureId, DisclosureVersion: fallback.DisclosureVersion}, true
		}
		if !ok || approved.Name != name || approved.Model != model || approved.Label != string(ComputeLabelNone) ||
			found && (result.DisclosureId != approved.DisclosureId || result.DisclosureVersion != approved.DisclosureVersion) {
			return ProgramStandingAgent{}, false
		}
		result, found = approved, true
	}
	return result, found
}

// A signed acknowledgment covers only the exact disclosure id and
// version of the selected model. There is no unattended grace or prompt.
func (self *programScheduledRun) disclosure(ctx context.Context, current *ComputeDisclosure) (*ComputeDisclosureVerdict, bool) {
	switch current.Id.Family {
	case ComputeDisclosureFamilyInference, ComputeDisclosureFamilyHarness, ComputeDisclosureFamilyPlan, ComputeDisclosureFamilyKey:
	default:
		return nil, false
	}
	if !current.Asks {
		return nil, false
	}
	model, _ := ctx.Value(programScheduledModelKey{}).(string)
	selected, ok := self.modelDisclosure(model)
	if role := scheduledReviewOf(ctx); role.owner != nil {
		selected, ok = role.disclosed(self, model)
	}
	result := &ComputeDisclosureVerdict{Id: current.Id.String(), Version: current.Version(), Scope: ComputeDisclosureScopePerson, Asks: true}
	if ok && model != "" && selected.DisclosureId == result.Id && selected.DisclosureVersion == result.Version && result.Version > 0 {
		result.Acknowledged = selected.DisclosureVersion
		result.Covered = true
	}
	return result, true
}

// Only a checked context on the entry agent, or an actual scheduled parent,
// can mark a run. A continuation does not carry the earlier approval.
func (self *harnessAgentStart) scheduled(ctx context.Context, spec *HarnessAgentSpec) (*programScheduledRun, error) {
	origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if self.parent != nil {
		if self.parent.run == nil {
			return nil, ErrProgramScheduleRefused
		}
		inherited := self.parent.run.schedule
		if origin != nil && origin != inherited {
			return nil, ErrProgramScheduleRefused
		}
		origin = inherited
	}
	if origin == nil {
		return nil, nil
	}
	if self.continuation != nil || spec.Program == nil || *spec.Program != origin.program || origin.models[spec.Name] != spec.Model {
		return nil, ErrProgramScheduleRefused
	}
	self.review = harnessReviewStart{program: true, goal: origin.reviewGoal, schedule: origin.reviewTasks[spec.Name],
		workers: slices.Clone(origin.reviewWorkers), standing: origin.reviewAppointment(spec.Name, spec.Model)}
	return origin, nil
}

// A manifest can narrow a standing approval, never expand it. An empty
// approval or empty intersection must not select a profile's default tools.
func (self *programScheduledRun) ceiling(tools []string) []string {
	if self == nil {
		return slices.Clone(tools)
	}
	if len(tools) == 0 {
		return slices.Clone(self.tools)
	}
	return slices.DeleteFunc(slices.Clone(tools), func(tool string) bool { return !slices.Contains(self.tools, tool) })
}

// Build the model's declarations. For an explicitly empty scheduled
// selection retain the prompt budget check without loading any tools.
func (self *programScheduledRun) toolSet(settings *HarnessSettings, registry *HarnessToolRegistry, strength HarnessStrength, typed bool, profile HarnessProfile, tools []string, skill string, budget int64) (*harnessToolSet, error) {
	if self != nil && len(tools) == 0 {
		empty := &harnessToolSet{}
		if empty.tokens(settings, harnessStrengthSkillText(strength, skill)) > budget {
			return nil, ErrHarnessToolBudget
		}
		return empty, nil
	}
	return newHarnessStrengthToolSet(settings, registry, strength, typed, profile, tools, skill, budget)
}

// Charge the root and every child to the same run and the same schedule's
// UTC month. A tighter existing agent cap still wins. The ledger holds the
// entire set in one operation before the provider is admitted.
func (self *programScheduledRun) budgets(chain []*ComputeBudget) []*ComputeBudget {
	if self == nil {
		return chain
	}
	found := false
	for _, budget := range chain {
		if budget.Name == ComputeBudgetNameRun && budget.SubjectId == self.root && budget.Period == ComputeBudgetPeriodRun {
			budget.CapNanoUsd = min(budget.CapNanoUsd, self.runCap())
			found = true
		}
	}
	if !found {
		chain = append(chain, &ComputeBudget{Name: ComputeBudgetNameRun, SubjectId: self.root, Period: ComputeBudgetPeriodRun, CapNanoUsd: self.runCap(), DeviceCounts: true})
	}
	return append(chain, &ComputeBudget{Name: "schedule", SubjectId: self.schedule, Period: ComputeBudgetPeriodMonth, CapNanoUsd: self.monthNanoUsd, DeviceCounts: true})
}
