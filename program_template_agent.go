//go:build !ios_extension && !sidecar_http

// The agent of a template's run (DESIGN-COMPUTE §41.8's fix, §41.9). It is one agent of the run's own Harness, in the
// enclave profile, in the run's checkout inside the agents' container, for all of the run's attempts.
//
//	told      the instructions the bench's measured cell allows, else the goal alone, with the run's checks and limits
//	          filled in; the situation note carries the program's goal, its reasons and its done (§33.8)
//	limits    the approval's budget, deadline and the turns the runner's meter has left, which the meter's line shows
//	          after each turn (§7.4)
//	failures  what the checks found and each failed or refused attempt come back whole, as untrusted text
//	tools     those the template names and the approval holds: `bash` and the file tools, `git` through bash. It gets no
//	          credential, no push and no pull request; the Harness delivers (§41.12)
//	done      it never decides that: the Harness's own check of a finished answer is off, since the runner reads every
//	          check on the finished work (§41.10)
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// What the runner takes from an attempt besides its tree: the agent's last words, and the pushes and merges it was
// refused so far, in the Harness's own (§41.12). Neither decides anything.
type ProgramTemplateFixReply struct {
	Text    string
	Refused []string
}

// The facts of a template's program its agent's Harness holds.
type harnessTemplateTask struct {
	program string
	goal    string
	why     string
	done    string
	// The turns the runner's meter has left for this attempt.
	turns atomic.Int64
	// An evaluation's agent (program_template_eval_agent.go), and the room its commands run in, nil for one without a tool.
	measured bool
	room     *programTemplateRoom

	stateLock sync.Mutex
	// The pushes and merges it tried, as it was refused them (program_template_outward.go).
	refused []string
	// The commands it started since its last attempt ended.
	started []EnclaveContainerProcess
}

// Keeps a command of a template's agent, or of one under it, until the attempt's end. A measured agent's needs no
// keeping: its room ends with each command.
func (self *HarnessCall) keepForAttempt(process EnclaveContainerProcess) {
	if self == nil {
		return
	}
	for agent := self.agent; agent != nil; agent = agent.parent {
		if task := agent.template; task != nil && !task.measured {
			task.stateLock.Lock()
			defer task.stateLock.Unlock()
			task.started = append(task.started, process)
			return
		}
	}
}

// Ends whatever the agent's commands left running: a program that forked away outlives its command in the container.
func (self *harnessTemplateTask) endCommands() error {
	self.stateLock.Lock()
	started := self.started
	self.started = nil
	self.stateLock.Unlock()
	var errs []error
	for _, process := range started {
		errs = append(errs, process.Kill())
	}
	return errors.Join(errs...)
}

// Whether an evaluation reads the agent's end, and nothing of the run's own judges it.
func (self *harnessTemplateTask) isMeasured() bool {
	return self != nil && self.measured
}

// See the file header. One caller at a time.
type programTemplateAgent struct {
	harness *Harness
	origin  *programScheduledRun
	start   *ProgramScheduledStart
	checks  []ProgramTemplateCheck
	folder  string
	task    *harnessTemplateTask
	agent   *harnessAgent
}

// An attempt that ended without finished work, in the words the run's result says after the program's name.
type templateRunStop struct {
	text string
	err  error
}

// The words alone.
func (self *templateRunStop) Error() string {
	return self.text
}

// The refusal under them.
func (self *templateRunStop) Unwrap() error {
	return self.err
}

// Prepares the agent of the run ctx opens, which only a template's checked launch carries. folder is the checkout, as
// the agents' container names it. Nothing starts before the first attempt.
func newProgramTemplateAgent(ctx context.Context, harness *Harness, folder string) (*programTemplateAgent, error) {
	access, _ := ctx.Value(programTemplateRunKey{}).(*programTemplateRunAccess)
	origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if harness == nil || harness.container == nil || access == nil || access.start == nil || access.preview == nil || origin == nil ||
		origin.templateScheduler == nil || origin.root == (Id{}) || origin.root != access.start.RunId || !path.IsAbs(folder) || path.Clean(folder) != folder {
		return nil, ErrProgramStandingNotCovered
	}
	version := access.start.Version
	if version == nil || version.Program == nil || version.Program.Template == nil || version.Program.Id != origin.program || version.EntryId != origin.version {
		return nil, ErrProgramStandingNotCovered
	}
	template := version.Program.Template
	return &programTemplateAgent{harness: harness, origin: origin, start: access.start, checks: slices.Clone(access.preview.Checks), folder: folder,
		task: &harnessTemplateTask{program: version.Program.Name, goal: template.Goal, why: template.Why, done: template.Done}}, nil
}

// Works one attempt in the checkout and returns once the agent replied without a tool call and nothing of its own runs
// any more, its words in request.Reply. The tree is the caller's to read: an error leaves work nothing may take.
func (self *programTemplateAgent) attempt(ctx context.Context, request *ProgramTemplateFixRequest) error {
	if self == nil || request == nil || request.Turns <= 0 || request.Failure == "" {
		return ErrProgramStandingNotCovered
	}
	if origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun); origin != self.origin {
		return ErrProgramStandingNotCovered
	}
	self.task.turns.Store(int64(request.Turns))
	if request.Reply != nil {
		// an attempt that ends in an error tried what it tried
		defer func() { request.Reply.Refused = self.task.refusals() }()
	}
	if self.agent == nil {
		if err := self.open(ctx, request); err != nil {
			return err
		}
	}
	origin := &HarnessOrigin{Kind: HarnessOriginSchedule, schedule: self.origin}
	idle, err := self.agent.promptWithIdle(ctx, origin, templateAttemptPrompt(request), nil)
	if err != nil {
		return err
	}
	select {
	case <-idle:
	case <-ctx.Done():
		self.agent.Abort()
		return context.Cause(ctx)
	}
	if err := self.rest(ctx); err != nil {
		return err
	}
	message, reason := self.settled()
	if err := errors.Join(context.Cause(ctx), self.task.endCommands()); err != nil {
		return err
	}
	if request.Reply != nil {
		request.Reply.Text = message
	}
	if err := templateAgentStop(self.agent, reason); err != nil {
		return err
	}
	if ids, _ := self.agent.refusedSteps(); len(ids) != 0 {
		// the checks would read a tree without the file and could pass it
		return &templateOpenWork{open: harnessOpenSteps(ids) + " open", reason: strings.Join(self.agent.refusedFailures(), "\n")}
	}
	return nil
}

// Waits for what a turn left behind: a command that went on as a job wakes the agent for another turn, whose words are
// the attempt's last. A turn that didn't end by itself ends the attempt as it is.
func (self *programTemplateAgent) rest(ctx context.Context) error {
	ended := make(chan struct{}, 1)
	self.agent.followWork(func() {
		select {
		case ended <- struct{}{}:
		default:
		}
	})
	defer self.agent.followWork(nil)
	for {
		if _, reason := self.settled(); reason != HarnessStopEnded || self.agent.treeAtRest() {
			return nil
		}
		select {
		case <-ended:
		case <-ctx.Done():
			self.agent.Abort()
			return context.Cause(ctx)
		}
	}
}

// Starts the run's agent in its checkout, under the approval's model, tools and budget.
func (self *programTemplateAgent) open(ctx context.Context, request *ProgramTemplateFixRequest) error {
	program := self.start.Version.Program
	entry := slices.IndexFunc(program.Agents, func(agent ProgramAgent) bool { return agent.Spec.Name == program.Entry })
	if entry < 0 {
		return ErrProgramInvalid
	}
	spec := program.Agents[entry].Spec
	spec.Tools = slices.Clone(spec.Tools)
	if len(spec.Tools) == 0 || len(self.origin.ceiling(spec.Tools)) == 0 {
		return ErrProgramStandingNotCovered
	}
	// the run's own cap, which its ledger holds each call to and the meter's line shows
	budget := HarnessBudget{Id: NewId()}
	if spec.Budget != nil {
		budget = *spec.Budget
	}
	if budget.RunNanoUsd == 0 || self.origin.runNanoUsd < budget.RunNanoUsd {
		budget.RunNanoUsd = self.origin.runNanoUsd
	}
	spec.Budget = &budget
	programId := program.Id
	spec.Program, spec.Profile = &programId, HarnessProfileEnclave
	spec.SingleAttempt = true
	spec.Deadline = request.Deadline
	spec.Instructions = templateAgentInstructions(request, self.checks, self.harness.clock.Now())
	if err := self.harness.programAgentCheck(ctx, &spec); err != nil {
		return err
	}
	if err := self.origin.checkWindow(ctx); err != nil {
		return err
	}
	// the checkout is the repository's, so the run reads untrusted text before its first word (§7.8)
	agent, err := self.harness.startAgent(ctx, &spec, &harnessAgentStart{programVersion: self.start.Version.EntryId, programPlans: programPlanModels(program),
		restrictedProgram: true, taintReasons: []RunTaintReason{harnessContainerTaint}, template: self.task})
	if err != nil {
		return err
	}
	agent.enterFolder(self.folder)
	self.agent = agent
	return nil
}

// The agent's last words and why its last prompt ended.
func (self *programTemplateAgent) settled() (string, string) {
	agent := self.agent
	agent.stateLock.Lock()
	defer agent.stateLock.Unlock()
	reason := templateStopReasonWithLock(agent)
	if agent.lastMessage == nil {
		return "", reason
	}
	return agent.lastMessage.Text(), reason
}

// Why an agent's last prompt ended, a call refused by a run's or a month's budget named apart from any other failure.
// The caller holds the agent's lock.
func templateStopReasonWithLock(agent *harnessAgent) string {
	if failure := agent.lastFailure; agent.lastStopReason == HarnessStopError && failure != nil &&
		failure.Code == InferErrorInsufficientQuota && failure.Reason == InferQuotaReasonBudget {
		return string(InferErrorInsufficientQuota)
	}
	return agent.lastStopReason
}

// What the run's budget has left and the turns the agent took, for the runner's meter: the budget is the device's own
// ledger's, which every call of the agent held its worst case in before it went out. False where no ledger reads.
func (self *programTemplateAgent) spent() (uint64, int, bool) {
	if self == nil || self.agent == nil {
		return 0, 0, false
	}
	agent := self.agent
	room, ok := agent.observedRunBudgetRoom()
	room += self.reviewHeld()
	agent.stateLock.Lock()
	defer agent.stateLock.Unlock()
	return room, int(agent.meter.turns), ok
}

// Ends the agent with its run.
func (self *programTemplateAgent) close() {
	if self != nil && self.agent != nil {
		self.agent.Close()
		if !self.agent.Running() {
			// what the run's review didn't use (§49.12)
			self.agent.closeDeliveryReview()
		}
		if err := self.task.endCommands(); err != nil {
			self.harness.log.Warningf("[harness]a command of a template's agent did not end: %v", err)
		}
	}
}

// What broke under a stop's words, for the device's own log; err itself where it is no stop.
func templateStopCause(err error) error {
	var stop *templateRunStop
	if errors.As(err, &stop) && stop.err != nil {
		return stop.err
	}
	return err
}

// The words of a prompt that ended before its work was finished; nil for one that ended by itself.
func templateAgentStop(agent *harnessAgent, reason string) error {
	switch reason {
	case HarnessStopEnded:
		return nil
	case HarnessStopMaxTurns:
		return &templateRunStop{text: "stopped at its turn limit; nothing was pushed", err: ErrProgramScheduledStopped}
	case string(InferErrorInsufficientQuota), HarnessStopCost:
		return &templateRunStop{text: "stopped at its budget; nothing was pushed", err: ErrProgramScheduledStopped}
	case HarnessStopCheckFailed:
		// the runner reads the checks, so only the review ends a prompt with this: before its first call, with no room for
		// the reviewer's hold or no model to give it (§49.12)
		return &templateRunStop{text: "its independent review can't run; nothing was pushed", err: ErrProgramScheduledStopped}
	case HarnessStopLoop, HarnessStopNoProgress:
		return &templateRunStop{text: "stopped without progress; nothing was pushed", err: ErrProgramScheduledStopped}
	}
	agent.stateLock.Lock()
	defer agent.stateLock.Unlock()
	// the person reads the text alone; what broke is for the device's own log
	text, cause := "its agent stopped before it finished; nothing was pushed", agent.lastError
	if reason == HarnessStopAborted && cause == harnessStopUnclaimed {
		text = "its agent stopped before it finished, because " + cause + "; nothing was pushed"
	} else if reason == HarnessStopAborted && cause == "" {
		text, cause = "its agent was stopped before it finished; nothing was pushed", "it was told to stop"
	}
	return &templateRunStop{text: text, err: fmt.Errorf("%w: %s, %s", ErrProgramScheduledStopped, reason, cause)}
}

// The template's instructions with the run's checks and its limits (§41.9). A cell the bench hasn't measured gives the
// goal alone, and the limits are the Harness's own words in either case.
func templateAgentInstructions(request *ProgramTemplateFixRequest, checks []ProgramTemplateCheck, now time.Time) string {
	parts := []string{strings.TrimSpace(request.Instructions)}
	if request.Instructions != request.Goal {
		commands := []string{}
		for _, check := range checks {
			if check.step() {
				// the Harness fills these in and runs them itself
				commands = append(commands, "- "+check.Tool+": run for you")
				continue
			}
			steps := []string{}
			for _, command := range append(slices.Clone(check.Setup), check.Command) {
				steps = append(steps, strings.Join(command, " "))
			}
			commands = append(commands, "- "+check.Tool+": "+strings.Join(steps, " && "))
		}
		if len(commands) != 0 {
			parts = append(parts, "Checks, with the command that runs each:\n"+strings.Join(commands, "\n"))
		}
	}
	limits := fmt.Sprintf("Limits: $%.2f and %d turns", float64(request.RemainingNanoUsd)/1e9, request.Turns)
	if left := request.Deadline.Sub(now); !request.Deadline.IsZero() && left > 0 {
		limits = fmt.Sprintf("Limits: %d minutes, $%.2f and %d turns", int(left/time.Minute), float64(request.RemainingNanoUsd)/1e9, request.Turns)
	}
	return strings.Join(append(parts, limits+". They are yours to use. If the task or the environment is broken, say what is broken and stop."), "\n\n")
}

// One attempt's prompt: the Harness's own words around the checks' exact output, or the refusal, as untrusted text.
func templateAttemptPrompt(request *ProgramTemplateFixRequest) string {
	lead, source := "The checks found these in the repository. Fix them in the current folder.", "the checks"
	if len(request.Tools) != 0 {
		lead += " What these tools fix by themselves is fixed there already, so a line may have moved: " + strings.Join(request.Tools, ", ") + "."
	}
	if request.Attempt > 1 {
		lead = "Your change didn't pass. Go on from it in the current folder."
	}
	if request.Reviewer != "" {
		lead, source = "The checks pass on your change, and the independent reviewer found issues in it. Recheck the task, and go on from your change in the current folder.", "reviewer "+request.Reviewer
		if request.Attempt == 1 && len(request.Tools) != 0 {
			// what the tools fixed by themselves was reviewed before any agent was asked
			lead = "The checks pass on what these tools fixed by themselves in the current folder, and the independent reviewer found issues in it. Recheck the task, and go on from there: " + strings.Join(request.Tools, ", ") + "."
		}
	}
	return lead + "\n" + HarnessUntrustedText(source, request.Failure) +
		"\nTo leave a finding that is wrong or needs a person's decision, change nothing for it and give it a line of your reply: " +
		"its rule, its file and line, a colon, and why. For example, SA4006 api/user.go:42: the value is read by reflection."
}

// Whether an error is the end of the agent's own work, with the words for it.
func templateStopWords(err error) string {
	var stop *templateRunStop
	switch {
	case errors.As(err, &stop):
		return stop.text
	case errors.Is(err, ErrProgramTemplateNotInstalled):
		return "it isn't installed, because its first run ended without its branch; install it again"
	}
	return ""
}
