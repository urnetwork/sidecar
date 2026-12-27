//go:build !ios_extension && !sidecar_http

// Plan first (§33.11) is an execution boundary. Only a person answering
// the harness's select request can end it. A model, a tool and a quoted
// message saying Go cannot change the boundary.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// The prompt remains read-only until its plan is accepted.
const HarnessStopPlanPending = "plan_pending"

// Every path, including the weak harness's command dispatcher, checks the
// effective tier before approvals and execution.
var errHarnessPlanning = errors.New("planning is read-only. Report the plan with work_plan and wait for Go")

// What a prompt ends with where the wait for Go can't be kept.
var errHarnessPlanUnrecorded = errors.New("this device could not record that the plan waits for your Go, so the run stopped")

// Set by the owner of the turn and observed by the turn's tool batch.
type harnessPlanning struct {
	required bool
	revision uint64
	reminded bool
}

// The last accepted plan as a compact card. Intent and titles are model
// output. The select choices are separate native fields.
func (self *harnessAgent) currentPlan() (uint64, string) {
	settings := self.harness.workSettings()
	work := &self.run.work
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	current := work.current
	if current == nil {
		return work.revision, ""
	}
	var card strings.Builder
	fmt.Fprintln(&card, current.goal)
	if intent := current.intent; intent != nil {
		fmt.Fprintf(&card, "Request\n%s\nDone when\n%s\n", intent.Ask, intent.Done)
		for _, ask := range intent.Asks {
			if ask.Answered == "" {
				fmt.Fprintf(&card, "Open request · %s\n", ask.Text)
			} else {
				fmt.Fprintf(&card, "Claimed answer · %s · %s\n", ask.Text, ask.Answered)
			}
		}
		for _, first := range intent.FirstPass {
			fmt.Fprintf(&card, "First pass · %s\n", first)
		}
		for _, later := range intent.Later {
			fmt.Fprintf(&card, "Later · %s · %s · %s\n", later.Kind, later.Text, later.Why)
		}
		for _, also := range intent.Also {
			fmt.Fprintf(&card, "%s · %s\n", also.Kind, also.Text)
		}
		for _, item := range intent.Unclear {
			fmt.Fprintf(&card, "%s · %s%s\n", item.Text, item.Default, item.Question)
		}
	}

	view := current.snapshotWithLock(work.revision, work.observedAt, settings.FinishedStepWindow, 0)
	if graph := view.Graph; graph != nil {
		for i, lane := range graph.Lanes {
			fmt.Fprintf(&card, "Lane %d · %s\n", i+1, strings.Join(lane, " · "))
		}
		if len(graph.CriticalPath) > 0 {
			fmt.Fprintf(&card, "Critical path · %s", strings.Join(graph.CriticalPath, " → "))
			if graph.Estimate > 0 {
				fmt.Fprintf(&card, " · %d min", graph.Estimate)
			}
			card.WriteByte('\n')
		}
		if len(graph.Ready) > 0 {
			fmt.Fprintf(&card, "Ready · %s\n", strings.Join(graph.Ready, ", "))
		}
	}
	for _, step := range view.Steps {
		fmt.Fprintf(&card, "%s · %s · pass %s", step.Id, step.Title, step.Pass.String())
		if step.Estimate > 0 {
			fmt.Fprintf(&card, " · %d min", step.Estimate)
		}
		if step.Skeleton {
			card.WriteString(" · minimum path")
		}
		if step.Agent {
			card.WriteString(" · child agent")
		}
		if len(step.After) > 0 {
			fmt.Fprintf(&card, " · after %s", strings.Join(step.After, ", "))
		}
		if len(step.Makes) > 0 {
			fmt.Fprintf(&card, " · makes %s", strings.Join(step.Makes, ", "))
		}
		if view.Graph != nil && view.Graph.BlockedBy[step.Id] != "" {
			fmt.Fprintf(&card, " · waiting for %s", view.Graph.BlockedBy[step.Id])
		}
		card.WriteByte('\n')
	}
	for _, row := range current.steps {
		if row.cut != nil {
			card.WriteString(row.cut.Line() + "\n")
		}
	}
	return work.revision, HarnessSanitize(card.String())
}

// Publish plan transitions to the workers that can remake parked calls.
func (self *harnessAgent) setPlanning(plan harnessPlanning) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.planning = plan
}

// The run writes nothing from here on, until its person's Go to a later plan
// than revision. The open run's record says so first, since a restart lifts no
// wait: where it can't, the prompt ends, as a run that went on would write
// without Go once the daemon restarted.
func (self *harnessAgent) startPlanning(revision uint64) error {
	if err := self.harness.openRunPlanningUpdate(self, &harnessOpenPlanning{Revision: revision}); err != nil {
		return fmt.Errorf("%w: %w", errHarnessPlanUnrecorded, err)
	}
	self.setPlanning(harnessPlanning{required: true, revision: revision})
	return nil
}

// The run waits for no Go. Where its record can't say so, a restart asks for
// Go once more.
func (self *harnessAgent) endPlanning() {
	if err := self.harness.openRunPlanningUpdate(self, nil); err != nil {
		self.harness.log.Warningf("[harness]the end of a plan's wait for Go was not recorded: %v", err)
	}
	self.setPlanning(harnessPlanning{})
}

// A start or revision stays read-only across all calls in the same batch.
func (self *harnessAgent) beginPlan(ctx context.Context, messages *[]*HarnessPiMessage) error {
	revision, _ := self.currentPlan()
	if err := self.startPlanning(revision); err != nil {
		return err
	}
	return self.steerAmplifier(ctx, nil, "Plan first. Read what you need and report work_plan with the intent and steps. Wait for Go before writing.", messages)
}

// A plan's card while the person has it. The run's deadline ends the wait
// with nothing written (K-96).
type harnessPlanCard struct {
	revision uint64
	answered chan harnessPlanAnswer
	close    func()
}

// What came of a card: a choice, or why there is none.
type harnessPlanAnswer struct {
	choice *HarnessUiResponse
	err    error
}

// Shows the plan's card. The answer waits on its own, so the run may read on.
func (self *harnessAgent) showPlan(ctx context.Context, revision uint64, card string) *harnessPlanCard {
	askCtx, cancel := context.WithCancel(ctx)
	limit := self.watchLater(cancel)
	shown := &harnessPlanCard{revision: revision, answered: make(chan harnessPlanAnswer, 1), close: func() {
		limit.close()
		cancel()
	}}
	request := &HarnessUiRequest{waitRow: "K-96", waitHolds: HarnessWaitHoldsRun, Method: HarnessUiSelect, Title: "Review the plan\n" + card, Options: []string{HarnessPlanGo, HarnessPlanSteer, HarnessPlanStop},
		Purpose: HarnessUiPurposePlanReview, Facts: &HarnessUiFacts{PlanRevision: revision}}
	go func() {
		choice, err := self.harness.ui.Ask(askCtx, self.run.Id(), self.id, request)
		shown.answered <- harnessPlanAnswer{choice: choice, err: err}
	}()
	return shown
}

// Withdraws the card on show, where there is one.
func (self *harnessAgent) closePlanCard() {
	if self.planCard != nil {
		self.planCard.close()
		self.planCard = nil
	}
}

// Whether the first pass's reads go on while the card waits: a run whose
// person or program set its deadline has no time to spend on the wait (§33.11).
func (self *harnessAgent) readsBeforeGo() bool {
	reading := self.deadlineSnapshot(self.harness.clock.Now())
	return !reading.Due.IsZero() && (reading.Source == HarnessDeadlinePerson || reading.Source == HarnessDeadlineProgram)
}

// Whether the next request asks the agent to cut this plan, which its card waits for.
func (self *harnessAgent) refitDue() bool {
	state := &self.deadline
	state.lock.Lock()
	due := state.reviewNeeded
	state.lock.Unlock()
	return due && !self.weakHarness() && self.controls.DeadlineReminders.enabled(true) && !self.deadlineFit(self.harness.clock.Now()).Fits
}

// Review only a newly accepted work_plan. An absent person, a declined
// card or a disconnected terminal stops before anything can be written.
func (self *harnessAgent) reviewPlan(ctx context.Context, final bool, messages *[]*HarnessPiMessage) *harnessRunEnd {
	stop := &harnessRunEnd{stopReason: HarnessStopPlanPending, errorMessage: "Waiting for the person to approve a plan."}
	revision, card := self.currentPlan()
	if self.planCard != nil && self.planCard.revision != revision {
		self.closePlanCard()
	}
	if self.planCard == nil && (revision <= self.planning.revision || card == "") {
		if !final {
			return nil
		}
		if self.planning.reminded {
			return stop
		}
		self.planning.reminded = true
		if err := self.steerAmplifier(ctx, nil, errHarnessPlanning.Error(), messages); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
		return nil
	}
	first := self.planCard == nil
	if first && !final && self.refitDue() {
		return nil
	}
	if first {
		self.planCard = self.showPlan(ctx, revision, card)
	}
	var answer harnessPlanAnswer
	if !final && self.readsBeforeGo() {
		select {
		case answer = <-self.planCard.answered:
		default:
			if !first {
				return nil
			}
			if err := self.steerAmplifier(ctx, nil, "The plan waits for your person's Go. Go on with the first pass's reads meanwhile. Write nothing before Go.", messages); err != nil {
				return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
			}
			return nil
		}
	} else {
		answer = <-self.planCard.answered
	}
	self.closePlanCard()
	if ctx.Err() != nil {
		// Stop withdrew the review: the run ends as one the person stopped, not as a plan left waiting
		return self.aborted()
	}
	choice := answer.choice
	if answer.err != nil || choice == nil || choice.Cancelled || choice.Value == nil {
		return stop
	}
	switch *choice.Value {
	case HarnessPlanGo:
		// A late answer authorizes exactly the revision displayed. A replacement
		// or a cleared plan remains read-only until it has its own review.
		if latest, _ := self.currentPlan(); latest != revision {
			return &harnessRunEnd{stopReason: HarnessStopPlanPending, errorMessage: "The plan changed while waiting for approval. Review the new plan before continuing."}
		}
		if err := self.steerAmplifier(ctx, nil, "The person selected Go. Follow the approved plan. All ordinary permissions and approval checks still apply.", messages); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
		self.endPlanning()
		self.approveProgramWork()
		if err := self.startReadySteps(ctx); err != nil {
			if ctx.Err() != nil {
				return self.aborted()
			}
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
	case HarnessPlanSteer:
		answer, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{Method: HarnessUiInput, Title: "How should the plan change?", Purpose: HarnessUiPurposePlanSteer})
		if ctx.Err() != nil {
			return self.aborted()
		}
		if err != nil || answer == nil || answer.Cancelled || answer.Value == nil || strings.TrimSpace(*answer.Value) == "" {
			return stop
		}
		item := &harnessQueued{text: *answer.Value, origin: HarnessPersonOrigin()}
		if err := self.deliver(ctx, []*harnessQueued{item}, messages, false); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
		if err := self.beginPlan(ctx, messages); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
	default:
		return stop
	}
	return nil
}
