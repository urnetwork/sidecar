//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"strings"
	"sync"
)

// Step reviews are opt-in. Each turn loop owns and joins its reviewers. A late
// finding cannot enter the next prompt or impersonate an instruction from the person.
type harnessStepReviews struct {
	started  int
	goal     uint64
	steps    map[string]bool
	findings chan string
	active   sync.WaitGroup
	cancel   context.CancelFunc
	ctx      context.Context
}

// Prepare a review scope with room for at most the consult cap, including delivery.
func newHarnessStepReviews(ctx context.Context, limit int) *harnessStepReviews {
	ctx, cancel := context.WithCancel(ctx)
	return &harnessStepReviews{ctx: ctx, cancel: cancel, findings: make(chan string, max(0, limit))}
}

// Quiesce outstanding reviews before a pause or prompt change. A reviewed
// turn never blocks on them while another step can proceed.
func (self *harnessStepReviews) close() {
	self.cancel()
	self.active.Wait()
}

// Only newly completed work qualifies. Unchanged reports and reordering
// never spend a second consult, and reopening a step makes it eligible again.
func (self *harnessStepReviews) completed(snapshot *agentWorkSnapshot) []agentWorkStepView {
	if snapshot == nil {
		return nil
	}
	if self.goal != snapshot.GoalRevision || self.steps == nil {
		self.steps = map[string]bool{}
		self.goal = snapshot.GoalRevision
	}
	var completed []agentWorkStepView
	for _, step := range snapshot.Steps {
		if step.State != AgentWorkDone {
			delete(self.steps, step.Id)
		} else if !self.steps[step.Id] {
			self.steps[step.Id] = true
			completed = append(completed, step)
		}
	}
	return completed
}

// Schedule a consult beside the worker, leaving one slot for delivery.
// Only this turn loop queues questions and consumes the replies.
func (self *harnessStepReviews) consult(agent *harnessAgent, question string) {
	if agent.pairedMentor() == "" || self.started+1 >= cap(self.findings) {
		return
	}
	self.started++
	point := agent.turnPoint()
	self.active.Go(func() {
		advice, err := agent.mentorAdviceAt(self.ctx, question, false, point)
		if err != nil || strings.Contains(advice, "\nPASS\n") {
			return
		}
		select {
		case self.findings <- advice:
			if arrived := agent.harness.mentorFinding; arrived != nil {
				arrived(agent.id, advice)
			}
		case <-self.ctx.Done():
		}
	})
}

// Automatic step reviews are enabled only for measured workers. Failed
// checks and loops can ask for help even when step reviews are disabled.
func (self *harnessStepReviews) observe(agent *harnessAgent) {
	if agent.pairedMentor() == "" || !agent.controls.StepReviews.enabled(false) {
		return
	}
	update := agent.run.workUpdate(agent.harness.clock.Now(), agent.harness.workSettings())
	if update == nil {
		return
	}
	for _, step := range self.completed(update.Work) {
		question := "Review this completed step against the goal. Say PASS or give a concrete finding.\n" + HarnessUntrustedText("goal", update.Work.Goal) + "\n" + HarnessUntrustedText("step", step.Title+"\n"+step.Note)
		self.consult(agent, question)
	}
}

// Deliver ready findings as native advice without waiting on a still running reviewer.
func (self *harnessStepReviews) deliver(ctx context.Context, agent *harnessAgent, messages *[]*HarnessPiMessage) (bool, error) {
	changed := false
	for {
		select {
		case text := <-self.findings:
			if err := agent.steerAmplifier(ctx, nil, text, messages); err != nil {
				return false, err
			}
			changed = true
		default:
			return changed, nil
		}
	}
}
