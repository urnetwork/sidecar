//go:build !ios_extension && !sidecar_http

// A plan's limit stops only the mentor that runs on it (§40.7, §30.9): the consult it refused is not one of the run's, the
// reset time reaches every view, and a person who watches the run picks what the mentor does, beside a worker that goes
// on. Waiting needs nothing more, since a login clears its own limit at its reset. A local or a paid model the person picks
// stands in as this run's mentor alone.
package sidecar

import (
	"context"
	"errors"
)

// The question's options for a mentor, beside PlanLimitWait.
const (
	PlanLimitLocalMentor = "use a local mentor"
	PlanLimitPaidMentor  = "choose a paid mentor"
)

// The choices a limited mentor offers.
func planLimitMentorOptions() []string {
	return []string{PlanLimitWait, PlanLimitLocalMentor, PlanLimitPaidMentor}
}

// The open question about a limited mentor, which its prompt's end closes.
type harnessMentorAsk struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Takes a plan's refusal of a consult, told once for each reset. It never holds the caller.
func (self *harnessAgent) mentorLimited(failure *InferError, delivery bool) {
	limit := &PlanLimit{Plan: failure.Reason, ResetAtMs: failure.RetryAtMs, Wait: failure.planWait}
	// a schedule's models are the ones the person approved, and a run no one watches can't ask
	asks := !limit.Wait && self.run.schedule == nil && self.harness.ui.Attached(self.run.Id())
	told, ask, ctx := func() (bool, *harnessMentorAsk, context.Context) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.mentor.consults = max(0, self.mentor.consults-1)
		if delivery {
			self.mentor.delivered = false
		}
		if self.mentor.limitedUntilMs == limit.ResetAtMs {
			return true, nil, nil
		}
		self.mentor.limitedUntilMs = limit.ResetAtMs
		if !asks || self.mentor.ask != nil {
			return false, nil, nil
		}
		ctx, cancel := context.WithCancel(self.workContext(self.lifeCtx))
		self.mentor.ask = &harnessMentorAsk{cancel: cancel, done: make(chan struct{})}
		return false, self.mentor.ask, ctx
	}()
	if told {
		return
	}
	self.emit(newHarnessMentorLimitEvent(limit))
	if ask == nil {
		return
	}
	go func() {
		defer close(ask.done)
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.mentor.ask == ask {
				self.mentor.ask = nil
			}
		}()
		defer ask.cancel()
		if err := self.askLimitedMentor(ctx, failure); err != nil && ctx.Err() == nil {
			self.harness.log.Warningf("[harness]a limited mentor was not replaced: %v", err)
		}
	}()
}

// Asks what the mentor does until its plan's reset, and pairs the model the person picks in its place.
func (self *harnessAgent) askLimitedMentor(ctx context.Context, failure *InferError) error {
	response, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{waitRow: "K-89", waitCall: "mentor",
		Method: HarnessUiSelect, Title: "Mentor plan limit", Message: failure.Message + " The agent goes on without its mentor.",
		Options: planLimitMentorOptions()})
	if err != nil {
		return err
	}
	if response.Cancelled || response.Value == nil {
		return nil
	}
	switch *response.Value {
	case PlanLimitLocalMentor:
		catalog, err := self.harness.router.Catalog(ctx)
		if err != nil {
			return err
		}
		name, entry := catalog.Recommended()
		if entry == nil {
			return errors.New("no local model is recommended for this device")
		}
		return self.standInMentor(ctx, name, failure)
	case PlanLimitPaidMentor:
		worker, err := self.harness.modelEntry(ctx, self.currentModel())
		if err != nil {
			return err
		}
		limited := self.pairedMentor()
		// a price list shows no label, so it offers only what the person's pairing already lets read the run
		name, err := self.askPaidModel(ctx, &HarnessUiRequest{waitRow: "K-89", waitCall: "mentor", Method: HarnessUiSelect,
			Title: "Paid mentor for this run"}, func(name string, entry *InferCatalogEntry) bool {
			return name != worker.Name && name != limited && (entry.Label == worker.Entry.Label || self.spec.MentorLabelAcknowledged)
		})
		if err != nil || name == "" {
			return err
		}
		return self.standInMentor(ctx, name, failure)
	}
	return nil
}

// Pairs the named model for the rest of the run, where the router lets the run use it, and tells every view.
func (self *harnessAgent) standInMentor(ctx context.Context, name string, failure *InferError) error {
	mentor, err := self.harness.modelEntry(ctx, name)
	if err != nil {
		return err
	}
	if mentor.Name == self.currentModel() {
		return errors.New("the worker cannot be its own mentor")
	}
	request := &InferRequest{Model: mentor.Name}
	self.run.bindInferRequest(request)
	err = self.harness.router.Check(ctx, request)
	switch InferErrorCodeOf(err) {
	case InferErrorModelRefused, InferErrorHarnessModel, InferErrorServiceModel, InferErrorTeeUnverified:
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.mentor.standIn = mentor.Name
	}()
	self.harness.openRunMentorUpdate(self)
	stood := newHarnessMentorLimitEvent(&PlanLimit{Plan: failure.Reason, ResetAtMs: failure.RetryAtMs})
	stood.fields.set("standIn", mentor.Name)
	self.emit(stood)
	return nil
}

// Whether the person accepted a mentor whose label is not the worker's: at the pairing, or by naming a stand-in.
func (self *harnessAgent) mentorLabelAcknowledged() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.spec.MentorLabelAcknowledged || self.mentor.standIn != ""
}

// Closes the prompt's question about its mentor, unanswered. The next prompt a plan refuses asks again.
func (self *harnessAgent) endMentorAsk() {
	ask := func() *harnessMentorAsk {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.mentor.limitedUntilMs = 0
		return self.mentor.ask
	}()
	if ask != nil {
		ask.cancel()
		<-ask.done
	}
}
