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

// The choices the person has now: to wait, and each kind of stand-in this device and the run's pairing allow.
func (self *harnessAgent) planLimitMentorOptions(ctx context.Context) []string {
	options := []string{PlanLimitWait}
	catalog, err := self.harness.router.Catalog(ctx)
	if err != nil {
		return options
	}
	if name := self.localStandIn(catalog); name != "" {
		options = append(options, PlanLimitLocalMentor)
	}
	offered, err := self.paidStandIns(ctx)
	if err == nil && len(planLimitPaidChoices(catalog, offered)) != 0 {
		options = append(options, PlanLimitPaidMentor)
	}
	return options
}

// The local model this device would run, "" where it has none or the worker is that model.
func (self *harnessAgent) localStandIn(catalog *InferCatalog) string {
	name, _ := catalog.Recommended()
	if name == self.currentModel() {
		return ""
	}
	return name
}

// Which priced models may stand in for the run's mentor. The question asks for no word on who reads the run, so it offers
// only what a consult then takes: a model of the worker's label and tier, or any where the pairing or the page allows it.
func (self *harnessAgent) paidStandIns(ctx context.Context) (func(name string, entry *InferCatalogEntry) bool, error) {
	worker, err := self.harness.modelEntry(ctx, self.currentModel())
	if err != nil {
		return nil, err
	}
	limited := self.pairedMentor()
	return func(name string, entry *InferCatalogEntry) bool {
		return name != worker.Name && name != limited && (self.spec.MentorLabelAcknowledged || self.harness.tiersPage() ||
			!harnessMentorElsewhere(&InferCatalogResolution{Name: name, Entry: entry}, worker))
	}, nil
}

// The open question about a limited mentor, which its prompt's end closes.
type harnessMentorAsk struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// Takes a plan's refusal of a consult, told once for each reset. It never holds the caller.
func (self *harnessAgent) mentorLimited(failure *InferError, delivery bool) {
	limit := &PlanLimit{Plan: failure.Reason, ResetAtMs: failure.RetryAtMs, Wait: failure.planWait}
	told := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.mentor.consults = max(0, self.mentor.consults-1)
		if delivery {
			self.mentor.delivered = false
		}
		told := self.mentor.limitedUntilMs == limit.ResetAtMs
		self.mentor.limitedUntilMs = limit.ResetAtMs
		return told
	}()
	if told {
		return
	}
	options := self.planLimitMentorOptions(self.workContext(self.lifeCtx))
	self.emit(newHarnessMentorLimitEvent(limit, options))
	// a schedule's models are the ones the person approved, a run no one watches can't ask, and waiting alone is no choice
	if limit.Wait || self.run.schedule != nil || !self.harness.ui.Attached(self.run.Id()) || len(options) == 1 {
		return
	}
	ask, ctx := func() (*harnessMentorAsk, context.Context) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// the prompt may have ended, or another limit's question be open
		if self.mentor.ask != nil || self.mentor.limitedUntilMs != limit.ResetAtMs {
			return nil, nil
		}
		ctx, cancel := context.WithCancel(self.workContext(self.lifeCtx))
		self.mentor.ask = &harnessMentorAsk{cancel: cancel, done: make(chan struct{})}
		return self.mentor.ask, ctx
	}()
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
		if err := self.askLimitedMentor(ctx, failure, options); err != nil && ctx.Err() == nil {
			self.harness.log.Warningf("[harness]a limited mentor was not replaced: %v", err)
		}
	}()
}

// Asks what the mentor does until its plan's reset, and pairs the model the person picks in its place.
func (self *harnessAgent) askLimitedMentor(ctx context.Context, failure *InferError, options []string) error {
	response, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{waitRow: "K-89", waitCall: "mentor",
		Method: HarnessUiSelect, Title: "Mentor plan limit", Message: failure.Message + " The agent goes on without its mentor.",
		Options: options})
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
		name := self.localStandIn(catalog)
		if name == "" {
			return errors.New("no local model can stand in on this device")
		}
		return self.standInMentor(ctx, name, failure)
	case PlanLimitPaidMentor:
		offered, err := self.paidStandIns(ctx)
		if err != nil {
			return err
		}
		name, err := self.askPaidModel(ctx, &HarnessUiRequest{waitRow: "K-89", waitCall: "mentor", Method: HarnessUiSelect,
			Title: "Paid mentor for this run"}, offered)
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
	stood := newHarnessMentorLimitEvent(&PlanLimit{Plan: failure.Reason, ResetAtMs: failure.RetryAtMs}, []string{})
	stood.fields.set("standIn", mentor.Name)
	self.emit(stood)
	return nil
}

// Whether mentor may read the run beside a worker of another label: the person acknowledged that at the pairing, or picked
// a local stand-in, whose reading stays on this device. A paid stand-in was offered for having the worker's label, so
// picking it acknowledges no other.
func (self *harnessAgent) mentorLabelAccepted(mentor *InferCatalogResolution) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.spec.MentorLabelAcknowledged || self.mentor.standIn == mentor.Name && mentor.Entry.Label == ComputeLabelLocal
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
