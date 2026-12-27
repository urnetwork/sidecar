//go:build !ios_extension && !sidecar_http

// K-100. Native tools park before filling anything. The only owner of a
// pending response is the secure host worker until the same checked call
// takes it. No job result, dialog response or parked event carries a value.
package sidecar

import (
	"context"
	"errors"
	"reflect"
	"sync/atomic"
	"time"
)

// Fixed attention text. Labels, destinations and approval ids stay private.
const harnessHumanWaitingOn = "your private input"

// The native continuation carries no proof, credential, or general reply.
// An unbuffered handoff lets cancellation win even during a slow replay.
type harnessHumanPrompt struct {
	input   *HumanInput
	run     *humanInputRun
	request HumanInputRequest
	ready   chan struct{}
	answer  chan *HumanInputAnswer
	// Why nothing was answered, empty for an answer. Set before closing ready, read only after it closes.
	unanswered string
	// It was not the person's refusal: they can't answer here. Set and read as unanswered is.
	notHere bool
	// Whether the run's record says these stand-ins were filled (human_event.go).
	filled atomic.Bool
}

// The secure dialog shows the current committed goal, with the capture
// rules applied. A new goal while the dialog is open invalidates the
// continuation. A run without a plan shows only its stable run id.
func (self *HarnessCall) humanTask() string {
	work := &self.run.work
	work.stateLock.Lock()
	goal := ""
	if work.current != nil {
		goal = work.current.goal
	}
	work.stateLock.Unlock()
	if goal == "" || self.agent.harness.liveCheck == nil {
		return self.run.Id().String()
	}
	return string(self.agent.harness.liveCheck.redactWithKey([]byte(goal), false, nil))
}

// Count a refused prompt against only its original run.
func (self *HumanInput) noteDecline(run *humanInputRun, fields []HumanInputField) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if run.ctx.Err() == nil {
		for _, field := range fields {
			run.declines[field]++
		}
	}
}

// Defer prompting until the native loop releases its tool claim. No
// ordinary screen can answer this kind of parked request.
func (self *HarnessCall) parkHuman(input *HumanInput, run *humanInputRun, request HumanInputRequest) error {
	if self.agent == nil || self.run == nil || self.run.Id() != request.RunId || self.agentId != request.AgentId ||
		self.parkedRequest != nil || self.human != nil || !self.agent.harness.parked.reserve(self) {
		return ErrHumanInputUnavailable
	}
	self.human = &harnessHumanPrompt{
		input: input, run: run, request: request,
		ready: make(chan struct{}), answer: make(chan *HumanInputAnswer),
	}
	self.parkedRequest = &harnessParkedError{HumanId: request.RequestId, NotAfter: time.UnixMilli(request.NotAfterMs)}
	return self.parkedRequest
}

// The caller either takes this one answer or cancels the request. A late
// result is cleared here even if the host disregards cancellation.
func (self *harnessHumanPrompt) ask(ctx context.Context) {
	if ctx.Err() != nil || self.run.ctx.Err() != nil {
		self.unanswered = harnessHumanWhyEnded
		close(self.ready)
		return
	}
	answer, err := self.input.ask(ctx, self.run, self.request)
	if err != nil || answer == nil || ctx.Err() != nil {
		answer.clear()
		self.unanswered = harnessHumanWhyEnded
		// a host answers the same where the request's time ran out as it asked, by its clock and before ctx is canceled: the
		// person declined nothing then, and the request expired (watchHuman)
		if errors.Is(err, ErrHumanInputDeclined) && ctx.Err() == nil && self.input.settings.Clock.Now().UnixMilli() < self.request.NotAfterMs {
			self.unanswered = harnessHumanWhyDeclined
			self.input.noteDecline(self.run, self.request.Fields)
		}
		self.notHere = errors.Is(err, ErrHumanInputNotHere)
		close(self.ready)
		return
	}
	close(self.ready)
	select {
	case self.answer <- answer:
	case <-ctx.Done():
		answer.clear()
	}
}

// This is the only consumption point. The tool has reacquired its keys,
// repeated admission and rebuilt the exact call and current destination.
// A changed call, owner, run, taint or field set cannot take the answer.
func (self *harnessHumanPrompt) take(ctx context.Context, input *HumanInput, run *humanInputRun, request *HumanInputRequest) (*HumanInputAnswer, error) {
	if self.input != input || self.run != run || self.request.NotAfterMs > request.NotAfterMs || run.ctx.Err() != nil {
		return nil, ErrHumanInputDeclined
	}
	request.RequestId = self.request.RequestId
	request.NotAfterMs = self.request.NotAfterMs
	// the choices the person had, whatever was saved while the call waited: a name saved elsewhere since changes the
	// fields or the warning, which are compared below
	request.SavedNames = self.request.SavedNames
	// the name the device had when it asked: a new one changes nothing the person approved
	request.DeviceName = self.request.DeviceName
	if !reflect.DeepEqual(*request, self.request) || input.settings.Clock.Now().UnixMilli() >= request.NotAfterMs {
		return nil, ErrHumanInputDeclined
	}
	select {
	case answer := <-self.answer:
		return answer, nil
	case <-ctx.Done():
		return nil, ErrHumanInputDeclined
	case <-run.ctx.Done():
		return nil, ErrHumanInputDeclined
	}
}

// Observe the private wait using the same clock, deadline and attention
// accounting as native approvals. The watch owns the secure worker's life.
func (self *harnessParkedCalls) watchHuman(ctx context.Context, entry *harnessParkedCall) bool {
	pending := entry.human
	// Bind even an earlier scheduling cap into the displayed and signed
	// transcript. The continuation cannot extend this value on replay.
	pending.request.NotAfterMs = min(pending.request.NotAfterMs, entry.view.Expires.UnixMilli())
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	end := context.AfterFunc(pending.run.ctx, cancel)
	defer end()
	wait := &HarnessWait{
		Row: "K-100", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall,
		On: harnessHumanWaitingOn, Deadline: entry.view.Expires, RunId: entry.view.RunId,
		AgentId: entry.view.AgentId, CallId: entry.view.CallId,
	}
	resume := harnessObserveWorkWait(ctx, entry.view.RunId, entry.view.AgentId,
		harnessHumanWaitingOn, AgentWorkAttentionApproval, pending.request.RequestId.String())
	entry.agent.emitHumanInput(newHarnessHumanInput(HarnessHumanInputWaiting, entry.view.CallId, &pending.request, self.harness.clock.Now()))
	entry.agent.parkedWorkers.Go(func() { pending.ask(life) })
	err := self.harness.Wait(life, wait, pending.ready, func() error {
		cancel()
		return ErrHumanInputDeclined
	})
	resume()
	switch {
	case ctx.Err() != nil:
		return true
	case err == nil && self.harness.clock.Now().Before(entry.view.Expires) && pending.notHere:
		self.stateLock.Lock()
		entry.view.Need = HarnessNeedPrivateInputNotHere
		self.stateLock.Unlock()
		self.humanDeclined(ctx, entry, &pending.request, harnessHumanWhyEnded)
		self.settle(ctx, entry, HarnessParkedRefused, ErrHumanInputNotHere.Error())
		return true
	case err != nil || !self.harness.clock.Now().Before(entry.view.Expires) || pending.unanswered == harnessHumanWhyEnded:
		why := harnessHumanWhyExpired
		if self.harness.clock.Now().Before(entry.view.Expires) {
			why = harnessHumanWhyEnded
		}
		self.humanDeclined(ctx, entry, &pending.request, why)
		self.settle(ctx, entry, HarnessParkedExpired, "declined")
		return true
	case pending.unanswered != "":
		self.humanDeclined(ctx, entry, &pending.request, pending.unanswered)
		self.settle(ctx, entry, HarnessParkedDenied, "declined")
		return true
	}
	done := self.remake(life, entry)
	if entry.human == pending {
		// the call was never made again, so nothing took the answer
		self.humanUnused(ctx, entry, pending)
	}
	return done
}
