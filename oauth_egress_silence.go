//go:build !ios_extension && !sidecar_http

// When the exit a connection or a calendar link keeps has failed for want of an answer (DESIGN-COMPUTE §25.8's One exit
// row, §23.7; Appendix K's K-77). Each change of exit shows the provider a new address at the next refresh, which it may
// score as a stolen token, so an exit is replaced for its own silence alone:
//
//	silent    nothing answers through the exit: its window does not open, or a lookup through it ends with nothing heard
//	          from any resolver (ErrServiceEgressExitSilent). It is asked again ExitAskAgainInterval later while its time
//	          lasts
//	answered  a lookup that brought addresses, or one the exit answered with none (ErrServiceEgressUnresolved): a name
//	          whose own servers are slow fails its call and keeps its exit
//	time      ExitAnswerTimeout of silence. A call ends within that time itself, and part of it goes to opening the
//	          window, so no one call waits it out: what calls waited in vain counts, in this device's memory, until the
//	          exit answers or is replaced. The next call waits what is left, and at least ExitAnswerAgainTimeout, so a
//	          device whose own network was away for a while does not leave a good exit on its return
//	window    the time a call waits for a free window of this device's own (device_limit.go) is none of the exit's
//	          silence, and an exit that so had less than its time is not failed
//
// A run at its limit ends its call's wait without failing the exit, as a call that ends does.
package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// How long calls waited on one exit in vain since it last answered, and when the last of them ended, so that calls that
// waited at the same time count once.
type serviceExitSilence struct {
	waited time.Duration
	until  time.Time
}

// The silence of the exits this device's connections and links keep, by client id. Safe for concurrent use.
type serviceExitSilences struct {
	settings *ServiceEgressSettings

	stateLock sync.Mutex
	exits     map[Id]serviceExitSilence
}

// No exit silent.
func newServiceExitSilences(settings *ServiceEgressSettings) *serviceExitSilences {
	return &serviceExitSilences{settings: settings, exits: map[Id]serviceExitSilence{}}
}

// How long the next wait on the exit clientId lasts at most.
func (self *serviceExitSilences) left(clientId Id) time.Duration {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	left := self.settings.ExitAnswerTimeout - self.exits[clientId].waited
	return min(max(left, self.settings.ExitAnswerAgainTimeout), self.settings.ExitAnswerTimeout)
}

// Counts a wait on clientId, from began until ended, in which nothing answered.
func (self *serviceExitSilences) add(clientId Id, began time.Time, ended time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	silence := self.exits[clientId]
	if began.Before(silence.until) {
		began = silence.until
	}
	if began.Before(ended) {
		silence.waited += ended.Sub(began)
		silence.until = ended
		self.exits[clientId] = silence
	}
}

// The exit clientId answered, or no record keeps it any more.
func (self *serviceExitSilences) end(clientId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.exits, clientId)
}

// Whether a lookup that ended with err was answered through its exit.
func serviceExitAnswered(err error) bool {
	return err == nil || errors.Is(err, ErrServiceEgressUnresolved) || errors.Is(err, ErrServiceEgressAddressRefused)
}

// What ask answers through session's exit within ExitAnswerTimeout of the egress's clock. Where clientId names the exit,
// one kept or chosen under auto, a silent one is asked again while its time lasts, its silence is counted, and the error is
// a *serviceEgressFailure once its time is up or it has left the network.
func askServiceExit[T any](ctx context.Context, session *ServiceEgressSession, clientId *Id, ask func(ctx context.Context) (T, error)) (T, error) {
	clock, silences := session.egress.clock, session.egress.silences
	if clientId == nil {
		return waitForWork(ctx, clock, session.answerWait(session.egress.settings.ExitAnswerTimeout), ask)
	}
	call, _ := ctx.Value(deviceCallContextKey{}).(*DeviceCall)
	windowWait := func() time.Duration {
		if call == nil {
			return 0
		}
		return call.windowWait()
	}
	began, waitedBefore := clock.Now(), windowWait()
	answer, err := waitForWork(ctx, clock, session.answerWait(silences.left(*clientId)), func(ctx context.Context) (T, error) {
		for {
			answer, err := ask(ctx)
			if !errors.Is(err, ErrServiceEgressExitSilent) || !session.asksAgain(ctx) {
				return answer, err
			}
		}
	})
	if _, limited := deviceLimitErrorOf(err); limited {
		return answer, err
	}
	if errors.Is(err, ErrServiceEgressExitGone) {
		return answer, &serviceEgressFailure{clientId: *clientId, reason: ServiceExitReasonGone}
	}
	cut := errors.Is(err, ErrHarnessWaitDeadline) || ctx.Err() != nil
	if serviceExitAnswered(err) || (!cut && !errors.Is(err, ErrServiceEgressExitSilent)) {
		return answer, err
	}
	waited := windowWait() - waitedBefore
	silences.add(*clientId, began.Add(waited), clock.Now())
	if waited == 0 && harnessWaitUnanswered(err) && ctx.Err() == nil {
		return answer, &serviceEgressFailure{clientId: *clientId, reason: ServiceExitReasonUnanswered}
	}
	return answer, err
}

// Waits ExitAskAgainInterval before a silent exit is asked again; false once ctx or the session has ended.
func (self *ServiceEgressSession) asksAgain(ctx context.Context) bool {
	select {
	case <-self.egress.clock.After(self.egress.settings.ExitAskAgainInterval):
	case <-ctx.Done():
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return ctx.Err() == nil && !self.closed
}
