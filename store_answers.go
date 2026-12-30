// Whether the store answered, for a caller with a time limit of its own (DESIGN-COMPUTE 7.10). A request that was refused waits and asks
// again (evsHttp.send), and the limit that ends it then holds nothing of the refusal, so each refusal is noted as it comes.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

// The caller's own limit ended the operation.
var errStoreLate = errors.New("the store did not answer in time")

// Runs ask for at most limit, and says of its error whether the store gave no answer at all.
func askStore(ctx context.Context, clock Clock, limit time.Duration, ask func(ctx context.Context) error) (isSilent bool, err error) {
	return askStoreJudged(ctx, clock, limit, ask, storeWasSilent)
}

// askStore with another judge of the error, asked while operation still says what ended it.
func askStoreJudged(ctx context.Context, clock Clock, limit time.Duration, ask func(ctx context.Context) error,
	judge func(operation context.Context, answers *storeAnswers, err error) bool) (judged bool, err error) {
	operation, cancel := context.WithCancelCause(ctx)
	defer cancel(context.Canceled)
	stop := clock.AfterFunc(limit, func() { cancel(errStoreLate) })
	defer stop()
	operation, answers := withStoreAnswers(operation)
	if err := ask(operation); err != nil {
		return judge(operation, answers, err), err
	}
	return false, nil
}

// Whether err ended operation without an answer: at the caller's own limit, or with a failure that says so.
func storeWasSilent(operation context.Context, answers *storeAnswers, err error) bool {
	if answers.refused() != nil || storeAnswered(err) {
		return false
	}
	if operation.Err() != nil {
		return errors.Is(context.Cause(operation), errStoreLate)
	}
	return storeDidNotAnswer(err)
}

// Whether err may have ended operation without an answer, for a question that then waits and lets nothing go on. A build that can't tell a
// call without an answer from every other failure (storeTellsNoAnswer) counts each call that failed on its way, to the store or to the api
// for the store's token. It notes each such failure too, so of what was noted only a refusal counts.
func storeMayBeSilent(operation context.Context, answers *storeAnswers, err error) bool {
	if storeTellsNoAnswer {
		return storeWasSilent(operation, answers, err)
	}
	if storeRefused(err) || storeRefused(answers.refused()) {
		return false
	}
	if operation.Err() != nil {
		return errors.Is(context.Cause(operation), errStoreLate)
	}
	var unanswered sidecarApiUnanswered
	return storeSilent(err) || errors.As(err, &unanswered)
}

// Whether err holds a refusal of the store or the api, which every build can tell.
func storeRefused(err error) bool {
	var refusal *EvsError
	var apiRefusal *SidecarApiError
	return errors.As(err, &refusal) || errors.As(err, &apiRefusal) || errors.Is(err, ErrEvsUnauthorized)
}

// That the store lately gave no answer, which the steps of a start and of a turn share, so that only one of them waits for it. A nil one
// notes nothing.
type storeSilence struct {
	stateLock sync.Mutex
	until     time.Time
	duration  time.Duration
}

// Takes the store as silent for duration from now.
func (self *storeSilence) begin(now time.Time, duration time.Duration) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.until, self.duration = now.Add(duration), duration
}

// Ends the silence.
func (self *storeSilence) end() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.duration = 0
}

// Whether the silence still holds at now.
func (self *storeSilence) lasts(now time.Time) bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	left := self.until.Sub(now)
	// a clock that was set back ends it
	return 0 < left && left <= self.duration
}

// The context key under which requests note a refusal.
type storeAnswersKey struct{}

// The first refusal among the requests made under one context. One that is final counts before one that only asks to come later.
type storeAnswers struct {
	stateLock sync.Mutex
	refusal   error
}

// ctx, whose requests note a refusal.
func withStoreAnswers(ctx context.Context) (context.Context, *storeAnswers) {
	answers := &storeAnswers{}
	return context.WithValue(ctx, storeAnswersKey{}, answers), answers
}

// Notes a failed request, where its context asks for it and it was an answer (storeAnswered).
func noteStoreAnswer(ctx context.Context, err error) {
	answers, ok := ctx.Value(storeAnswersKey{}).(*storeAnswers)
	if !ok || !storeAnswered(err) {
		return
	}
	answers.stateLock.Lock()
	defer answers.stateLock.Unlock()
	if answers.refusal == nil || 0 < storeAsksLater(answers.refusal) && storeAsksLater(err) == 0 {
		answers.refusal = err
	}
}

// How long a store that has too much to do asks to wait, after which the same request goes again; zero for any other answer.
func storeAsksLater(err error) time.Duration {
	if refusal, ok := EvsErrorOf(err); ok && refusal.RefusesNothing() {
		return refusal.RetryAfter
	}
	return 0
}

// The refusal, nil where there was none so far.
func (self *storeAnswers) refused() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.refusal
}

// Whether all that the store said so far is to come again after a wait shorter than limit. False for none.
func (self *storeAnswers) asksLater(limit time.Duration) bool {
	if self == nil {
		return false
	}
	wait := storeAsksLater(self.refused())
	return 0 < wait && wait < limit
}

// A refusal that the caller has an answer to, a version that moved, counts no more.
func (self *storeAnswers) forget() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusal = nil
}
