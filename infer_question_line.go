//go:build !ios_extension && !sidecar_http

// The one question beside a local engine's calls (infer_local_question.go), for every model of the engine and every
// network of the daemon that shares it. A question runs only while no call wants the engine. The next call ends it,
// whichever model either is for, and doesn't lose to it: an engine that holds as many models as it may refuses a call
// for another one while the question's model is still in use, so a call that ended a question asks again for as long as
// the engine may take to let go of it.
//
// The calls' own order stays the engine's (inferEngineShare). Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// canceled's reason for a question that another call goes before.
const InferCanceledReasonYielded = "yielded"

// An engine that takes questions: it has one line for its calls and them, and says how far a local model's file is on
// this device, read without waiting or checking the file. An engine without these takes no question.
type inferQuestionEngine interface {
	InferLocalEngine
	questionLine() (*inferQuestionLine, *InferSettings, Clock)
	localFileState(ctx context.Context, entry *InferCatalogEntry) (InferPullFileState, error)
}

// An engine's calls, as its question sees them.
type inferQuestionLine struct {
	stateLock sync.Mutex
	// the calls that wait for the engine or run on it
	callCount int
	// the question that runs, nil for none
	question *inferLineQuestion
	// the last call's model, by its catalog name, empty before the first
	model string
	// the engine may still hold the model of a question that was ended, until then
	letGoTime time.Time
}

// A question that runs.
type inferLineQuestion struct {
	cancel context.CancelFunc
	// closed once the engine has answered it
	answered chan struct{}
	// whether a call ended it, under the line's lock
	yielded bool
}

// The model of the last call, empty before the first.
func (self *inferQuestionLine) lastModel() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.model
}

// Runs call on engine: a question in the engine's gaps, any other call before every question.
func inferLocalGenerate(ctx context.Context, engine InferLocalEngine, call *InferCall, emit InferEmit) error {
	yields := call.Request != nil && call.Request.yields
	questions, ok := engine.(inferQuestionEngine)
	switch {
	case ok && yields:
		return inferLocalAsk(ctx, questions, call, emit)
	case ok:
		return inferLocalCall(ctx, questions, call, emit)
	case yields:
		return newInferError(InferErrorModelRefused, "this engine takes no question")
	}
	return engine.Generate(ctx, call, emit)
}

// Runs a question, unless a call wants the engine or another question runs.
func inferLocalAsk(ctx context.Context, engine inferQuestionEngine, call *InferCall, emit InferEmit) error {
	yielded := &InferError{Code: InferErrorCanceled, Reason: InferCanceledReasonYielded, Message: "another call has the engine of this device"}
	line, settings, clock := engine.questionLine()
	askCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	question := &inferLineQuestion{cancel: cancel, answered: make(chan struct{})}
	taken := func() bool {
		line.stateLock.Lock()
		defer line.stateLock.Unlock()
		if 0 < line.callCount || line.question != nil {
			return false
		}
		line.question = question
		return true
	}()
	if !taken {
		return yielded
	}
	// the engine's start says that the model is loaded
	started := atomic.Bool{}
	err := engine.Generate(askCtx, call, func(event *InferEvent) {
		if event != nil && event.Kind == InferEventStart {
			started.Store(true)
		}
		emit(event)
	})
	func() {
		line.stateLock.Lock()
		defer line.stateLock.Unlock()
		line.question = nil
		if askCtx.Err() != nil {
			// answered at once, while the engine still stops the question or loads its model
			timeout := settings.EngineLoadTimeout
			if started.Load() {
				timeout = settings.EngineCancelTimeout
			}
			line.letGoTime = clock.Now().Add(timeout + settings.EngineStopTimeout)
		}
		if question.yielded && err != nil {
			err = yielded
		}
	}()
	close(question.answered)
	return err
}

// Runs a call that ends the question before it.
func inferLocalCall(ctx context.Context, engine inferQuestionEngine, call *InferCall, emit InferEmit) error {
	line, settings, clock := engine.questionLine()
	question := func() *inferLineQuestion {
		line.stateLock.Lock()
		defer line.stateLock.Unlock()
		line.callCount += 1
		line.model = call.Entry.Provider + "-" + call.Entry.Model
		if line.question != nil {
			line.question.yielded = true
			line.question.cancel()
		}
		return line.question
	}()
	defer func() {
		line.stateLock.Lock()
		defer line.stateLock.Unlock()
		line.callCount -= 1
	}()
	if question != nil {
		select {
		case <-question.answered:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	lettingGo := func() bool {
		line.stateLock.Lock()
		defer line.stateLock.Unlock()
		return clock.Now().Before(line.letGoTime)
	}
	for {
		// an engine refuses for capacity before it emits anything
		err := engine.Generate(ctx, call, emit)
		inferError := &InferError{}
		if !errors.As(err, &inferError) || inferError.Code != InferErrorCapacity || !lettingGo() {
			return err
		}
		select {
		case <-clock.After(settings.EngineQuestionRetryInterval):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
