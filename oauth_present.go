//go:build !ios_extension && !sidecar_http

// A strict token's presentation, apart from the call that asked for it (DESIGN-COMPUTE §25.7's Strict rotation row,
// §30.6's Renewal row). Once an attempt's note is committed its provider may take the token at any moment, and an answer
// nobody writes costs the person a sign-in. So the presentation runs to its answer's write on this device, whatever
// becomes of the call: a call the person stopped returns at once, and the token it asked for serves the next one. It ends
// by itself after StrictPresentTimeout, and only the device's own end cuts it off sooner, which its next start recovers as
// a crash (oauth_strict.go). One that panics reads as a crash too, its note standing: its call is told so, and the rest of
// the device goes on.
//
// While one runs nobody else on the device refreshes its connection: a caller that holds the connection's slot waits
// for it here before it reads the record (ConnectionClient.acquire, PlanRenewer.slot), so it never takes a
// presentation that is still under way for one a crash cut off. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/urnetwork/connect"
)

// A presentation that ended without an answer: it panicked.
var errStrictPresentationCut = errors.New("connection client: a strict token's presentation was cut off")

// The presentations under way on this device, one at most for each connection, by a key its caller chooses.
type strictPresentations struct {
	stateLock sync.Mutex
	// closed as the key's presentation ends
	running map[string]chan struct{}
}

// Presentations with none under way.
func newStrictPresentations() *strictPresentations {
	return &strictPresentations{running: map[string]chan struct{}{}}
}

// Waits until no presentation of key is under way, or ctx's end, its error then. The caller holds key's slot, so none
// begins after.
func (self *strictPresentations) wait(ctx context.Context, key string) error {
	running := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.running[key]
	}()
	if running == nil {
		return nil
	}
	select {
	case <-running:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Notes that key's presentation begins; the answer notes its end.
func (self *strictPresentations) begin(key string) func() {
	ended := make(chan struct{})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.running[key] = ended
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.running[key] == ended {
			delete(self.running, key)
		}
		close(ended)
	}
}

// What a presentation left for its caller.
type strictPresented[T any] struct {
	answer T
	err    error
}

// Presents by present, apart from ctx's end, for at most timeout on clock (see the file header): what it answered,
// errStrictPresentationCut where it answered nothing, or ctx's error where the caller's call ended first, drop then taking
// the answer nobody waits for. The caller holds key's slot.
func presentStrictToken[T any](ctx context.Context, presentations *strictPresentations, clock Clock, timeout time.Duration, key string, present func(ctx context.Context) T, drop func(answer T)) (T, error) {
	answers := make(chan strictPresented[T])
	end := presentations.begin(key)
	go func() {
		presentCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		defer cancel()
		stop := clock.AfterFunc(timeout, cancel)
		defer stop()
		presented := strictPresented[T]{err: errStrictPresentationCut}
		// no caller's goroutine is under this one to take its panic
		connect.HandleError(func() {
			presented = strictPresented[T]{answer: present(presentCtx)}
		})
		end()
		select {
		case answers <- presented:
		case <-ctx.Done():
			if presented.err == nil {
				drop(presented.answer)
			}
		}
	}()
	select {
	case presented := <-answers:
		return presented.answer, presented.err
	case <-ctx.Done():
		var none T
		return none, ctx.Err()
	}
}
