// The uses of a network's approvals that are being spent now (§16.6's retry and restart rows). They stand in the ledger, which a
// Sidecar has one of (Sidecar.ApprovalLedger), and not in a gate: a gate is built again while ur runs, as a network's bridge
// starts again, and the one before it may still be at an effect.
//
//	spend    one at a time per effect key. Every caller of the same action, through whichever gate, waits for its answer
//	look     a restart's question whether the use's effect happened (record_gate_restart.go). It passes over a use that is
//	         being spent, whose own Outcome follows: until then its Lookup finds nothing done, and the first final Outcome
//	         stands for good. A caller of the action waits for the look to end and then spends as ever

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"sync"
)

// Lets callers that ask the same thing at once share one flight.
type approvalFlights struct {
	stateLock  sync.Mutex
	keyFlights map[string]*approvalFlight
	// called, in tests alone, as a caller joins a flight already running
	onJoin func(key string)
}

// One flight, and its answer once done is closed.
type approvalFlight struct {
	// a restart's look, which has no answer for a caller
	look    bool
	done    chan struct{}
	outcome *SidecarOutcome
	err     error
}

// Starts with no flight running.
func newApprovalFlights() *approvalFlights {
	return &approvalFlights{keyFlights: map[string]*approvalFlight{}}
}

// The flight that key has, or a new one, which the caller leads and must end.
func (self *approvalFlights) begin(key string, look bool) (flight *approvalFlight, leader bool, onJoin func(string)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if flight, ok := self.keyFlights[key]; ok {
		return flight, false, self.onJoin
	}
	flight = &approvalFlight{look: look, done: make(chan struct{}), err: errors.New("the spend ended without an answer")}
	self.keyFlights[key] = flight
	return flight, true, nil
}

// Takes the flight off the list and wakes those who wait for it.
func (self *approvalFlights) end(key string, flight *approvalFlight) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.keyFlights, key)
	}()
	close(flight.done)
}

// Runs run once for key while callers wait on it: the first caller runs it, each that comes while it runs waits for
// its answer or its own ctx, and a caller after it ends runs it again, which finds the recorded outcome. Each caller
// gets its own copy of the outcome.
func (self *approvalFlights) do(ctx context.Context, key string, run func() (*SidecarOutcome, error)) (*SidecarOutcome, error) {
	for {
		flight, leader, onJoin := self.begin(key, false)
		if leader {
			func() {
				defer self.end(key, flight)
				flight.outcome, flight.err = run()
			}()
		} else {
			if onJoin != nil {
				onJoin(key)
			}
			select {
			case <-flight.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if flight.look {
				continue
			}
		}
		if flight.outcome == nil {
			return nil, flight.err
		}
		outcome := *flight.outcome
		if !leader {
			outcome.automatic = nil
		}
		outcome.EffectRef = bytes.Clone(flight.outcome.EffectRef)
		return &outcome, flight.err
	}
}

// Runs run as key's look, and answers false without it where key is being spent, or looked at, already.
func (self *approvalFlights) look(key string, run func()) bool {
	flight, leader, _ := self.begin(key, true)
	if !leader {
		return false
	}
	defer self.end(key, flight)
	run()
	return true
}
