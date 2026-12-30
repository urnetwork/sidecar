//go:build !ios_extension && !sidecar_http

// Sharing one local model (DESIGN-COMPUTE §6.5): local agents that use one model share its engine, one call at a time
// on a phone and up to two on a desktop with the memory for both, the rest waiting in arrival order between whole
// calls, a first pass's calls ahead of later work's (§35.15); the Harness reads an agent's status as waiting, naming
// the model, until its call's start (§20.6). Each agent keeps its own conversation while memory allows; past that, a
// waiting agent's conversation is closed and, at its turn, reopened from its saved messages, which every call carries
// whole.
//
// Two halves, one a side of the helper's protocol:
//
//   - inferEngineShare, the daemon's: a loaded model's slots, one an engine, granted in arrival order, later work's
//     calls after every other. A call holds its slot from its start to its end, so a call waits between whole calls,
//     never between tokens.
//   - inferEnginePool, the helper's: the model's engines, each running one call at a time with one live conversation,
//     since interleaved conversations on one engine lose state (#2807). A call goes to the idle engine that holds its
//     agent's conversation, else to an idle one that has read its opening (infer_engine_opening.go), since reading that
//     takes longest, and among those that are left to one holding no conversation, else to the one used least recently,
//     whose conversation it closes, to be reopened from that agent's saved messages at its next turn.
//
// Both are safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"slices"
	"sync"
)

// The context key that marks a call of later work.
type inferLaterCallKey struct{}

// Marks ctx's local calls as later work's, which the Harness decides from the run's own clock. Every other call goes
// ahead of them at the engine.
func withInferLaterCall(ctx context.Context) context.Context {
	return context.WithValue(ctx, inferLaterCallKey{}, true)
}

// One waiting call.
type inferEngineWaiter struct {
	// closed when the call holds a slot
	grant chan struct{}
	later bool
}

// One loaded model's calls: up to slots at once, the rest waiting in arrival order, later work's last.
type inferEngineShare struct {
	stateLock sync.Mutex
	slots     int
	busy      int
	// the waiting calls, in the order they are granted
	waiters []*inferEngineWaiter
	// a test's seam: called once a call has taken its place in line, nil otherwise
	waited func()
}

// A share of slots, at least one.
func newInferEngineShare(slots int) *inferEngineShare {
	return &inferEngineShare{slots: max(slots, 1)}
}

// Waits its turn, in arrival order, for a slot, which release frees. A call that arrives while others wait waits behind
// them even where a slot is free, so no call passes one that came first, except that a call of later work
// (withInferLaterCall) waits behind every other: a first pass never queues behind it. ctx's error where ctx ends first,
// its place given up.
func (self *inferEngineShare) acquire(ctx context.Context) error {
	later, _ := ctx.Value(inferLaterCallKey{}).(bool)
	waiter := func() *inferEngineWaiter {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.busy < self.slots && len(self.waiters) == 0 {
			self.busy += 1
			return nil
		}
		waiter := &inferEngineWaiter{grant: make(chan struct{}), later: later}
		index := len(self.waiters)
		if !later {
			if first := slices.IndexFunc(self.waiters, func(other *inferEngineWaiter) bool { return other.later }); 0 <= first {
				index = first
			}
		}
		self.waiters = slices.Insert(self.waiters, index, waiter)
		return waiter
	}()
	if waiter == nil {
		return nil
	}
	if self.waited != nil {
		self.waited()
	}
	// no deadline: whole calls, in arrival order
	wait := &HarnessWait{Row: "K-11", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsAgent, On: "the local model, busy with an earlier call"}
	err := WaitRegistered(ctx, nil, wait, waiter.grant, nil)
	if err == nil {
		return nil
	}
	waiting := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		index := slices.Index(self.waiters, waiter)
		if index < 0 {
			return false
		}
		self.waiters = slices.Delete(self.waiters, index, index+1)
		return true
	}()
	if !waiting {
		// granted as ctx ended: the slot is this call's, and it gives it back
		self.release()
	}
	return err
}

// Frees a slot: to the first waiting call, else back to the share.
func (self *inferEngineShare) release() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < len(self.waiters) {
		waiter := self.waiters[0]
		self.waiters = slices.Delete(self.waiters, 0, 1)
		// the slot passes to it, so busy stays
		close(waiter.grant)
		return
	}
	self.busy -= 1
}

// How many calls wait, for status.
func (self *inferEngineShare) waiting() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.waiters)
}

// One engine of a loaded model and its one live conversation.
type inferEngineInstance struct {
	model inferEngineModel
	// whether a call holds it
	busy bool
	// the live conversation, nil for none
	conversation inferEngineConversation
	// whose conversation it is, how many turns it holds, and a hash of them and of what it opened with
	key       string
	turnCount int
	history   [sha256.Size]byte
	// what it has read once for conversations to start from
	openings *inferEngineOpenings
	// what breaks the model's control tokens
	defuser *inferEngineDefuser
	// when a call last held it, on the pool's count
	used uint64
}

// Closes the live conversation, if any: after a cancel, at an eviction, and before another opens.
func (self *inferEngineInstance) closeConversation() {
	if self.conversation != nil {
		self.conversation.close()
		self.conversation = nil
		self.key = ""
	}
}

// Frees the engine and all that it holds, once no call does.
func (self *inferEngineInstance) close() {
	self.closeConversation()
	self.openings.close()
	self.model.close()
}

// A loaded model's engines.
type inferEnginePool struct {
	stateLock sync.Mutex
	instances []*inferEngineInstance
	// counts calls, for least recently used
	count uint64
	// the chat template of the model's conversations, empty for its file's, and what breaks its control tokens
	template string
	defuser  *inferEngineDefuser
}

// A pool over models, one engine each, loaded with settings.
func newInferEnginePool(models []inferEngineModel, settings *inferEngineLoadSettings) *inferEnginePool {
	pool := &inferEnginePool{template: settings.Template, defuser: newInferEngineDefuser(settings.ControlTokens)}
	for _, model := range models {
		pool.instances = append(pool.instances, &inferEngineInstance{model: model, openings: newInferEngineOpenings(model, settings), defuser: pool.defuser})
	}
	return pool
}

// An idle engine for a call of key whose opening is opening, now held by it: the one holding key's conversation, else one
// that has read the opening, and of what is left one holding no conversation, else the one used least recently, whose
// conversation the caller closes before it opens its own. nil where every engine is busy.
func (self *inferEnginePool) acquire(key string, opening [sha256.Size]byte) *inferEngineInstance {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	var chosen *inferEngineInstance
	rank := func(instance *inferEngineInstance) int {
		if instance.conversation != nil && instance.key == key {
			return 0
		}
		rank := 1
		if !instance.openings.holds(opening) {
			rank += 2
		}
		if instance.conversation != nil {
			rank += 1
		}
		return rank
	}
	for _, instance := range self.instances {
		if instance.busy {
			continue
		}
		if chosen == nil || rank(instance) < rank(chosen) || (rank(instance) == rank(chosen) && instance.used < chosen.used) {
			chosen = instance
		}
	}
	if chosen == nil {
		return nil
	}
	self.count += 1
	chosen.busy = true
	chosen.used = self.count
	return chosen
}

// Gives instance back, without its openings where the device is short of memory.
func (self *inferEnginePool) release(instance *inferEngineInstance) {
	instance.openings.trim()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	instance.busy = false
}

// Every engine, once none is busy, for unload; nil and false while one is.
func (self *inferEnginePool) takeAll() ([]*inferEngineInstance, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if slices.ContainsFunc(self.instances, func(instance *inferEngineInstance) bool { return instance.busy }) {
		return nil, false
	}
	instances := self.instances
	self.instances = nil
	return instances, true
}
