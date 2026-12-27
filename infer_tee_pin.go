//go:build !ios_extension && !sidecar_http

// The TEE pin and its nonces ahead (DESIGN-SECOND-PASS.md entry 25 §50.6, D-CACHE-20, D-CACHE-21, Q-CACHE-18: "Pin
// before the merge (Recommended)"; PROMPT-CACHE-HANDOFF.md's build row 11): the per-run pin of entry 21's D-TEE-8,
// built before its fold, without its 10-idle-minute redraw. A TEE seller serving on vLLM or SGLang keeps a prefix in
// the memory of the instance that computed it until load evicts it, so a run's calls go back to the instance their
// prefix is warm on.
//
//	key     a call's affinity (InferAffinity: the root run, and the conversation within it) and the provider's model
//	        the signed selection pins. A child on its parent's model reads the head its parent wrote; a child on
//	        another model keeps an instance of its own there; a mentor's consults keep one for each mentor. A call
//	        that names no affinity, and a gateway call kept by a head under the shortest prefix the catalog says the
//	        model caches (InferRemoteCache.MinPrefixTokens; gateway_cache_affinity.go), draws per call as before
//	pin     the first call draws two independent verified chips and chooses the faster (§6.6.1). Each later call takes
//	        the kept instance first, through any idle gap: no gap draws another, since a prefix outlives the old
//	        10-minute rule on an instance, and the harvest cap counts runs, not minutes. The run moves only for cause:
//	          a failed check  the call's admission did not verify the kept instance
//	          a changed key   it verified the instance under another key than the one it was kept with
//	          a delisting     the device's own list, or prepare's answer, no longer holds it, or the provider answers
//	                          the call that it has no such instance, and the call moved on to a fresh pair
//	          a refusal       the instance answered at capacity, and the call moved on to the next of its selection,
//	                          which the run then keeps; or it refused the call (inferTeeInstanceRefused), and the pin
//	                          is dropped, so the run's next call draws anew
//	        A broker's refusal, a lapsed ticket, an expired selection, a cancelled call and a stream that parsed short
//	        keep the pin: none of them is the instance's
//	ahead   as each pinned call's answer ends, the run's next admission is fetched ahead (D-CACHE-21): the device's own
//	        evidence read, the broker's prepare for the model, which gives the kept instance's one-use nonces, and the
//	        selection's verification, held for the run with the request id prepare was asked under. The next call,
//	        coming while those nonces live and under the same signed selection, is sealed at once, with no discovery
//	        round trip before it; nonces that expired unused are dropped, and that call fetches its own. One fetch at a
//	        time for a run, and none while one is held, so the broker sees one prepare a call, ahead of it, and one
//	        more only for a call that came after the nonces fetched for it had expired
//
// Nothing here changes what leaves the device: an ahead fetch sends the evidence read's nonce and prepare's names, as
// each call's own admission does, and no prompt; every send holds the gate, the signed policy, the selection's expiry
// and coverage and the durable nonce record again (infer_tee_path.go). The pin is a placement hint and never an
// isolation: the cache salt is the isolation (D-ATTEST-4). A seller learns which instance a run keeps, as one call
// already showed it, and a run's nonce requests a call earlier (§50.14).
//
// Pins live in this process's memory, at most InferTeeSettings.PinMaxCount runs', the one used longest ago forgotten
// past it; a restart draws anew, at the cost of one cache miss a run.
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"
)

// What a run's pin is kept by: the call's affinity and the provider's model.
type inferTeePinKey struct {
	runId           Id
	conversation    string
	provider        string
	providerModelId string
}

// The pin key of call under scope; false where the call names no affinity, and so draws per call, and where a gateway
// call kept by its head has a head under the shortest prefix the catalog says the model caches, which no instance
// would hold warm for it (§50.6).
func inferTeePinKeyOf(call *InferCall, scope *inferTeeScope) (inferTeePinKey, bool) {
	if call == nil || call.Request == nil || scope == nil {
		return inferTeePinKey{}, false
	}
	affinity := call.Request.cacheAffinity()
	if affinity == nil || affinity.RunId == (Id{}) {
		return inferTeePinKey{}, false
	}
	if 0 < affinity.HeadTokenCount && call.Entry != nil && call.Entry.Remote != nil && call.Entry.Remote.Cache != nil &&
		affinity.HeadTokenCount < call.Entry.Remote.Cache.MinPrefixTokens {
		return inferTeePinKey{}, false
	}
	return inferTeePinKey{
		runId:           affinity.RunId,
		conversation:    affinity.Conversation,
		provider:        scope.provider,
		providerModelId: scope.providerModelId,
	}, true
}

// A run's kept instance, and its admission fetched ahead.
type inferTeePin struct {
	primary inferTeeTarget
	second  inferTeeTarget
	// The kept instance, by its id and the SHA-256 of the E2E key it was verified under.
	instanceId string
	keySha256  [sha256.Size]byte
	// The use that last took it, by the table's count.
	lastUse uint64
	// The next call's admission, fetched ahead; nil while none is held.
	ahead *inferTeeAhead
	// Closed when the fetch completes. Its identity ties the result to this pin.
	fetching chan struct{}
}

// One admission fetched ahead of a run's next call (D-CACHE-21).
type inferTeeAhead struct {
	// The signed selection it was admitted under, which the next call's must equal.
	scope *inferTeeScope
	// The request, catalog and billing agent the grant belongs to.
	requestId      Id
	catalogVersion uint64
	agentId        *Id
	// The verified selection, its first the instance prepare's order gave.
	invocation *inferTeeVerifiedInvocation
}

// The pins of one TEE path. See the file header.
type inferTeePins struct {
	samples  map[inferTeeTiming]inferTeeSample
	settings *InferTeeSettings

	stateLock sync.Mutex
	useCount  uint64
	pins      map[inferTeePinKey]*inferTeePin
}

// An empty table under settings.
func newInferTeePins(settings *InferTeeSettings) *inferTeePins {
	return &inferTeePins{settings: settings, pins: map[inferTeePinKey]*inferTeePin{}}
}

// The instance key's run keeps, and the SHA-256 of the key it was kept under; false for none.
func (self *inferTeePins) kept(key inferTeePinKey) (string, [sha256.Size]byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pin, ok := self.pins[key]
	if !ok || pin.instanceId == "" {
		return "", [sha256.Size]byte{}, false
	}
	self.useCount += 1
	pin.lastUse = self.useCount
	return pin.instanceId, pin.keySha256, true
}

// Keeps invocation's instance for key's run, its admission fetched ahead kept with it. Past PinMaxCount runs, the one
// used longest ago is forgotten; with PinMaxCount 0 or less, none is kept.
func (self *inferTeePins) keep(key inferTeePinKey, invocation *inferTeeVerifiedInvocation) {
	if invocation == nil || invocation.instanceId == "" {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.keepLocked(key, invocation)
}

// Update a verified placement while holding the pin table lock.
func (self *inferTeePins) keepLocked(key inferTeePinKey, invocation *inferTeeVerifiedInvocation) {
	if self.settings.PinMaxCount <= 0 {
		return
	}
	self.useCount += 1
	pin, ok := self.pins[key]
	if ok && (pin.instanceId != invocation.instanceId || pin.keySha256 != sha256.Sum256(invocation.publicKey)) {
		// A displaced instance may still have a prepare in flight.
		pin = &inferTeePin{}
		self.pins[key] = pin
	}
	if !ok {
		for self.settings.PinMaxCount <= len(self.pins) {
			var oldestKey inferTeePinKey
			oldestUse := self.useCount
			for keptKey, kept := range self.pins {
				if kept.lastUse < oldestUse {
					oldestKey, oldestUse = keptKey, kept.lastUse
				}
			}
			delete(self.pins, oldestKey)
		}
		pin = &inferTeePin{}
		self.pins[key] = pin
	}
	pin.primary = invocation.target()
	pin.instanceId = invocation.instanceId
	pin.keySha256 = sha256.Sum256(invocation.publicKey)
	pin.lastUse = self.useCount
}

// Forgets key's run's instance and anything fetched ahead for it: its next call draws anew.
func (self *inferTeePins) drop(key inferTeePinKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.pins, key)
}

// The admission fetched ahead for key's run, taken once: nil where none is held, where it was admitted under another
// selection than scope, or where at now its nonces or its selection expired, which drops it.
func (self *inferTeePins) takeAhead(key inferTeePinKey, scope *inferTeeScope, now time.Time) *inferTeeAhead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pin, ok := self.pins[key]
	if !ok || pin.ahead == nil {
		return nil
	}
	ahead := pin.ahead
	pin.ahead = nil
	invocation := ahead.invocation
	if !ahead.scope.same(scope) || invocation == nil || !clockBeforeEnd(now, invocation.expires) || invocation.selection == nil ||
		!invocation.selection.covered(now) {
		return nil
	}
	return ahead
}

// Reserves one fetch per pin. The ticket stays unique across evictions and placement changes.
func (self *inferTeePins) startAhead(key inferTeePinKey) chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	pin := self.pins[key]
	if pin == nil || pin.fetching != nil || pin.ahead != nil {
		return nil
	}
	pin.fetching = make(chan struct{})
	return pin.fetching
}

// Publishes an admission only to the still-current pin that requested it.
func (self *inferTeePins) finishAhead(key inferTeePinKey, ticket chan struct{}, ahead *inferTeeAhead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if pin := self.pins[key]; pin != nil && pin.fetching == ticket {
		pin.fetching = nil
		pin.ahead = ahead
	}
	close(ticket)
}

// A turn arriving during its prefetch joins that fetch instead of issuing a second prepare.
// The turn can leave without cancelling work that a sibling may use.
func (self *inferTeePins) waitAhead(ctx context.Context, key inferTeePinKey) error {
	self.stateLock.Lock()
	var ticket chan struct{}
	if pin := self.pins[key]; pin != nil {
		ticket = pin.fetching
	}
	self.stateLock.Unlock()
	if ticket != nil {
		wait := &HarnessWait{Row: "K-4", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall,
			On: "proof that the model runs in a TEE", Deadline: RealClock{}.Now().Add(self.settings.AheadTimeout)}
		// past the fetch's own bound the call makes its own
		if err := WaitRegistered(ctx, nil, wait, ticket, func() error { return nil }); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// Whether two signed selections are the same: one policy, provider, model and transport, at one name and floor.
func (self *inferTeeScope) same(other *inferTeeScope) bool {
	if self == nil || other == nil || self.policy == nil || other.policy == nil {
		return false
	}
	return self.policy.Version == other.policy.Version && bytes.Equal(self.policy.document, other.policy.document) &&
		self.provider == other.provider && self.model == other.model && self.name == other.name &&
		self.providerModelId == other.providerModelId && self.label == other.label && self.floor == other.floor &&
		self.binding == other.binding && self.envelope == other.envelope && self.evidence == other.evidence &&
		self.instanceList == other.instanceList && self.invoke == other.invoke &&
		slices.Equal(self.invokeHeaders, other.invokeHeaders)
}

// attempts with key's kept instance first, where the selection verified it under the key it was kept with; attempts
// as they are, and false, where it did not (a failed check, a changed key or a delisting: the run moves) or the run
// keeps none.
func (self *inferTeePins) pinnedOrder(key inferTeePinKey, attempts []*inferTeeVerifiedInvocation) ([]*inferTeeVerifiedInvocation, bool) {
	instanceId, keySha256, ok := self.kept(key)
	if !ok {
		return attempts, false
	}
	index := slices.IndexFunc(attempts, func(attempt *inferTeeVerifiedInvocation) bool {
		return attempt.instanceId == instanceId && sha256.Sum256(attempt.publicKey) == keySha256
	})
	if index < 0 {
		return attempts, false
	}
	ordered := make([]*inferTeeVerifiedInvocation, 0, len(attempts))
	ordered = append(ordered, attempts[index])
	ordered = append(ordered, attempts[:index]...)
	ordered = append(ordered, attempts[index+1:]...)
	return ordered, true
}

// Whether err, a send's, is the instance's refusal of the call, which moves its run (see the file header): its answer
// at a status the path does not take, from another route, not opening under the call's envelope or naming another
// model, or a body that could not be sealed to its verified key.
func inferTeeInstanceRefused(err error) bool {
	var refusal *inferTeeRefusal
	if !errors.As(err, &refusal) {
		return false
	}
	switch refusal.class {
	case SupportLogTeeRefusalSealing, SupportLogTeeRefusalAnswerRoute, SupportLogTeeRefusalAnswerStatus,
		SupportLogTeeRefusalAnswerSealing, SupportLogTeeRefusalAnswerError:
		return true
	}
	return false
}

// Fetches key's run's next admission ahead of its next call (D-CACHE-21), from call, the one whose answer just ended,
// on the path's ahead runner; nothing where the run keeps no instance, a fetch is under way or one is held, or
// AheadTimeout is not positive.
func (self *inferTeePath) fetchAhead(key inferTeePinKey, call *InferCall) {
	if self.teeSettings.AheadTimeout <= 0 {
		return
	}
	ticket := self.pins.startAhead(key)
	if ticket == nil {
		return
	}
	// Capture just the selection and the paying agent, never the prompt or a
	// pointer into the caller's request.
	selection := &InferCall{
		Request: &InferRequest{}, Entry: call.Entry.clone(), Effort: call.Effort,
		Name: call.Name, Policy: call.Policy, Floor: call.Floor,
	}
	if agent := call.Request.agentForBilling(); agent != nil {
		agentId := *agent
		selection.Request.AgentId = &agentId
	}
	self.ahead(func() {
		ctx, cancel := context.WithTimeout(context.Background(), self.teeSettings.AheadTimeout)
		defer cancel()
		ahead, err := self.admitAhead(ctx, selection)
		if err != nil && self.log.V(1).Enabled() {
			// the next call fetches its own
			self.log.Infof("[infer]no admission fetched ahead for %s's next call: %s", selection.Name, err)
		}
		self.pins.finishAhead(key, ticket, ahead)
	})
}

// One admission ahead of a call: the gate, the device's own evidence read, the broker's prepare under a fresh request
// id, and the selection's verification, as admit does for a call, with nothing of the call's prompt.
func (self *inferTeePath) admitAhead(ctx context.Context, call *InferCall) (*inferTeeAhead, error) {
	if err := self.gate.RemoteWork(ctx, ComputeRemoteModelCallTee); err != nil {
		return nil, err
	}
	verifier, err := self.verifier()
	if err != nil || verifier == nil || verifier.clock == nil {
		return nil, errors.New("this device has no TEE evidence verifier")
	}
	requestId, err := self.newRequestId()
	if err != nil {
		return nil, err
	}
	scope, err := inferTeeScopeOf(call, verifier.settings)
	if err != nil {
		return nil, err
	}
	admitted, err := self.verified(ctx, call, verifier, scope, requestId, inferTeeSendRoute{
		method: http.MethodPost, endpoint: scope.invoke, envelope: scope.envelope,
	})
	if err != nil {
		return nil, err
	}
	return &inferTeeAhead{
		scope: admitted.scope, requestId: admitted.requestId, invocation: admitted.invocation,
		catalogVersion: admitted.catalogVersion, agentId: call.Request.agentForBilling(),
	}, nil
}
