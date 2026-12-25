//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What a daemon's agents ask the person to type in private (§37.15, T42), for a terminal to answer: ur has no window of its
// own, so the request waits here until the person's ur reads it and sends the answer over the control socket.
//
//	waiting  human.waiting: the requests that wait on this device, as the dialog of an app shows them. Labels, calls and
//	         destinations are an agent's text. No answer is ever in it
//	answer   human.answer: the typed values and their uses, or the refusal, for one request. The device's own presence
//	         check follows, over the request as it was shown, and only its proof lets the call go on
//
// Both are the person's alone, refused to a process under an agent. A device that can't check the person takes no request:
// the call is refused at once and says so, as it is without this queue. Safe for concurrent use.

package sidecar

import (
	"context"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	HumanInputMethodWaiting = "human.waiting"
	HumanInputMethodAnswer  = "human.answer"
)

// human.waiting's params. With After, the call waits until the requests differ from the ones of that version, or for as
// long as one view may wait (HarnessSettings.DaemonViewWait).
type HumanInputWaitingParams struct {
	Network string `json:"network,omitempty"`
	After   uint64 `json:"after,omitempty"`
}

// The requests that wait, with the version of the queue they were read at.
type HumanInputWaiting struct {
	// Never 0, so that After can name it.
	Version uint64 `json:"version"`
	// The oldest first.
	Requests []*HumanInputRequest `json:"requests"`
}

// human.answer's params: only these carry private bytes.
type HumanInputAnswerParams struct {
	Network   string `json:"network,omitempty"`
	RequestId Id     `json:"request_id"`
	Decline   bool   `json:"decline,omitempty"`
	// One for each of the request's fields, in order: nothing for a saved one.
	Values [][]byte `json:"values,omitempty"`
	Uses   []string `json:"uses,omitempty"`
}

// The daemon reply walk must reject all copies, including nested ones.
func (self *HumanInputAnswerParams) daemonSecret() {}

// One request that waits, with the place its answer goes.
type humanInputQueued struct {
	request  *HumanInputRequest
	answered chan *HumanInputAnswer
}

// The queue of one Sidecar, which its host holds: embedded there, it makes the host a HumanInputProvider.
type HumanInputQueue struct {
	presence func(*Sidecar) SidecarPresenceCheck

	stateLock sync.Mutex
	owner     *Sidecar
	identity  *SidecarIdentity
	input     *HumanInput
	version   uint64
	changed   chan struct{}
	waiting   []*humanInputQueued
}

// presence answers how this device checks its person now, nil where it can't.
func NewHumanInputQueue(presence func(*Sidecar) SidecarPresenceCheck) *HumanInputQueue {
	return &HumanInputQueue{presence: presence, version: 1, changed: make(chan struct{})}
}

// A host that holds a queue. The method is promoted from the queue it embeds.
type humanInputQueueHost interface {
	humanInputQueue() *HumanInputQueue
}

// The queue itself, for a type that embeds it or stands for it.
func (self *HumanInputQueue) humanInputQueue() *HumanInputQueue {
	return self
}

// Whether the grants and the vault of an input made for a are still those of b.
func humanInputSameDevice(a *SidecarIdentity, b *SidecarIdentity) bool {
	return a != nil && b != nil && a.SidecarId == b.SidecarId && a.NetworkId == b.NetworkId && a.Generation == b.Generation
}

// See HumanInputProvider. Nil before the device is in a network, and where it can't check its person. A login or a change
// of keys makes a new one, so nobody inherits a run's grants.
func (self *HumanInputQueue) HumanInputFor(owner *Sidecar) *HumanInput {
	if self == nil || owner == nil || self.presence == nil || self.presence(owner) == nil {
		return nil
	}
	identity := owner.Identity()
	if identity == nil {
		return nil
	}
	held := func() *HumanInput {
		if self.owner == owner && humanInputSameDevice(self.identity, identity) {
			return self.input
		}
		return nil
	}
	self.stateLock.Lock()
	input := held()
	self.stateLock.Unlock()
	if input != nil {
		return input
	}
	// it opens the private store, so without the lock
	input, err := owner.NewHumanInputDevice(self.ask, func(message []byte) (*bridge.WebAuthnEvidence, error) {
		check := self.presence(owner)
		if check == nil {
			return nil, ErrHumanInputNotHere
		}
		return check(message)
	})
	if err != nil || !humanInputSameDevice(identity, owner.Identity()) {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if first := held(); first != nil {
		return first
	}
	self.owner, self.identity, self.input = owner, identity, input
	return input
}

// With the state lock held.
func (self *HumanInputQueue) changedWithLock() {
	self.version += 1
	close(self.changed)
	self.changed = make(chan struct{})
}

// The dialog: request waits for its answer until ctx ends.
func (self *HumanInputQueue) ask(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	if request.NoPresence {
		return nil, ErrHumanInputNotHere
	}
	shown := *request
	shown.Fields = slices.Clone(request.Fields)
	queued := &humanInputQueued{request: &shown, answered: make(chan *HumanInputAnswer, 1)}
	self.stateLock.Lock()
	self.waiting = append(self.waiting, queued)
	self.changedWithLock()
	self.stateLock.Unlock()
	select {
	case answer := <-queued.answered:
		if answer == nil {
			return nil, ErrHumanInputDeclined
		}
		return answer, nil
	case <-ctx.Done():
	}
	// an answer that arrives with the end is for nobody
	if !self.take(queued) {
		(<-queued.answered).clear()
	}
	return nil, ErrHumanInputDeclined
}

// Takes queued off the queue, false where someone else has: whoever takes it answers it.
func (self *HumanInputQueue) take(queued *humanInputQueued) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	at := slices.Index(self.waiting, queued)
	if at < 0 {
		return false
	}
	self.waiting = slices.Delete(self.waiting, at, at+1)
	self.changedWithLock()
	return true
}

// The requests that wait now, and what is closed once they change.
func (self *HumanInputQueue) requests() (*HumanInputWaiting, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reply := &HumanInputWaiting{Version: self.version, Requests: []*HumanInputRequest{}}
	for _, queued := range self.waiting {
		// nothing changes a request that waits
		reply.Requests = append(reply.Requests, queued.request)
	}
	return reply, self.changed
}

// Answers a waiting request, or refuses it where answer is nil. It takes the answer's buffers. An answer that doesn't fit
// the request's fields leaves it waiting.
func (self *HumanInputQueue) answer(requestId Id, answer *HumanInputAnswer) error {
	self.stateLock.Lock()
	at := slices.IndexFunc(self.waiting, func(queued *humanInputQueued) bool { return queued.request.RequestId == requestId })
	var queued *humanInputQueued
	if 0 <= at {
		queued = self.waiting[at]
	}
	self.stateLock.Unlock()
	switch {
	case queued == nil:
		answer.clear()
		return ErrHumanInputNotWaiting
	case answer != nil && !humanInputDialogAnswer(queued.request, answer):
		answer.clear()
		return ErrHumanInputField
	case !self.take(queued):
		answer.clear()
		return ErrHumanInputNotWaiting
	}
	queued.answered <- answer
	return nil
}

// The daemon's two methods. underHarness answers whether a harness process is among the caller's ancestors.
func HumanInputDaemonMethods(underHarness func(context.Context, *DaemonCall) bool) []*DaemonMethod {
	queueOf := func(call *DaemonCall) *HumanInputQueue {
		if host, ok := call.Sidecar.host.(humanInputQueueHost); ok {
			return host.humanInputQueue()
		}
		return nil
	}
	return []*DaemonMethod{
		{
			Name: HumanInputMethodWaiting, Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, false); err != nil {
					return nil, err
				}
				params := &HumanInputWaitingParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				queue := queueOf(call)
				if queue == nil {
					return nil, ErrHumanInputNotHere
				}
				reply, changed := queue.requests()
				if params.After != reply.Version {
					return reply, nil
				}
				done := make(chan struct{})
				stop := call.Sidecar.clock.AfterFunc(DefaultHarnessSettings().DaemonViewWait, func() { close(done) })
				defer stop()
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-changed:
				case <-done:
				}
				reply, _ = queue.requests()
				return reply, nil
			},
		},
		{
			Name: HumanInputMethodAnswer, Network: true, Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				defer clear(call.Params)
				if err := redactionsPersonCall(ctx, call, underHarness, true); err != nil {
					return nil, err
				}
				params := &HumanInputAnswerParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					(&HumanInputAnswer{Values: params.Values}).clear()
					return nil, err
				}
				var answer *HumanInputAnswer
				if params.Decline {
					(&HumanInputAnswer{Values: params.Values}).clear()
				} else {
					answer = &HumanInputAnswer{Values: params.Values, Uses: params.Uses}
				}
				queue := queueOf(call)
				if queue == nil {
					answer.clear()
					return nil, ErrHumanInputNotHere
				}
				return struct{}{}, queue.answer(params.RequestId, answer)
			},
		},
	}
}
