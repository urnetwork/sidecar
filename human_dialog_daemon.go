//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's private dialogs (DESIGN-COMPUTE §37.15, D-HUMAN-2, QD-2000; DESIGN-UI.md CN11, T42): the requests of one
// network's Sidecar that wait for the person, which ur harness shows in Needs you and answers in a takeover.
//
//	broker    HumanInputFor, what a daemon's host answers its Sidecar with: a broker whose dialog is this queue and
//	          whose presence check is the daemon's authenticator, asked afresh for each answer. Where the person has no
//	          presence key on this device, the computer's own unlock confirms one value for one call (human_unlock.go). A
//	          daemon with neither, or whose authenticator lost the key this device registered, asks nobody, and its
//	          calls are refused as on any device with no presence check (humanInputRefusal)
//	pending   human.pending {after, wait_ms}: the requests as their dialog shows them, oldest first, at once where they
//	          moved past after and else at the next change or once the wait passes
//	submit    human.submit {shown, values, uses}, confirmed: the answer to exactly the request shown. It returns once
//	          the person's presence verified and the waiting call has the answer, or neither happened. A check that
//	          fails sends nothing and leaves the call parked, so the person can try again. A caller that leaves while
//	          the check is up takes its answer with it
//	decline   human.decline {request_id}, confirmed: Cancel. It fails that one call, a check that is up included
//
// Every method is the person's alone, as the redaction methods are (redactionsPersonCall): no harness among the caller's
// ancestors, so nothing an agent runs reads where a value goes or answers for the person. No reply carries a value or a
// proof, and a value is held only between submit and its call. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person's methods over the queue (see the file's comment).
const (
	HumanInputsMethodPending = "human.pending"
	HumanInputsMethodSubmit  = "human.submit"
	HumanInputsMethodDecline = "human.decline"
)

// How a submit ended.
const (
	// Presence verified, and the call that waited has the answer.
	HumanInputSubmitted = "submitted"
	// Presence did not verify. Nothing was sent and the request still waits.
	HumanInputUnverified = "unverified"
	// The request waits no longer: answered or cancelled elsewhere, expired, or its run ended. Nothing was sent.
	HumanInputClosed = "closed"
	// Another terminal's answer to it waits on the person's presence. Nothing was sent.
	HumanInputAnswering = "answering"
)

// The queue's bounds.
type DaemonHumanInputsSettings struct {
	// The longest human.pending waits for a change: 25 s, an events call's own (SidecarLocalSettings.EventWaitTimeout),
	// so it answers before the request bound does.
	WaitTimeout time.Duration
	// The most request bytes one human.pending answers: 1 MiB, far past the few short commands a person has waiting.
	// The oldest request always fits, and the ones left out show as the earlier ones close.
	ReplyByteCount int
}

// The bounds ur's daemon runs with.
func DefaultDaemonHumanInputsSettings() *DaemonHumanInputsSettings {
	return &DaemonHumanInputsSettings{WaitTimeout: 25 * time.Second, ReplyByteCount: 1024 * 1024}
}

// What the queue is built over.
type DaemonHumanInputsArgs struct {
	// The host's platform authenticator now, nil for none (Daemon.PresenceProvider). Read again at each request, since
	// a daemon sets it after it starts.
	Provider func() PresenceProvider
	// The daemon's one desk for the computer's own unlock now, nil for a computer that has none (Daemon.UnlockDesk).
	Unlock func() *PersonUnlockDesk
	// Nil is real time.
	Clock Clock
	// Nil is DefaultDaemonHumanInputsSettings().
	Settings *DaemonHumanInputsSettings
}

// A SidecarHost whose private dialogs the daemon's methods answer.
type DaemonHumanInputHost interface {
	DaemonHumanInputs() *DaemonHumanInputs
}

// One Sidecar's queue and the broker that asks through it (see the file's comment).
type DaemonHumanInputs struct {
	provider func() PresenceProvider
	unlock   func() *PersonUnlockDesk
	clock    Clock
	settings DaemonHumanInputsSettings
	// names this queue in its cursors, so one of a daemon that ended reads as a change
	queueId Id

	brokerLock sync.Mutex
	owner      *Sidecar
	identity   *SidecarIdentity
	broker     *HumanInput

	stateLock sync.Mutex
	// oldest first
	prompts  []*daemonHumanPrompt
	sequence uint64
	// closed and replaced at each change, so a waiting read wakes for the next one
	changed chan struct{}
}

// One request that waits for the person, for as long as its call does.
type daemonHumanPrompt struct {
	ctx     context.Context
	request HumanInputRequest
	// Closed once attempt is set, and replaced where the request waits again.
	ready chan struct{}
	// The answer being verified, nil while the request waits for one.
	attempt *daemonHumanAttempt
	// The person cancelled the call, which no answer under way undoes.
	declined bool
}

// One submitted answer and how it ended.
type daemonHumanAttempt struct {
	ctx     context.Context
	cancel  context.CancelFunc
	answer  *HumanInputAnswer
	outcome string
	// why the person did not unlock the computer, where that ended it; before done closes
	refused PersonUnlockReason
	// Closed once outcome is set.
	done chan struct{}
}

// An empty queue.
func NewDaemonHumanInputs(args *DaemonHumanInputsArgs) *DaemonHumanInputs {
	settings := args.Settings
	if settings == nil {
		settings = DefaultDaemonHumanInputsSettings()
	}
	provider := args.Provider
	if provider == nil {
		provider = func() PresenceProvider { return nil }
	}
	unlock := args.Unlock
	if unlock == nil {
		unlock = func() *PersonUnlockDesk { return nil }
	}
	return &DaemonHumanInputs{
		provider: provider, unlock: unlock, clock: clockOrReal(args.Clock), settings: *settings, queueId: NewId(), changed: make(chan struct{}),
	}
}

// Whether both name one enrollment of one device.
func sameHumanInputDevice(a *SidecarIdentity, b *SidecarIdentity) bool {
	return a != nil && b != nil && a.SidecarId == b.SidecarId && a.NetworkId == b.NetworkId && a.Generation == b.Generation &&
		bytes.Equal(a.IdentityPublicKey, b.IdentityPublicKey)
}

// See HumanInputProvider. One broker lasts as long as the device's enrollment does: a new enrollment erases what the
// last one's runs kept and starts with nothing. Nil where neither an authenticator nor an unlock is set, or the vault does
// not open yet.
func (self *DaemonHumanInputs) HumanInputFor(owner *Sidecar) *HumanInput {
	if self == nil || owner == nil {
		return nil
	}
	identity := owner.Identity()
	broker, retired := func() (*HumanInput, *HumanInput) {
		self.brokerLock.Lock()
		defer self.brokerLock.Unlock()
		if self.broker == nil {
			return nil, nil
		}
		if self.owner == owner && sameHumanInputDevice(self.identity, identity) {
			return self.broker, nil
		}
		retired := self.broker
		self.owner, self.identity, self.broker = nil, nil, nil
		return nil, retired
	}()
	retired.endRuns()
	if broker != nil {
		return broker
	}
	if identity == nil || self.provider() == nil && self.unlock() == nil {
		return nil
	}
	// opening the vault may read the disk, so it is outside the lock
	broker, err := owner.NewHumanInput(newDaemonHumanDevice(self, owner))
	if err != nil || !sameHumanInputDevice(identity, owner.Identity()) {
		return nil
	}
	self.brokerLock.Lock()
	defer self.brokerLock.Unlock()
	if self.broker == nil {
		self.owner, self.identity, self.broker = owner, identity, broker
	}
	if self.owner != owner || !sameHumanInputDevice(self.identity, identity) {
		return nil
	}
	return self.broker
}

// Moves the cursor on and wakes the waiting reads.
func (self *DaemonHumanInputs) changeWithLock() {
	self.sequence += 1
	close(self.changed)
	self.changed = make(chan struct{})
}

// Lists request until close.
func (self *DaemonHumanInputs) open(ctx context.Context, request *HumanInputRequest) *daemonHumanPrompt {
	prompt := &daemonHumanPrompt{ctx: ctx, request: *request, ready: make(chan struct{})}
	prompt.request.Fields = slices.Clone(request.Fields)
	prompt.request.SavedNames, prompt.request.SavedFor = slices.Clone(request.SavedNames), maps.Clone(request.SavedFor)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.prompts = append(self.prompts, prompt)
	self.changeWithLock()
	return prompt
}

// Takes prompt off the list, once or again.
func (self *DaemonHumanInputs) unlistWithLock(prompt *daemonHumanPrompt) {
	self.prompts = slices.DeleteFunc(self.prompts, func(listed *daemonHumanPrompt) bool { return listed == prompt })
}

// Takes prompt off the list. An answer nothing took is erased, and its caller told.
func (self *DaemonHumanInputs) close(prompt *daemonHumanPrompt) {
	if prompt == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unlistWithLock(prompt)
	if attempt := prompt.attempt; attempt != nil {
		attempt.answer.clear()
		attempt.finish(HumanInputClosed)
		prompt.attempt = nil
	}
	self.changeWithLock()
}

// Settles an answer's outcome for its caller, once.
func (self *daemonHumanAttempt) finish(outcome string) {
	self.outcome = outcome
	self.cancel()
	close(self.done)
}

// Waits for the person's next answer to prompt. Nil where they cancelled it or it waits no longer. The time is the
// person's, so the bound of a control request that asks stands still (daemonPersonWait).
func (self *DaemonHumanInputs) await(prompt *daemonHumanPrompt) *daemonHumanAttempt {
	resume := daemonPersonWait(prompt.ctx)
	defer resume()
	self.stateLock.Lock()
	ready := prompt.ready
	self.stateLock.Unlock()
	select {
	case <-ready:
	case <-prompt.ctx.Done():
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if prompt.declined {
		return nil
	}
	return prompt.attempt
}

// Ends attempt with err, which nil says presence verified. Answers how it ended: only an unverified one leaves prompt
// waiting for another answer. Any other takes it off the list in the same step, so nothing cancels or answers it again
// once its call has the answer.
func (self *DaemonHumanInputs) settle(prompt *daemonHumanPrompt, attempt *daemonHumanAttempt, expired bool, err error) string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	outcome := HumanInputClosed
	switch {
	case prompt.declined || prompt.ctx.Err() != nil:
	case err == nil:
		outcome = HumanInputSubmitted
	case errors.Is(err, ErrHumanInputDeclined) && !expired:
		outcome = HumanInputUnverified
	}
	prompt.attempt = nil
	if outcome == HumanInputUnverified {
		prompt.ready = make(chan struct{})
	} else {
		self.unlistWithLock(prompt)
	}
	attempt.finish(outcome)
	self.changeWithLock()
	return outcome
}

// The dialog's own host: the presence device's checks around this queue, for as many tries as the person needs.
type daemonHumanDevice struct {
	inputs *DaemonHumanInputs
	owner  *Sidecar

	stateLock sync.Mutex
	// the device that issued each proof still good, by the proof's digest
	proofDevices map[[sha256.Size]byte]*humanInputDevice
}

// The host of owner's broker.
func newDaemonHumanDevice(inputs *DaemonHumanInputs, owner *Sidecar) *daemonHumanDevice {
	return &daemonHumanDevice{inputs: inputs, owner: owner, proofDevices: map[[sha256.Size]byte]*humanInputDevice{}}
}

// See HumanInputReadiness. The authenticator must hold a key this device registered, beside the log's own check: a key
// it lost, or another computer's authenticator, answers nothing here. Where the log holds none, the computer's unlock
// answers.
func (self *daemonHumanDevice) HumanInputReady() bool {
	if provider := self.inputs.provider(); provider != nil {
		if _, err := self.owner.heldPresenceKey(provider); err == nil {
			return (&humanInputDevice{owner: self.owner}).HumanInputReady()
		}
	}
	return (&humanInputDevice{owner: self.owner, unlock: self.unlock(nil)}).unlockReady()
}

// The computer's unlock, which tells refused why the person did not unlock.
func (self *daemonHumanDevice) unlock(refused func(reason PersonUnlockReason)) humanInputUnlock {
	return &humanInputDeskUnlock{owner: self.owner, desk: self.inputs.unlock, refused: refused}
}

// Lists the request once the device's own standing is checked, and verifies each answer's presence. Only Cancel, the
// request's end or a verified answer returns.
func (self *daemonHumanDevice) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	var prompt *daemonHumanPrompt
	defer func() { self.inputs.close(prompt) }()
	for {
		var attempt *daemonHumanAttempt
		device := &humanInputDevice{owner: self.owner}
		device.unlock = &daemonHumanUnlock{humanInputUnlock: self.unlock(func(reason PersonUnlockReason) { attempt.refused = reason }),
			attempt: func() *daemonHumanAttempt { return attempt }}
		device.dialog = func(ctx context.Context, shown *HumanInputRequest) (*HumanInputAnswer, error) {
			if shown.NoPresence {
				// more values than one unlock confirms: the call is refused at once, as where nothing confirms
				return nil, ErrHumanInputNotHere
			}
			if prompt == nil {
				prompt = self.inputs.open(ctx, shown)
			}
			if attempt = self.inputs.await(prompt); attempt == nil {
				return nil, ErrHumanInputDeclined
			}
			return attempt.answer, nil
		}
		device.check = func(message []byte) (*bridge.WebAuthnEvidence, error) {
			provider := self.inputs.provider()
			if provider == nil {
				return nil, ErrPresenceUnavailable
			}
			return newPresencePromptWithin(attempt.ctx, self.owner, provider)(message)
		}
		answer, err := device.Prompt(ctx, request)
		if attempt == nil {
			return nil, err
		}
		expired := request.NotAfterMs <= self.owner.clock.Now().UnixMilli()
		switch self.inputs.settle(prompt, attempt, expired, err) {
		case HumanInputSubmitted:
			self.keepProof(ctx, device, answer.Proof)
			return answer, nil
		case HumanInputUnverified:
			continue
		}
		answer.clear()
		if err == nil {
			err = ErrHumanInputDeclined
		}
		return nil, err
	}
}

// The computer's unlock for the answer under way: a caller that leaves takes the prompt with its answer.
type daemonHumanUnlock struct {
	humanInputUnlock
	attempt func() *daemonHumanAttempt
}

// See humanInputUnlock.
func (self *daemonHumanUnlock) ask(ctx context.Context, request *HumanInputRequest) error {
	return self.humanInputUnlock.ask(self.attempt().ctx, request)
}

// Remembers which device issued proof until it is verified or ctx ends.
func (self *daemonHumanDevice) keepProof(ctx context.Context, device *humanInputDevice, proof []byte) {
	digest := sha256.Sum256(proof)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.proofDevices[digest] = device
	context.AfterFunc(ctx, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.proofDevices, digest)
	})
}

// Verifies proof with the device that issued it, once.
func (self *daemonHumanDevice) Verify(ctx context.Context, deviceId Id, transcript []byte, proof []byte) error {
	digest := sha256.Sum256(proof)
	self.stateLock.Lock()
	device := self.proofDevices[digest]
	delete(self.proofDevices, digest)
	self.stateLock.Unlock()
	if device == nil {
		return ErrHumanInputUnavailable
	}
	return device.Verify(ctx, deviceId, transcript, proof)
}

// human.pending's params.
type DaemonHumanPendingParams struct {
	Network string `json:"network,omitempty"`
	// The cursor of the last reply taken, empty for none yet, which answers at once.
	After string `json:"after,omitempty"`
	// How long to wait for a change past After, in milliseconds, up to the queue's own bound. Zero answers at once.
	WaitMs int64 `json:"wait_ms,omitempty"`
}

// One request as its dialog shows it.
type DaemonHumanRequest struct {
	Request HumanInputRequest `json:"request"`
	// The request's unsigned names, which its own JSON leaves out: the agent's, the device's and the ones already saved.
	AgentName  string   `json:"agent_name,omitempty"`
	DeviceName string   `json:"device_name,omitempty"`
	SavedNames []string `json:"saved_names,omitempty"`
	// HumanInputRequest's SavedFor and Resembles, which its own JSON leaves out too.
	SavedFor  map[string]string `json:"saved_for,omitempty"`
	Resembles string            `json:"resembles,omitempty"`
	// An answer waits on the person's presence.
	Answering bool `json:"answering,omitempty"`
	// HumanInputRequest's Once.
	Once bool `json:"once,omitempty"`
}

// The request with its names in place, as a dialog draws and submits it.
func (self *DaemonHumanRequest) Shown() *HumanInputRequest {
	shown := self.Request
	shown.Fields = slices.Clone(self.Request.Fields)
	shown.AgentName, shown.DeviceName, shown.SavedNames = self.AgentName, self.DeviceName, slices.Clone(self.SavedNames)
	shown.SavedFor, shown.Resembles = maps.Clone(self.SavedFor), self.Resembles
	shown.Once = self.Once
	return &shown
}

// human.pending's reply: what waits for the person here, oldest first.
type DaemonHumanPending struct {
	Cursor   string                `json:"cursor"`
	Requests []*DaemonHumanRequest `json:"requests"`
	// The requests past the reply's bound.
	MoreCount int `json:"more_count,omitempty"`
}

// human.submit's params. Its values are the person's, for the one request shown.
type DaemonHumanSubmitParams struct {
	Network string            `json:"network,omitempty"`
	Shown   HumanInputRequest `json:"shown"`
	Values  [][]byte          `json:"values"`
	Uses    []string          `json:"uses"`
}

// A secret no reply carries.
func (self *DaemonHumanSubmitParams) daemonSecret() {}

// How the submit ended, one of HumanInputSubmitted and the ones beside it.
type DaemonHumanSubmitted struct {
	Outcome string `json:"outcome"`
	// Why the person did not unlock this computer, for one that is unverified and whose unlock confirms.
	Refused PersonUnlockReason `json:"refused,omitempty"`
}

// human.decline's params.
type DaemonHumanDeclineParams struct {
	Network   string `json:"network,omitempty"`
	RequestId Id     `json:"request_id"`
}

// Whether the call that asked was still waiting, and so ends declined.
type DaemonHumanDeclined struct {
	Declined bool `json:"declined"`
}

// What waits now, and the channel the next change closes.
func (self *DaemonHumanInputs) read() (*DaemonHumanPending, chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reply := &DaemonHumanPending{
		Cursor:   self.queueId.String() + daemonEventsCursorSeparator + strconv.FormatUint(self.sequence, 10),
		Requests: []*DaemonHumanRequest{},
	}
	byteCount := 0
	for _, prompt := range self.prompts {
		if prompt.declined || prompt.ctx.Err() != nil {
			continue
		}
		view := &DaemonHumanRequest{
			Request: prompt.request, AgentName: prompt.request.AgentName, DeviceName: prompt.request.DeviceName,
			SavedNames: prompt.request.SavedNames, SavedFor: prompt.request.SavedFor, Resembles: prompt.request.Resembles, Answering: prompt.attempt != nil,
			Once: prompt.request.Once,
		}
		encoded, err := json.Marshal(view)
		if err != nil || 0 < reply.MoreCount || 0 < len(reply.Requests) && self.settings.ReplyByteCount < byteCount+len(encoded) {
			reply.MoreCount += 1
			continue
		}
		byteCount += len(encoded)
		reply.Requests = append(reply.Requests, view)
	}
	return reply, self.changed
}

// What waits, once it moved past after (see the file's comment). sessionDone, which nil never closes, ends the wait.
func (self *DaemonHumanInputs) pending(ctx context.Context, sessionDone <-chan struct{}, after string, waitMs int64) (*DaemonHumanPending, error) {
	wait := time.Duration(min(max(0, waitMs), self.settings.WaitTimeout.Milliseconds())) * time.Millisecond
	var timeout <-chan time.Time
	for {
		reply, changed := self.read()
		if reply.Cursor != after || wait <= 0 {
			return reply, nil
		}
		if timeout == nil {
			timeout = self.clock.After(wait)
		}
		select {
		case <-changed:
		case <-timeout:
			return reply, nil
		case <-sessionDone:
			return nil, errDaemonEventsSessionEnded
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Hands the person's answer to the call that shows exactly shown, and waits for their presence. The answer's buffers are
// copies, erased with it.
func (self *DaemonHumanInputs) submit(ctx context.Context, sessionDone <-chan struct{}, shown *HumanInputRequest, values [][]byte, uses []string) (*DaemonHumanSubmitted, error) {
	answer := &HumanInputAnswer{Uses: slices.Clone(uses)}
	for _, value := range values {
		answer.Values = append(answer.Values, bytes.Clone(value))
	}
	attempt, outcome, err := func() (*daemonHumanAttempt, string, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		prompt := self.promptWithLock(shown.RequestId)
		if prompt == nil {
			return nil, HumanInputClosed, nil
		}
		if prompt.attempt != nil {
			return nil, HumanInputAnswering, nil
		}
		waiting, err := prompt.request.Approval(uses)
		if err != nil {
			return nil, "", ErrHumanInputField
		}
		read, err := shown.Approval(uses)
		if err != nil || !bytes.Equal(waiting, read) || !humanInputDialogAnswer(&prompt.request, answer) {
			// not the request this queue showed, or an answer its dialog cannot give
			return nil, "", ErrHumanInputField
		}
		attempt := &daemonHumanAttempt{answer: answer, done: make(chan struct{})}
		attempt.ctx, attempt.cancel = context.WithCancel(prompt.ctx)
		prompt.attempt = attempt
		close(prompt.ready)
		self.changeWithLock()
		return attempt, "", nil
	}()
	if attempt == nil {
		answer.clear()
		if err != nil {
			return nil, err
		}
		return &DaemonHumanSubmitted{Outcome: outcome}, nil
	}
	resume := daemonPersonWait(ctx)
	defer resume()
	select {
	case <-attempt.done:
	case <-sessionDone:
		attempt.cancel()
		return nil, errDaemonEventsSessionEnded
	case <-ctx.Done():
		attempt.cancel()
		return nil, ctx.Err()
	}
	reply := &DaemonHumanSubmitted{Outcome: attempt.outcome}
	if reply.Outcome == HumanInputUnverified {
		reply.Refused = attempt.refused
	}
	return reply, nil
}

// The request of requestId while it waits for the person.
func (self *DaemonHumanInputs) promptWithLock(requestId Id) *daemonHumanPrompt {
	index := slices.IndexFunc(self.prompts, func(prompt *daemonHumanPrompt) bool {
		return prompt.request.RequestId == requestId && !prompt.declined && prompt.ctx.Err() == nil
	})
	if index < 0 {
		return nil
	}
	return self.prompts[index]
}

// Cancels the one call of requestId, and an answer to it that still waits on the person's presence.
func (self *DaemonHumanInputs) decline(requestId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	prompt := self.promptWithLock(requestId)
	if prompt == nil {
		return false
	}
	prompt.declined = true
	if prompt.attempt != nil {
		prompt.attempt.cancel()
	} else {
		close(prompt.ready)
	}
	self.changeWithLock()
	return true
}

// The queue of the network a call names, or why this daemon has none for it.
func daemonHumanInputsOf(call *DaemonCall) (*DaemonHumanInputs, error) {
	if host, ok := call.Sidecar.host.(DaemonHumanInputHost); ok {
		if inputs := host.DaemonHumanInputs(); inputs != nil {
			return inputs, nil
		}
	}
	return nil, ErrHumanInputUnavailable
}

// The person's methods over each network's queue (see the file's comment). underHarness answers whether a harness
// process is among the caller's ancestors.
func DaemonHumanInputMethods(underHarness func(context.Context, *DaemonCall) bool) []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    HumanInputsMethodPending,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, false); err != nil {
					return nil, err
				}
				params := &DaemonHumanPendingParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				inputs, err := daemonHumanInputsOf(call)
				if err != nil {
					return nil, err
				}
				return inputs.pending(ctx, call.SessionDone, params.After, params.WaitMs)
			},
		},
		{
			Name:    HumanInputsMethodSubmit,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				defer clear(call.Params)
				if err := redactionsPersonCall(ctx, call, underHarness, true); err != nil {
					return nil, err
				}
				params := &DaemonHumanSubmitParams{}
				defer func() {
					for _, value := range params.Values {
						clear(value)
					}
				}()
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				inputs, err := daemonHumanInputsOf(call)
				if err != nil {
					return nil, err
				}
				return inputs.submit(ctx, call.SessionDone, &params.Shown, params.Values, params.Uses)
			},
		},
		{
			Name:    HumanInputsMethodDecline,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				if err := redactionsPersonCall(ctx, call, underHarness, true); err != nil {
					return nil, err
				}
				params := &DaemonHumanDeclineParams{}
				if err := harnessDaemonParams(call, params); err != nil {
					return nil, err
				}
				inputs, err := daemonHumanInputsOf(call)
				if err != nil {
					return nil, err
				}
				return &DaemonHumanDeclined{Declined: inputs.decline(params.RequestId)}, nil
			},
		},
	}
}
