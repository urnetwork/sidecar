//go:build !ios_extension && !sidecar_http

// ur.io's private input (DESIGN-COMPUTE §37.15, §37.18, §37.20, QD-2000; DESIGN.md §18.8's key origin; T42): ur's own
// masked dialog where the person is at ur.io, for a call of the page's own Harness that needs a human-only input.
//
//	where     the dialog is drawn in the key origin's own frame (mmm's sidecar.ur.io/v1/loader.js), over the ur.io page
//	          that frames it. What the person types goes from that frame to this Worker on their own port and nowhere
//	          else: ur.io's page is told only that a dialog is open, never its request or a value, and no value is
//	          broadcast to the network's other tabs. The frame's operations are its own, and it refuses them from a page
//	shown     one dialog at a time, whole (PageHumanInputDialog): the agent's name, its run's task, the exact call with
//	          its stand-ins, where the value goes with every warning, a tainted run's warning, and each field
//	submit    human_input_answer holds one value for each new field, and takes this browser's own presence key: its reply
//	          is the ceremony the protected top-level page runs on the person's click (page_member_presence.go), whose
//	          evidence countersigns exactly this request (human_presence.go). A ceremony that fails, runs out or is
//	          dismissed sends nothing and declines nothing: the values are cleared, and the dialog asks again until the
//	          call's own deadline
//	decline   human_input_decline alone declines: it fails that call, which reads "declined", and wins over a ceremony
//	          still under way
//	ends      with the page, its sign-out, or this device's enrollment or admission: the call ends with nothing
//	          supplied, and its record says that it ended, since the person declined nothing
//	ready     only while the page stands as the member's own approval-capable device and this browser holds a live
//	          presence key of it. Otherwise the call is refused at once, naming one of the person's devices that can
//	          answer (Sidecar.humanInputRefusal), and no dialog opens
//
// Entered bytes stay in this Worker's memory and enter no event, log, reply or proof: the decoded copies are cleared once
// the broker holds its own, and the broker's with its call, its run, this enrollment or the page. Safe for concurrent
// use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The frame's operations. None is a page's.
const (
	PageHumanInputOpView    = "human_input_view"
	PageHumanInputOpAnswer  = "human_input_answer"
	PageHumanInputOpDecline = "human_input_decline"
)

// The kind of the message that carries a changed view to the frame.
const PageHumanInputMessageKind = "human_input"

// A shown dialog's states.
const (
	// The dialog waits for the person.
	PageHumanInputStateAsking = "asking"
	// The person submitted it, and their presence confirms it.
	PageHumanInputStateConfirming = "confirming"
)

// The reply codes, the page Worker's words for them (sdk's sidecarworker views.go), and changed: the dialog named is no
// longer the one shown.
const (
	pageHumanInputCodeInvalid          = "invalid"
	pageHumanInputCodeUnknownOperation = "unknown_operation"
	pageHumanInputCodeUnavailable      = "unavailable"
	pageHumanInputCodeCancelled        = "cancelled"
	pageHumanInputCodeChanged          = "changed"
	pageHumanInputCodeTooLarge         = "too_large"
	pageHumanInputCodeFailed           = "failed"
)

// A request's correlation id's letters: what the page Worker takes, letters, digits, _ and -.
var pageHumanInputRequestIdPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
})

var (
	// A request's shape, or an answer that does not fit the dialog's fields.
	errPageHumanInputRequest = errors.New("private input request invalid")
	// The dialog named is not the one that waits.
	errPageHumanInputChanged = errors.New("the private input dialog changed")
)

// Bounds on what the frame sends.
type PageHumanInputSettings struct {
	// The largest request's JSON: a dialog's values in base64.
	RequestMaxByteCount int
	// The largest correlation id a reply repeats.
	RequestIdMaxByteCount int
}

// A 1 MiB request, the page Worker's bound, past several fields of HumanInputSettings.ValueByteCount, and its 64-byte
// correlation ids.
func DefaultPageHumanInputSettings() *PageHumanInputSettings {
	return &PageHumanInputSettings{RequestMaxByteCount: 1024 * 1024, RequestIdMaxByteCount: 64}
}

// What the page's private input is made on.
type PageHumanInputArgs struct {
	// The page's approval channel, whose presence ceremonies confirm an answer; an error while the page does not stand
	// as the member's own device. Read at each use.
	Approvals func() (*PageApprovalChannel, error)
	// The frame's port a changed view is posted through.
	Port HarnessPagePort
	// Nil takes DefaultPageHumanInputSettings.
	Settings *PageHumanInputSettings
}

// The page's private input dialogs. See the file header.
type PageHumanInput struct {
	args     PageHumanInputArgs
	settings PageHumanInputSettings
	ctx      context.Context
	cancel   context.CancelFunc
	// the broker over an enrollment's own vault, Sidecar.NewHumanInput but in a test
	newInput func(owner *Sidecar, host HumanInputHost) (*HumanInput, error)
	// held by the one call whose dialog, presence and signature are under way
	slot chan struct{}

	stateLock sync.Mutex
	active    *pageHumanInputPrompt
	waiting   int
	revision  uint64
	// the broker of the enrollment it was made for
	owner    *Sidecar
	identity *SidecarIdentity
	input    *HumanInput
}

// Private input for one opened network of a page.
func NewPageHumanInput(args *PageHumanInputArgs) (*PageHumanInput, error) {
	if args == nil || args.Approvals == nil || args.Port == nil {
		return nil, ErrHumanInputUnavailable
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultPageHumanInputSettings()
	}
	if settings.RequestMaxByteCount <= 0 || settings.RequestIdMaxByteCount <= 0 {
		return nil, errInvalidSettings
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &PageHumanInput{args: *args, settings: *settings, ctx: ctx, cancel: cancel, newInput: (*Sidecar).NewHumanInput,
		slot: make(chan struct{}, 1)}, nil
}

// Ends every dialog with its page, supplying nothing, and erases what its runs held.
func (self *PageHumanInput) Close() {
	self.cancel()
	input := func() *HumanInput {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		input := self.input
		self.owner, self.identity, self.input = nil, nil, nil
		return input
	}()
	input.endRuns()
}

// The broker over owner's current enrollment, nil where there is none. A new enrollment erases what the last one's runs
// held.
func (self *PageHumanInput) HumanInputFor(owner *Sidecar) *HumanInput {
	if self == nil || owner == nil || self.ctx.Err() != nil {
		return nil
	}
	identity := owner.currentIdentity()
	if identity == nil {
		return nil
	}
	current := func() *HumanInput {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.owner == owner && connectionStatusIdentityMatches(self.identity, identity) {
			return self.input
		}
		return nil
	}
	if input := current(); input != nil {
		return input
	}
	// opening the vault's store may read it, so no lock is held
	host := &pageHumanInputHost{page: self}
	host.device = &humanInputDevice{owner: owner, dialog: self.dialog, check: self.check}
	input, err := self.newInput(owner, host)
	if err != nil || !connectionStatusIdentityMatches(owner.currentIdentity(), identity) {
		return nil
	}
	kept, retired := func() (*HumanInput, *HumanInput) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ctx.Err() != nil {
			return nil, nil
		}
		if self.owner == owner && connectionStatusIdentityMatches(self.identity, identity) {
			return self.input, nil
		}
		retired := self.input
		self.owner, self.identity, self.input = owner, identity, input
		return input, retired
	}()
	retired.endRuns()
	return kept
}

// The approval channel and the browser's presence behind it, where both can confirm an answer now.
func (self *PageHumanInput) presence(ctx context.Context) (*PageApprovalChannel, pagePresenceHost, error) {
	if err := self.ctx.Err(); err != nil {
		return nil, nil, ErrHumanInputUnavailable
	}
	channel, err := self.args.Approvals()
	if err != nil || channel == nil || channel.ready(ctx) != nil {
		return nil, nil, ErrHumanInputUnavailable
	}
	host, state := channel.presenceState()
	if host == nil || state != PagePresenceReady {
		return nil, nil, ErrHumanInputUnavailable
	}
	return channel, host, nil
}

// The broker's host: the device's own dialog and signature, one call at a time.
type pageHumanInputHost struct {
	page   *PageHumanInput
	device *humanInputDevice
}

var (
	_ HumanInputHost      = (*pageHumanInputHost)(nil)
	_ HumanInputReadiness = (*pageHumanInputHost)(nil)
)

// See the file header's ready row.
func (self *pageHumanInputHost) HumanInputReady() bool {
	_, _, err := self.page.presence(self.page.ctx)
	return err == nil && self.device.HumanInputReady()
}

// Waits for the dialogs ahead of it, then asks until an answer is signed, the person declines, or the call or this device's
// standing ends, holding the slot: the presence check then belongs to exactly this request.
func (self *pageHumanInputHost) Prompt(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	if request == nil {
		return nil, ErrHumanInputUnavailable
	}
	page := self.page
	page.count(1)
	defer page.count(-1)
	select {
	case page.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, ErrHumanInputUnavailable
	case <-page.ctx.Done():
		return nil, ErrHumanInputUnavailable
	}
	defer func() { <-page.slot }()
	// the call checks a signed answer after this returned (humanInputDevice.Verify), so only a prompt with no answer ends
	// this context here: otherwise the call does, or the page's end
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(page.ctx, cancel)
	// nor does a dialog outlive the enrollment it asks for
	remove := self.device.owner.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventState && event.State != SidecarStateOnline && event.State != SidecarStateOffline {
			cancel()
		}
	})
	context.AfterFunc(ctx, func() {
		stop()
		remove()
	})
	prompt := &pageHumanInputPrompt{ctx: ctx}
	prompt.attempt = newPageHumanInputAttempt(ctx)
	page.setActive(prompt)
	defer func() {
		page.setActive(nil)
		page.post()
	}()
	for {
		answer, err := self.device.Prompt(ctx, request)
		declined, again := page.settle(prompt, err, request.NotAfterMs <= self.device.owner.clock.Now().UnixMilli())
		switch {
		case again:
			continue
		case err == nil && !declined:
			return answer, nil
		}
		answer.clear()
		cancel()
		if !declined && errors.Is(err, ErrHumanInputDeclined) {
			// the call, the page or this device's standing ended, and the person declined nothing (§37.17's why)
			return nil, ErrHumanInputUnavailable
		}
		if declined {
			return nil, ErrHumanInputDeclined
		}
		return nil, err
	}
}

// The device's own check of its own signature.
func (self *pageHumanInputHost) Verify(ctx context.Context, deviceId Id, transcript []byte, proof []byte) error {
	return self.device.Verify(ctx, deviceId, transcript, proof)
}

// One call's dialog, between the broker's goroutine and the frame's operations.
type pageHumanInputPrompt struct {
	ctx context.Context
	// under the page's lock: the shown request, nil until the dialog opens; the try under way, a new one each time a
	// ceremony failed; whether the last one failed; and whether the person declined or a signed answer settled it
	request     *HumanInputRequest
	attempt     *pageHumanInputAttempt
	unconfirmed bool
	declined    bool
	answered    bool
}

// One try at a dialog: the frame's answer to it and the ceremony that confirms it.
type pageHumanInputAttempt struct {
	ctx    context.Context
	cancel context.CancelFunc
	// whether the frame answered it, under the page's lock
	taken bool
	// the frame's one answer, nil for a decline
	answers chan *HumanInputAnswer
	// the first step of the answer's presence ceremony
	steps chan pageHumanInputStep
}

// A try that ends with ctx, or once it is canceled.
func newPageHumanInputAttempt(ctx context.Context) *pageHumanInputAttempt {
	ctx, cancel := context.WithCancel(ctx)
	return &pageHumanInputAttempt{ctx: ctx, cancel: cancel, answers: make(chan *HumanInputAnswer, 1), steps: make(chan pageHumanInputStep, 1)}
}

// Where an answer's presence stands, or why it did not start.
type pageHumanInputStep struct {
	step *PagePresenceStep
	err  error
}

// Counts the calls that wait for the person.
func (self *PageHumanInput) count(change int) {
	self.stateLock.Lock()
	self.waiting += change
	self.stateLock.Unlock()
	self.post()
}

// Makes prompt the slot's, nil for none.
func (self *PageHumanInput) setActive(prompt *pageHumanInputPrompt) {
	self.stateLock.Lock()
	self.active = prompt
	self.stateLock.Unlock()
}

// The try under way of the call that holds the slot, nil for none.
func (self *PageHumanInput) current() *pageHumanInputAttempt {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.active == nil {
		return nil
	}
	return self.active.attempt
}

// Ends prompt's try, which came to err. Answers whether the person declined the call meanwhile, and whether the dialog
// asks again: only where they had answered it and their presence did not confirm it, before the call's deadline.
func (self *PageHumanInput) settle(prompt *pageHumanInputPrompt, err error, expired bool) (declined bool, again bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	attempt := prompt.attempt
	attempt.cancel()
	switch {
	case prompt.declined:
		return true, false
	case err == nil:
		prompt.answered = true
	case attempt.taken && errors.Is(err, ErrHumanInputDeclined) && prompt.ctx.Err() == nil && !expired:
		prompt.attempt, prompt.unconfirmed = newPageHumanInputAttempt(prompt.ctx), true
		return false, true
	}
	return false, false
}

// Shows request and waits for the frame's answer: the device's HumanInputDialog.
func (self *PageHumanInput) dialog(ctx context.Context, request *HumanInputRequest) (*HumanInputAnswer, error) {
	attempt := func() *pageHumanInputAttempt {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.active == nil {
			return nil
		}
		self.active.request = request
		return self.active.attempt
	}()
	if attempt == nil {
		return nil, ErrHumanInputUnavailable
	}
	self.post()
	select {
	case answer := <-attempt.answers:
		// the frame clears its fields before the ceremony
		self.post()
		if answer == nil {
			return nil, ErrHumanInputDeclined
		}
		return answer, nil
	case <-ctx.Done():
		self.stateLock.Lock()
		taken := attempt.taken
		attempt.taken = true
		self.stateLock.Unlock()
		if taken {
			// the answer raced the end: its buffers are this call's to clear
			(<-attempt.answers).clear()
		}
		return nil, ErrHumanInputDeclined
	}
}

// Asserts this browser's presence key over message in a ceremony of the page's approval channel, whose first step
// answers the frame's human_input_answer: the device's presence check, which it asks once for each signature.
func (self *PageHumanInput) check(message []byte) (*bridge.WebAuthnEvidence, error) {
	attempt := self.current()
	if attempt == nil {
		return nil, ErrHumanInputUnavailable
	}
	channel, host, err := self.presence(attempt.ctx)
	if err != nil {
		return nil, err
	}
	var evidence *bridge.WebAuthnEvidence
	ended := make(chan error, 1)
	step, err := channel.beginPresence(attempt.ctx, func(ctx context.Context, session *pagePresenceSession) error {
		stop := context.AfterFunc(attempt.ctx, session.cancel)
		defer stop()
		found, err := host.check(session)(message)
		evidence = found
		return err
	}, func(err error) { ended <- err })
	select {
	case attempt.steps <- pageHumanInputStep{step: step, err: err}:
	case <-attempt.ctx.Done():
	}
	if err := <-ended; err != nil {
		return nil, err
	}
	return evidence, nil
}

// What the frame draws.
type PageHumanInputView struct {
	// Raised at each change, so a late message never replaces a newer view.
	Revision uint64 `json:"revision"`
	// The calls waiting for the person, the shown one included.
	Waiting int                   `json:"waiting"`
	Dialog  *PageHumanInputDialog `json:"dialog,omitempty"`
}

// T42's dialog, whole: stand-ins only, never a value. The agent's name, task, call and labels are the agent's own words,
// which the frame shows as text under ur's.
type PageHumanInputDialog struct {
	Request string `json:"request"`
	State   string `json:"state"`
	// The person's last answer was not confirmed, and nothing of it was sent.
	Unconfirmed bool                      `json:"unconfirmed,omitempty"`
	Agent       string                    `json:"agent"`
	AgentName   string                    `json:"agent_name,omitempty"`
	Task        string                    `json:"task,omitempty"`
	Tool        string                    `json:"tool"`
	Call        string                    `json:"call"`
	Tainted     bool                      `json:"tainted,omitempty"`
	Destination PageHumanInputDestination `json:"destination"`
	Fields      []PageHumanInputField     `json:"fields"`
	NotAfterMs  int64                     `json:"not_after_ms"`
}

// Where the dialog's values go, as the person reads it.
type PageHumanInputDestination struct {
	Origin   string `json:"origin"`
	Provider string `json:"provider,omitempty"`
	Label    string `json:"label,omitempty"`
	Egress   string `json:"egress,omitempty"`
	Warning  string `json:"warning,omitempty"`
}

// One field, in the dialog's order. A saved one takes only the confirmation.
type PageHumanInputField struct {
	Kind         string `json:"kind"`
	Label        string `json:"label"`
	Saved        bool   `json:"saved,omitempty"`
	CanUseForRun bool   `json:"can_use_for_run,omitempty"`
	CanSave      bool   `json:"can_save,omitempty"`
}

// The view now.
func (self *PageHumanInput) viewWithLock() *PageHumanInputView {
	view := &PageHumanInputView{Revision: self.revision, Waiting: self.waiting}
	if self.active == nil || self.active.request == nil {
		return view
	}
	request := self.active.request
	view.Dialog = &PageHumanInputDialog{Request: request.RequestId.String(), State: PageHumanInputStateAsking,
		Agent: request.AgentId.String(), AgentName: ApprovalPrintable(request.AgentName), Task: ApprovalPrintable(request.Task),
		Tool: request.Tool, Call: pageHumanInputCall(request.Call), Tainted: request.Tainted, NotAfterMs: request.NotAfterMs,
		Destination: PageHumanInputDestination{Origin: ApprovalPrintable(request.Destination.Origin),
			Provider: ApprovalPrintable(request.Destination.Provider), Label: ApprovalPrintable(request.Destination.Label),
			Egress: ApprovalPrintable(request.Destination.Egress), Warning: ApprovalPrintable(request.Destination.Warning)}}
	if self.active.attempt.taken {
		view.Dialog.State = PageHumanInputStateConfirming
	} else {
		view.Dialog.Unconfirmed = self.active.unconfirmed
	}
	for _, field := range request.Fields {
		view.Dialog.Fields = append(view.Dialog.Fields, PageHumanInputField{Kind: field.Kind, Label: ApprovalPrintable(field.Label),
			Saved: field.Saved, CanUseForRun: request.CanUseForRun(field), CanSave: request.CanSave(field)})
	}
	return view
}

// The exact call's lines, each printable: the line ends are the call's own, between its target and its body.
func pageHumanInputCall(call string) string {
	lines := strings.Split(call, "\n")
	for i, line := range lines {
		lines[i] = ApprovalPrintable(line)
	}
	return strings.Join(lines, "\n")
}

// Posts the changed view to the frame.
func (self *PageHumanInput) post() {
	view := func() *PageHumanInputView {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.revision += 1
		return self.viewWithLock()
	}()
	message, err := json.Marshal(struct {
		Kind string              `json:"kind"`
		View *PageHumanInputView `json:"view"`
	}{Kind: PageHumanInputMessageKind, View: view})
	if err != nil {
		return
	}
	self.args.Port.Post(message)
}

// A request from the frame. Every field is one an operation reads; any other is refused.
type pageHumanInputRequest struct {
	Id        string `json:"id"`
	Operation string `json:"op"`
	// The dialog answered or declined.
	Request string `json:"request,omitempty"`
	// One for each of the dialog's fields, in its order.
	Answers []pageHumanInputRequestAnswer `json:"answers,omitempty"`
}

// One field's answer: its bytes, empty for a saved field, and how they may be held after the call.
type pageHumanInputRequestAnswer struct {
	Value []byte `json:"value,omitempty"`
	Use   string `json:"use,omitempty"`
}

// Clears the entered bytes this request still holds.
func (self *pageHumanInputRequest) clear() {
	for _, answer := range self.Answers {
		clear(answer.Value)
	}
}

// A reply to the frame.
type pageHumanInputReply struct {
	Id           string              `json:"id"`
	Ok           bool                `json:"ok"`
	Code         string              `json:"code,omitempty"`
	HumanInput   *PageHumanInputView `json:"human_input,omitempty"`
	PresenceStep *PagePresenceStep   `json:"presence_step,omitempty"`
}

// Whether op is one of the frame's.
func PageHumanInputOperation(op string) bool {
	return op == PageHumanInputOpView || op == PageHumanInputOpAnswer || op == PageHumanInputOpDecline
}

// Whether a reply may repeat id.
func (self *PageHumanInput) readableId(id string) bool {
	return len(id) <= self.settings.RequestIdMaxByteCount && pageHumanInputRequestIdPattern().MatchString(id)
}

// Answers one request's JSON with its reply's JSON.
func (self *PageHumanInput) HandleJson(ctx context.Context, requestJson []byte) []byte {
	reply := self.handle(ctx, requestJson)
	encoded, err := json.Marshal(reply)
	if err != nil {
		encoded, _ = json.Marshal(&pageHumanInputReply{Id: reply.Id, Code: pageHumanInputCodeFailed})
	}
	return encoded
}

// The reply to one request.
func (self *PageHumanInput) handle(ctx context.Context, requestJson []byte) *pageHumanInputReply {
	if self.settings.RequestMaxByteCount < len(requestJson) {
		return &pageHumanInputReply{Code: pageHumanInputCodeTooLarge}
	}
	request := &pageHumanInputRequest{}
	defer request.clear()
	decoder := json.NewDecoder(bytes.NewReader(requestJson))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(request); err != nil || decoder.More() || !self.readableId(request.Id) {
		partial := &struct {
			Id string `json:"id"`
		}{}
		if json.Unmarshal(requestJson, partial) != nil || !self.readableId(partial.Id) {
			partial.Id = ""
		}
		return &pageHumanInputReply{Id: partial.Id, Code: pageHumanInputCodeInvalid}
	}
	reply := &pageHumanInputReply{Id: request.Id}
	var err error
	switch {
	case !PageHumanInputOperation(request.Operation):
		reply.Code = pageHumanInputCodeUnknownOperation
		return reply
	case request.Operation == PageHumanInputOpView:
		if request.Request != "" || request.Answers != nil {
			err = errPageHumanInputRequest
			break
		}
		self.stateLock.Lock()
		reply.HumanInput = self.viewWithLock()
		self.stateLock.Unlock()
	case request.Operation == PageHumanInputOpAnswer:
		reply.PresenceStep, err = self.answer(ctx, request)
	default:
		if request.Answers != nil {
			err = errPageHumanInputRequest
			break
		}
		err = self.decline(request.Request)
	}
	if err != nil {
		reply.Code = pageHumanInputCode(err)
		return reply
	}
	reply.Ok = true
	return reply
}

// The code a refusal answers.
func pageHumanInputCode(err error) string {
	switch {
	case errors.Is(err, errPageHumanInputRequest):
		return pageHumanInputCodeInvalid
	case errors.Is(err, errPageHumanInputChanged):
		return pageHumanInputCodeChanged
	case errors.Is(err, ErrHumanInputDeclined), errors.Is(err, ErrPagePresenceSession), errors.Is(err, context.Canceled):
		return pageHumanInputCodeCancelled
	case errors.Is(err, ErrHumanInputUnavailable), errors.Is(err, ErrPagePresenceBusy), errors.Is(err, ErrPresenceNoKey):
		return pageHumanInputCodeUnavailable
	}
	return pageHumanInputCodeFailed
}

// The shown dialog named requestId, while it waits for the person.
func (self *PageHumanInput) shownWithLock(requestId string) (*pageHumanInputPrompt, error) {
	id, err := ParseId(requestId)
	if err != nil {
		return nil, errPageHumanInputRequest
	}
	prompt := self.active
	if prompt == nil || prompt.request == nil || prompt.request.RequestId != id || prompt.declined || prompt.answered || prompt.ctx.Err() != nil {
		return nil, errPageHumanInputChanged
	}
	return prompt, nil
}

// Gives the shown dialog the person's answer, for the try it returns. One that does not fit its fields leaves it open.
func (self *PageHumanInput) take(requestId string, answer *HumanInputAnswer) (*pageHumanInputAttempt, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	prompt, err := self.shownWithLock(requestId)
	if err != nil {
		return nil, err
	}
	attempt := prompt.attempt
	if attempt.taken {
		return nil, errPageHumanInputChanged
	}
	if !humanInputDialogAnswer(prompt.request, answer) {
		return nil, errPageHumanInputRequest
	}
	attempt.taken = true
	attempt.answers <- answer
	return attempt, nil
}

// human_input_decline: the person's Cancel, which fails the call and ends a ceremony under way.
func (self *PageHumanInput) decline(requestId string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	prompt, err := self.shownWithLock(requestId)
	if err != nil {
		return err
	}
	prompt.declined = true
	attempt := prompt.attempt
	if !attempt.taken {
		attempt.taken = true
		attempt.answers <- nil
	}
	attempt.cancel()
	return nil
}

// human_input_answer: the person's values, answered with the presence ceremony that confirms them. Nothing is taken
// while this page could not confirm it, so the dialog stays open for another try.
func (self *PageHumanInput) answer(ctx context.Context, request *pageHumanInputRequest) (*PagePresenceStep, error) {
	if self.current() == nil {
		return nil, errPageHumanInputChanged
	}
	channel, _, err := self.presence(ctx)
	if err != nil {
		return nil, err
	}
	if channel.presenceRunning() {
		return nil, ErrPagePresenceBusy
	}
	answer := &HumanInputAnswer{}
	for _, field := range request.Answers {
		// the broker's to clear, as the request's own are this call's
		answer.Values = append(answer.Values, bytes.Clone(field.Value))
		answer.Uses = append(answer.Uses, field.Use)
	}
	attempt, err := self.take(request.Request, answer)
	if err != nil {
		answer.clear()
		return nil, err
	}
	select {
	case started := <-attempt.steps:
		return started.step, started.err
	case <-attempt.ctx.Done():
		return nil, ErrHumanInputUnavailable
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
