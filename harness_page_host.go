//go:build !ios_extension && !sidecar_http

// ur.io's page host (DESIGN-COMPUTE §7.5's ur.io's Harness, §7.6, §7.7, §7.8; CO-47, CO-48, D-HARN-15; HARN-M13-04):
// the seam the bot tab on ur.io's pages binds, in the key origin's page Worker, a full member device, which runs the
// apps' Harness. The page's screens are DESIGN-UI.md's, so none is built here: this is what they call and hear.
//
//	harness_agent      {agent?, name?, model?, task?}: the open agent of that id, else the open one of that name, else a
//	                   new agent of the local profile on model. With a type of work and no model it runs the person's
//	                   pick for that type, its mentor or fallback included, and with neither the catalog's recommended
//	                   model. A model given for an open agent is a SetModel. Answers the agent's view
//	harness_models     {task, all?}: the picker for that type of work, from the release and the policy this Worker
//	                   verified (§40.16), as the apps' Models().Picker answers it
//	harness_pick       {task, combination}: the person's pick for that type, kept in their vault as the apps keep it.
//	                   An empty combination forgets it. A row whose second model asks for its disclosure to be read is
//	                   refused until the person acknowledged it, on this page (page_disclosures.go) or on one of their
//	                   devices: a pick itself acknowledges nothing (D-HARN-10)
//	harness_remote {remote}: one closed person operation on a view owned by this Worker (QD-2095). A refused preview or
//	                   registration of this browser's SSH key says why in its message, as the apps and ur do (QD-2100)
//	harness_remote_list {}: this member's remote Harnesses from the verified local roster. Opens no link.
//	harness_agents     {}: the open agents' views, each with the dialogs its run waits on, so a page that opens or
//	                   reloads after one was raised shows it too. An agent this page has neither started nor prompted since its Worker
//	                   opened was reopened from the record after its page closed or was discarded (harness_reopen.go):
//	                   it answers stop reason page_closed until the person's next word, which takes it up again
//	harness_prompt     {agent, text, mode}: mode prompt (the default), steer, follow_up or abort
//	harness_respond_ui {agent, response}: the answer to a select, confirm or input of that agent's, or a disclosure's
//	                   decline; a disclosure's acknowledgment is CTRUST's act (page_disclosures.go's disclosure_ack),
//	                   never this (D-HARN-10)
//	harness_close      {agent}: ends the agent's run for good
//	harness_continue   {run, act?, at?, model?, name?}: one of the person's runs read from the vault, another device's
//	                   or this page's, continued (the default), forked or cloned here as a new agent's run that hangs
//	                   from it (§24.7, CTXH-M11-05's SessionContinue, CTXH-M13-02); a continue is refused while the run
//	                   is live elsewhere, a fork never. No enclave is named here: continuing in one is CTXH-M14-01's.
//	                   Answers the new agent's view
//
// Every prompt, steer and follow-up carries the person's origin (§7.10), which only the frame's verified port gives:
// the frame takes a message only from ur.io's own page at its exact origin (mmm's sidecar.ur.io/v1/loader.js), so
// whatever reaches HandleJson is the person's act in the page, and a request that names an origin, or any field not
// listed above, is refused unread. Events reach the page as JSON through the port (HarnessPagePort), every agent's in
// each agent's order, and the person is attached to each run the page names while the page is open, so a run may ask
// them (§7.6): its dialogs, and its approvals, which the run raises as approval_pending and the page decides through
// the page Worker's approval channel (CACL-M13-02), as an approval-capable app does (§7.8).
//
// The host is the Harness's HarnessHost on the page: workspaces are memory (harness_workspace_js.go), the page is no
// phone, and it is in the foreground until the page host closes, after which each running agent stops at its next
// item boundary, as a backgrounded app's does.
//
// Replies carry the page Worker's codes (sdk's sidecarworker), never an error's text, which could name a path or a
// value (I-13). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The page host's operations.
const (
	HarnessPageOpAgent      = "harness_agent"
	HarnessPageOpAgents     = "harness_agents"
	HarnessPageOpRemoteList = "harness_remote_list"
	HarnessPageOpRemote     = "harness_remote"
	HarnessPageOpPrompt     = "harness_prompt"
	HarnessPageOpRespondUi  = "harness_respond_ui"
	HarnessPageOpClose      = "harness_close"
	HarnessPageOpContinue   = "harness_continue"
	HarnessPageOpModels     = "harness_models"
	HarnessPageOpPick       = "harness_pick"
)

// The stop reason harness_agents answers for a run reopened after its page closed or was discarded (§7.5): stopped
// at its last item boundary, durable in the record, until the person's next word.
const HarnessStopPageClosed = "page_closed"

// The reply codes, the page Worker's words for them (sdk's sidecarworker views.go).
const (
	harnessPageCodeInvalid          = "invalid"
	harnessPageCodeUnknownOperation = "unknown_operation"
	harnessPageCodeUnavailable      = "unavailable"
	harnessPageCodeNotFound         = "not_found"
	harnessPageCodeTooLarge         = "too_large"
	harnessPageCodeUnverified       = "unverified"
	harnessPageCodeFailed           = "failed"
)

// What an event message's kind says.
const harnessPageEventKind = "harness_event"

// A request's correlation id's letters: what the page Worker takes, letters, digits, _ and -.
var harnessPageRequestIdPattern = &lazyRegexp{expression: `^[A-Za-z0-9_-]+$`}

var (
	// The page host has closed with its page.
	ErrHarnessPageClosed = errors.New("the page host has closed")
)

// The frame's verified port, as the page host posts to ur.io's page through it: the page Worker's, which only the
// key origin's frame reaches, and that frame only from ur.io's page at its exact origin.
type HarnessPagePort interface {
	// Posts one message's JSON to the page. It must not block on the page.
	Post(message []byte)
}

// One frame and its own remote views. Closing the host releases every view.
type HarnessPageRemote interface {
	Call(context.Context, json.RawMessage) (any, error)
	Close()
}

// What a page host is made on.
type HarnessPageHostArgs struct {
	Harness *Harness
	Port    HarnessPagePort
	// The page Worker's continuer over its record's session reader and this Harness (Sidecar.SessionContinue), read
	// at each harness_continue; nil answers harness_continue unavailable.
	Continue func() (*SessionContinue, error)
	// Files what this browser's record still holds before harness_continue reads the run, so that a chat whose tab was
	// lost goes on with the last words that tab kept (DESIGN-COMPUTE §24.7). Nil files nothing; an error is logged, and
	// the run is read as it is filed.
	File func(ctx context.Context) error
	// The current member and its roster are resolved in the Worker.
	Remote     HarnessPageRemote
	RemoteList func(context.Context) (*RemoteHarnessList, error)
	// An invalidation carries no names. The page must read again.
	WatchRemote func(func()) func()
	// The Worker's own Sidecar's picker and its person's picks (Sidecar.InferTaskPicker, SetInferTaskPick); nil
	// answers their operations unavailable.
	Picker  func(ctx context.Context, task string, showAll bool) (*InferPicker, error)
	SetPick func(ctx context.Context, task string, combination string) error
}

// ur.io's page host. See the file header.
type HarnessPageHost struct {
	harness    *Harness
	port       HarnessPagePort
	settings   *HarnessSettings
	continues  func() (*SessionContinue, error)
	file       func(ctx context.Context) error
	remote     HarnessPageRemote
	remoteList func(context.Context) (*RemoteHarnessList, error)
	picker     func(ctx context.Context, task string, showAll bool) (*InferPicker, error)
	setPick    func(ctx context.Context, task string, combination string) error

	stateLock sync.Mutex
	closed    bool
	// the agents this page started or prompted since its Worker opened
	taken map[Id]bool
	// the person's attachment to each run the page named, ended as the page host closes
	detaches map[Id]func()
	// ends the event subscription
	unsubscribe func()
}

var _ HarnessHost = (*HarnessPageHost)(nil)

// A page host on args' Harness, set as its host, posting every agent's events to args' port.
func NewHarnessPageHost(args *HarnessPageHostArgs) (*HarnessPageHost, error) {
	if args == nil || args.Harness == nil || args.Port == nil {
		return nil, fmt.Errorf("%w: a page host needs the Harness and the frame's port", ErrHarnessSpecInvalid)
	}
	host := &HarnessPageHost{
		harness:    args.Harness,
		port:       args.Port,
		settings:   args.Harness.Settings(),
		continues:  args.Continue,
		file:       args.File,
		remoteList: args.RemoteList,
		remote:     args.Remote,
		picker:     args.Picker,
		setPick:    args.SetPick,
		taken:      map[Id]bool{},
		detaches:   map[Id]func(){},
	}
	unsubscribe := args.Harness.Subscribe(host.postEvent)
	var unwatch func()
	if args.WatchRemote != nil && args.RemoteList != nil {
		unwatch = args.WatchRemote(func() {
			if host.Foreground() {
				host.port.Post([]byte(`{"kind":"harness_event","event":{"type":"remote_harnesses_changed"}}`))
			}
		})
	}
	host.unsubscribe = func() {
		if args.Remote != nil {
			args.Remote.Close()
		}
		if unsubscribe != nil {
			unsubscribe()
		}
		if unwatch != nil {
			unwatch()
		}
	}
	args.Harness.SetHost(host)
	return host, nil
}

// None: the browser's workspaces are memory.
func (self *HarnessPageHost) WorkspaceDirectory() string {
	return ""
}

// A page is no phone: its cap is the browser's (harness_workspace_js.go).
func (self *HarnessPageHost) Mobile() bool {
	return false
}

// While the page host is open.
func (self *HarnessPageHost) Foreground() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.closed
}

// Closes the page host with its page: no event is posted from now on, the person's attachments end, and each running
// agent stops at its next item boundary. The Harness keeps its runs, which the record holds.
func (self *HarnessPageHost) Close() {
	detaches, unsubscribe := func() ([]func(), func()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, nil
		}
		self.closed = true
		detaches := []func(){}
		for _, detach := range self.detaches {
			detaches = append(detaches, detach)
		}
		self.detaches = map[Id]func(){}
		return detaches, self.unsubscribe
	}()
	if unsubscribe != nil {
		unsubscribe()
	}
	for _, detach := range detaches {
		detach()
	}
}

// One event, posted to the page whole, or as a stub past PageEventMaxByteCount.
func (self *HarnessPageHost) postEvent(event *HarnessEvent) {
	if !self.Foreground() {
		return
	}
	encoded, err := json.Marshal(event)
	if err != nil || self.settings.PageEventMaxByteCount < len(encoded) {
		stub := &harnessPageEventStub{Type: event.Type, Agent: event.Agent, Seq: event.Seq, Stub: true, ByteCount: len(encoded)}
		if encoded, err = json.Marshal(stub); err != nil {
			return
		}
	}
	message, err := json.Marshal(&harnessPageEventMessage{Kind: harnessPageEventKind, Event: encoded})
	if err != nil {
		return
	}
	self.port.Post(message)
}

// An event too large to post whole, as the page receives it: what names it and its size.
type harnessPageEventStub struct {
	Type      HarnessEventType `json:"type"`
	Agent     string           `json:"agent"`
	Seq       uint64           `json:"seq"`
	Stub      bool             `json:"stub"`
	ByteCount int              `json:"byte_count"`
}

// An event as the page receives it.
type harnessPageEventMessage struct {
	Kind  string          `json:"kind"`
	Event json.RawMessage `json:"event"`
}

// This list reads local registration and cached observations without a new dial.
type harnessPagePassiveRoster struct{}

// Only the three exact keys are accepted. In particular the page cannot
// append properties of a local request even with a zero or null value.
func harnessPageRemoteEnvelope(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	keys := map[string]bool{"id": true, "op": true, "remote": true}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		var value json.RawMessage
		if err != nil || !ok || !keys[name] || d.Decode(&value) != nil {
			return false
		}
		delete(keys, name)
	}
	end, err := d.Token()
	return err == nil && end == json.Delim('}') && len(keys) == 0 && json.Valid(raw)
}

// A request from the page. Every field is one an operation reads; any other is refused.
type harnessPageRequest struct {
	Id        string                 `json:"id"`
	Operation string                 `json:"op"`
	Remote    json.RawMessage        `json:"remote,omitempty"`
	Agent     string                 `json:"agent,omitempty"`
	Name      string                 `json:"name,omitempty"`
	Model     string                 `json:"model,omitempty"`
	Text      string                 `json:"text,omitempty"`
	Mode      string                 `json:"mode,omitempty"`
	Response  *harnessPageUiResponse `json:"response,omitempty"`
	// harness_continue's
	Run string `json:"run,omitempty"`
	At  string `json:"at,omitempty"`
	Act string `json:"act,omitempty"`
	// harness_models' and harness_pick's, the type a new agent's too. A pick names its combination even to forget one.
	Task        string  `json:"task,omitempty"`
	All         bool    `json:"all,omitempty"`
	Combination *string `json:"combination,omitempty"`
}

// Whether the request carries nothing of the picker's beside a type of work.
func (self *harnessPageRequest) plain() bool {
	return !self.All && self.Combination == nil
}

// Whether the request names an agent, or anything for one.
func (self *harnessPageRequest) forAgent() bool {
	return self.Agent != "" || self.Name != "" || self.Model != "" || self.Text != "" || self.Mode != "" || self.Response != nil
}

// A dialog's answer as the page sends it: never an acknowledgment, which the page cannot set.
type harnessPageUiResponse struct {
	Id        string  `json:"id"`
	Value     *string `json:"value,omitempty"`
	Confirmed *bool   `json:"confirmed,omitempty"`
	Cancelled bool    `json:"cancelled,omitempty"`
}

// A reply to the page.
type harnessPageReply struct {
	Id   string `json:"id"`
	Ok   bool   `json:"ok"`
	Code string `json:"code,omitempty"`
	// Why a refused registration of this browser's SSH key was refused, in the apps' words.
	Message string `json:"message,omitempty"`
	Harness any    `json:"harness,omitempty"`
}

// A refusal whose words the page may have beside its code. Any other error's text stays in the Worker, since the page is
// of another origin than the keys.
type harnessPageRefusal struct {
	message string
	err     error
}

// The refusal's own text, for the Worker's log alone.
func (self *harnessPageRefusal) Error() string {
	return self.err.Error()
}

// What was refused, which decides the code.
func (self *harnessPageRefusal) Unwrap() error {
	return self.err
}

// An agent as the page sees it.
type HarnessPageAgentView struct {
	Agent string `json:"agent"`
	Name  string `json:"name"`
	Run   string `json:"run"`
	Model string `json:"model"`
	// The strength its run started with, which the run's details name (§42.16).
	Strength HarnessStrength `json:"harness,omitempty"`
	Created  bool            `json:"created,omitempty"`
	Running  bool            `json:"running"`
	// page_closed for a run reopened after its page closed, until the person's next word; empty otherwise.
	StopReason string `json:"stop_reason,omitempty"`
	// What that run waits on, in words, beside its stop reason.
	Waits string `json:"waits,omitempty"`
	// The dialogs the run waits on (§7.6), as their ui_request events carried them.
	Dialogs []*HarnessUiRequest `json:"dialogs,omitempty"`
}

// harness_prompt's answer.
type HarnessPagePromptView struct {
	// started, queued or aborted, harness.prompt's words
	Disposition string `json:"disposition"`
}

// Whether op is one of the page host's.
func HarnessPageOperation(op string) bool {
	switch op {
	case HarnessPageOpAgent, HarnessPageOpAgents, HarnessPageOpRemoteList, HarnessPageOpRemote, HarnessPageOpPrompt, HarnessPageOpRespondUi, HarnessPageOpClose,
		HarnessPageOpContinue, HarnessPageOpModels, HarnessPageOpPick:
		return true
	}
	return false
}

// Answers one request's JSON with its reply's JSON. A request that does not parse, names a field no operation reads,
// or is too large is refused, never thrown.
func (self *HarnessPageHost) HandleJson(ctx context.Context, requestJson []byte) []byte {
	reply := self.handle(ctx, requestJson)
	encoded, err := json.Marshal(reply)
	if err != nil {
		encoded, _ = json.Marshal(&harnessPageReply{Id: reply.Id, Code: harnessPageCodeFailed})
	}
	return encoded
}

// The reply to one request.
func (self *HarnessPageHost) handle(ctx context.Context, requestJson []byte) *harnessPageReply {
	if self.settings.PageRequestByteCount < len(requestJson) {
		return &harnessPageReply{Code: harnessPageCodeTooLarge}
	}
	request := &harnessPageRequest{}
	decoder := json.NewDecoder(bytes.NewReader(requestJson))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(request); err != nil || decoder.More() || !self.readableId(request.Id) {
		id := ""
		if partial := (&struct {
			Id string `json:"id"`
		}{}); json.Unmarshal(requestJson, partial) == nil && self.readableId(partial.Id) {
			id = partial.Id
		}
		return &harnessPageReply{Id: id, Code: harnessPageCodeInvalid}
	}
	if request.Operation == HarnessPageOpRemote {
		if !harnessPageRemoteEnvelope(requestJson) {
			return &harnessPageReply{Id: request.Id, Code: harnessPageCodeInvalid}
		}
	} else if request.Remote != nil {
		return &harnessPageReply{Id: request.Id, Code: harnessPageCodeInvalid}
	}
	if !HarnessPageOperation(request.Operation) {
		return &harnessPageReply{Id: request.Id, Code: harnessPageCodeUnknownOperation}
	}
	if !self.Foreground() {
		return &harnessPageReply{Id: request.Id, Code: harnessPageCodeUnavailable}
	}
	view, err := self.operate(ctx, request)
	if err != nil {
		reply := &harnessPageReply{Id: request.Id, Code: harnessPageCode(err)}
		if reply.Code == harnessPageCodeFailed && request.Operation == HarnessPageOpAgent {
			// the reply gives no reason, and an agent's start fails by what this device, its keys and its stores say, never
			// with the person's words
			self.harness.log.Errorf("[harness]the page's agent did not start: %s", harnessStartFailureText(err))
		}
		var refusal *harnessPageRefusal
		if errors.As(err, &refusal) {
			reply.Message = refusal.message
		}
		return reply
	}
	return &harnessPageReply{Id: request.Id, Ok: true, Harness: view}
}

// Whether a reply may repeat id: 1 to PageRequestIdByteCount of the page Worker's letters.
func (self *HarnessPageHost) readableId(id string) bool {
	return len(id) <= self.settings.PageRequestIdByteCount && harnessPageRequestIdPattern.MatchString(id)
}

// Why an agent did not start, for the log: with what stands behind a claim that wasn't taken, which the claim's own text
// leaves out, and without the device that holds one.
func harnessStartFailureText(err error) string {
	if errors.Is(err, ErrSessionClaimHeld) {
		return ErrSessionClaimHeld.Error()
	}
	var claim *sessionClaimError
	if errors.As(err, &claim) && claim.cause != nil {
		return fmt.Sprintf("%v: %v", err, claim.cause)
	}
	return err.Error()
}

// The code a refusal answers.
func harnessPageCode(err error) string {
	switch {
	case errors.Is(err, ErrHarnessAgentUnknown), errors.Is(err, ErrSessionRunUnknown):
		return harnessPageCodeNotFound
	case errors.Is(err, ErrHarnessSpecInvalid), errors.Is(err, ErrHarnessUiAnswerInvalid), errors.Is(err, ErrHarnessUiAnswerRefused),
		errors.Is(err, ErrSessionContinueInvalid), errors.Is(err, ErrModelsKeyInvalid):
		return harnessPageCodeInvalid
	case errors.Is(err, ErrHarnessPageClosed), errors.Is(err, ErrHarnessSkillUnavailable), errors.Is(err, ErrHarnessJournalUnavailable),
		errors.Is(err, ErrComputeComponentUnavailable), errors.Is(err, ErrSessionContinueLive), errors.Is(err, ErrSessionContinueUnheld),
		errors.Is(err, ErrInferPickRequired), errors.Is(err, ErrEvsFirstKeyWaits):
		return harnessPageCodeUnavailable
	case errors.Is(err, ErrSessionContinueRefused):
		return harnessPageCodeUnverified
	case StoreUnanswered(err), errors.Is(err, errRecordVaultUnfinished), errors.Is(err, ErrRecordVaultWait),
		IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING):
		// nothing was refused for good, and the person's next try may be answered: the store was away, or their vault is
		// still being made
		return harnessPageCodeUnavailable
	}
	return harnessPageCodeFailed
}

// One checked request's operation.
func (self *HarnessPageHost) operate(ctx context.Context, request *harnessPageRequest) (any, error) {
	if request.Operation != HarnessPageOpContinue && (request.Run != "" || request.At != "" || request.Act != "") {
		return nil, ErrHarnessSpecInvalid
	}
	switch request.Operation {
	case HarnessPageOpModels, HarnessPageOpPick:
		return self.pick(ctx, request)
	case HarnessPageOpAgent:
		if request.Agent != "" && request.Task != "" {
			// an open agent keeps its type of work
			return nil, ErrHarnessSpecInvalid
		}
	default:
		if request.Task != "" {
			return nil, ErrHarnessSpecInvalid
		}
	}
	if !request.plain() {
		return nil, ErrHarnessSpecInvalid
	}
	switch request.Operation {
	case HarnessPageOpRemote:
		if self.remote == nil {
			return nil, ErrComputeComponentUnavailable
		}
		reply, err := self.remote.Call(ctx, request.Remote)
		if err != nil {
			return nil, err
		}
		if reply == nil || !self.Foreground() || ctx.Err() != nil {
			return nil, ErrComputeComponentUnavailable
		}
		return reply, nil
	case HarnessPageOpAgent:
		if request.Text != "" || request.Mode != "" || request.Response != nil {
			return nil, ErrHarnessSpecInvalid
		}
		return self.openAgent(ctx, request)
	case HarnessPageOpAgents, HarnessPageOpRemoteList:
		if request.Agent != "" || request.Name != "" || request.Model != "" || request.Text != "" || request.Mode != "" ||
			request.Response != nil {
			return nil, ErrHarnessSpecInvalid
		}
		if request.Operation == HarnessPageOpRemoteList {
			if self.remoteList == nil {
				return nil, ErrComputeComponentUnavailable
			}
			list, err := self.remoteList(context.WithValue(ctx, harnessPagePassiveRoster{}, true))
			if err != nil || list == nil || !self.Foreground() || ctx.Err() != nil {
				return nil, ErrComputeComponentUnavailable
			}
			return list, nil
		}
		return self.agents(), nil
	case HarnessPageOpPrompt:
		if request.Name != "" || request.Model != "" || request.Response != nil {
			return nil, ErrHarnessSpecInvalid
		}
		return self.prompt(ctx, request)
	case HarnessPageOpRespondUi:
		if request.Name != "" || request.Model != "" || request.Text != "" || request.Mode != "" || request.Response == nil {
			return nil, ErrHarnessSpecInvalid
		}
		agent, err := self.agent(request.Agent)
		if err != nil {
			return nil, err
		}
		response := request.Response
		// for the agent named alone, whose card the person answered on this device
		return nil, self.harness.UiBroker().RespondOnDevice(agent.Id().String(), &HarnessUiResponse{Id: response.Id, Value: response.Value,
			Confirmed: response.Confirmed, Cancelled: response.Cancelled})
	case HarnessPageOpClose:
		if request.Name != "" || request.Model != "" || request.Text != "" || request.Mode != "" || request.Response != nil {
			return nil, ErrHarnessSpecInvalid
		}
		agent, err := self.agent(request.Agent)
		if err != nil {
			return nil, err
		}
		self.detach(agent.Run().Id())
		agent.Close()
		return nil, nil
	case HarnessPageOpContinue:
		if request.Agent != "" || request.Text != "" || request.Mode != "" || request.Response != nil {
			return nil, ErrHarnessSpecInvalid
		}
		return self.continueRun(ctx, request)
	}
	return nil, ErrHarnessSpecInvalid
}

// harness_models and harness_pick: the picker for one type of work, or the person's pick for it.
func (self *HarnessPageHost) pick(ctx context.Context, request *harnessPageRequest) (any, error) {
	if request.Task == "" || request.forAgent() {
		return nil, ErrHarnessSpecInvalid
	}
	if self.picker == nil || self.setPick == nil {
		return nil, ErrComputeComponentUnavailable
	}
	if request.Operation == HarnessPageOpModels {
		if request.Combination != nil {
			return nil, ErrHarnessSpecInvalid
		}
		return self.picker(ctx, request.Task, request.All)
	}
	if request.All || request.Combination == nil {
		return nil, ErrHarnessSpecInvalid
	}
	return nil, self.setPick(ctx, request.Task, *request.Combination)
}

// harness_continue: one of the person's runs continued, forked or cloned here, as a new agent of the local profile
// that the page then holds as its own.
func (self *HarnessPageHost) continueRun(ctx context.Context, request *harnessPageRequest) (*HarnessPageAgentView, error) {
	runId, err := ParseId(request.Run)
	if err != nil {
		return nil, fmt.Errorf("%w: not a run's id", ErrHarnessSpecInvalid)
	}
	if self.continues == nil {
		return nil, fmt.Errorf("%w: this page continues no run", ErrHarnessJournalUnavailable)
	}
	continues, err := self.continues()
	if err != nil {
		return nil, err
	}
	if self.file != nil {
		if err := self.file(ctx); err != nil && self.harness.log.V(1).Enabled() {
			self.harness.log.Infof("[harness]the page's record is not filed whole before a continue: %v", err)
		}
	}
	continued, err := continues.Continue(ctx, &SessionContinueSpec{RunId: runId, At: request.At, Act: SessionContinueAct(request.Act),
		Model: request.Model, Name: request.Name})
	if err != nil {
		return nil, err
	}
	agent, ok := self.harness.Agent(continued.AgentId)
	if !ok {
		return nil, ErrHarnessAgentUnknown
	}
	self.take(agent)
	self.attach(agent)
	return self.view(agent, true), nil
}

// The open agent of id's text.
func (self *HarnessPageHost) agent(agentId string) (HarnessAgent, error) {
	id, err := ParseId(agentId)
	if err != nil {
		return nil, fmt.Errorf("%w: not an agent's id", ErrHarnessAgentUnknown)
	}
	agent, ok := self.harness.Agent(id)
	if !ok {
		return nil, ErrHarnessAgentUnknown
	}
	return agent, nil
}

// harness_agent: an open agent, or a new one of the local profile.
func (self *HarnessPageHost) openAgent(ctx context.Context, request *harnessPageRequest) (*HarnessPageAgentView, error) {
	var agent HarnessAgent
	switch {
	case request.Agent != "":
		var err error
		if agent, err = self.agent(request.Agent); err != nil {
			return nil, err
		}
	case request.Name != "":
		for _, open := range self.harness.Agents() {
			if open.Name() == request.Name {
				agent = open
				break
			}
		}
	}
	if agent != nil {
		if request.Model != "" {
			if err := agent.SetModel(request.Model); err != nil {
				return nil, err
			}
			self.take(agent)
		}
		self.attach(agent)
		return self.view(agent, false), nil
	}
	model := request.Model
	if model == "" && request.Task == "" {
		catalog, err := self.harness.router.Catalog(ctx)
		if err != nil {
			return nil, err
		}
		if model, _ = catalog.Recommended(); model == "" {
			return nil, fmt.Errorf("%w: no model named, and none recommended", ErrHarnessSpecInvalid)
		}
	}
	agent, err := self.harness.NewAgent(ctx, &HarnessAgentSpec{Name: request.Name, Model: model, Task: request.Task, Profile: HarnessProfileLocal})
	if err != nil {
		return nil, err
	}
	self.take(agent)
	self.attach(agent)
	return self.view(agent, true), nil
}

// harness_agents: every open agent's view.
func (self *HarnessPageHost) agents() []*HarnessPageAgentView {
	views := []*HarnessPageAgentView{}
	for _, agent := range self.harness.Agents() {
		self.attach(agent)
		views = append(views, self.view(agent, false))
	}
	return views
}

// harness_prompt: the person's text into agent's run, or its turn aborted.
func (self *HarnessPageHost) prompt(ctx context.Context, request *harnessPageRequest) (*HarnessPagePromptView, error) {
	agent, err := self.agent(request.Agent)
	if err != nil {
		return nil, err
	}
	self.attach(agent)
	// the origin is the frame's verified port's, the person's, never the message's (§7.10)
	origin := HarnessPersonOrigin()
	view := &HarnessPagePromptView{}
	switch request.Mode {
	case "", HarnessPagePromptModePrompt:
		if err := agent.PromptAs(ctx, origin, request.Text, nil); err != nil {
			return nil, err
		}
		view.Disposition = HarnessPagePromptStarted
	case HarnessPagePromptModeSteer:
		if err := agent.SteerAs(ctx, origin, request.Text); err != nil {
			return nil, err
		}
		view.Disposition = HarnessPagePromptQueued
	case HarnessPagePromptModeFollowUp:
		if err := agent.FollowUpAs(ctx, origin, request.Text); err != nil {
			return nil, err
		}
		view.Disposition = HarnessPagePromptQueued
	case HarnessPagePromptModeAbort:
		if request.Text != "" {
			return nil, ErrHarnessSpecInvalid
		}
		if err := harnessAbortUntilStopped(ctx, agent, origin); err != nil {
			return nil, err
		}
		view.Disposition = HarnessPagePromptAborted
	default:
		return nil, fmt.Errorf("%w: no mode %q", ErrHarnessSpecInvalid, request.Mode)
	}
	self.take(agent)
	return view, nil
}

// harness_prompt's modes, harness.prompt's words.
const (
	HarnessPagePromptModePrompt   = "prompt"
	HarnessPagePromptModeSteer    = "steer"
	HarnessPagePromptModeFollowUp = "follow_up"
	HarnessPagePromptModeAbort    = "abort"
)

// harness_prompt's dispositions, harness.prompt's words.
const (
	HarnessPagePromptStarted = "started"
	HarnessPagePromptQueued  = "queued"
	HarnessPagePromptAborted = "aborted"
)

// Marks agent as the page's own since its Worker opened: started or prompted here.
func (self *HarnessPageHost) take(agent HarnessAgent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.taken[agent.Id()] = true
}

// Attaches the person to agent's run while the page is open, so the run may ask them.
func (self *HarnessPageHost) attach(agent HarnessAgent) {
	runId := agent.Run().Id()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.detaches[runId] != nil {
		return
	}
	self.detaches[runId] = self.harness.UiBroker().AttachPerson(runId)
}

// Ends the person's attachment to runId's run.
func (self *HarnessPageHost) detach(runId Id) {
	detach := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		detach := self.detaches[runId]
		delete(self.detaches, runId)
		return detach
	}()
	if detach != nil {
		detach()
	}
}

// agent's view: page_closed for a reopened run the page has not yet taken up, and not running.
func (self *HarnessPageHost) view(agent HarnessAgent, created bool) *HarnessPageAgentView {
	running := agent.Running()
	view := &HarnessPageAgentView{
		Agent:    agent.Id().String(),
		Name:     agent.Name(),
		Run:      agent.Run().Id().String(),
		Model:    HarnessAgentModel(agent),
		Strength: HarnessAgentStrength(agent),
		Created:  created,
		Running:  running,
		Dialogs:  self.harness.UiBroker().Pending(agent.Run().Id()),
	}
	self.stateLock.Lock()
	taken := self.taken[agent.Id()]
	self.stateLock.Unlock()
	if !taken && !running {
		view.StopReason = HarnessStopPageClosed
		view.Waits = heldWaitOn(&HarnessWait{Row: "K-16", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsRun, On: "your next word"}, time.Time{})
	}
	return view
}
