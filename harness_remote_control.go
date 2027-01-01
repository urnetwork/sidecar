//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A person's in-process SDK and authenticated daemon session each own
// an isolated set of views. Neither the method nor its input admits a
// tool caller, arbitrary RPC, credential dialog or approval (QD-2089).
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// The network's existing daemon control method, never a public endpoint.
const HarnessDaemonMethodRemote = "harness.remote"

// The caller supplies only the operation and its closed arguments.
// A view id is scoped to one authenticated connection and network.
type HarnessRemoteParams struct {
	Network   string          `json:"network,omitempty"`
	Operation string          `json:"operation"`
	Harness   string          `json:"harness,omitempty"`
	View      string          `json:"view,omitempty"`
	Body      json.RawMessage `json:"body,omitempty"`
	// The member the app is signed in as, where it opens a link: any other than this device's is refused.
	ExpectedMemberId *Id `json:"expected_member_id,omitempty"`
}

// The operation that asks for the person's permission to open links to one device, and opens none: a person may take
// minutes, and an app holds nothing else up for them. An open after it asks no more while the permission stands.
const HarnessRemotePermit = "permit"

// Whether the params name this device's own member, or none.
func (self *HarnessRemoteParams) forMemberOf(core *Sidecar) bool {
	if self.ExpectedMemberId == nil {
		return true
	}
	identity := core.currentIdentity()
	state, err := core.verifiedConfigState()
	if identity == nil || err != nil || state.NetworkId() != identity.NetworkId {
		return false
	}
	member, ok := configRowMember(state.SidecarRow(identity.SidecarId))
	return ok && member != (Id{}) && member == *self.ExpectedMemberId
}

// Remote output contains a view reference, registered agents, their
// events or an authorized roster. Never return credentials or the grant.
type HarnessRemoteReply struct {
	PackTarget   string                    `json:"pack_target,omitempty"`
	SshReview    *SshReview                `json:"ssh_review,omitempty"`
	SshEvent     *SshTerminalEvent         `json:"ssh_event,omitempty"`
	Joined       bool                      `json:"joined,omitempty"`
	Key          *HarnessRemoteKeyPreview  `json:"key,omitempty"`
	Reconnecting bool                      `json:"reconnecting,omitempty"`
	View         string                    `json:"view,omitempty"`
	Agent        string                    `json:"agent,omitempty"`
	Agents       []HarnessManageAgent      `json:"agents,omitempty"`
	List         *RemoteHarnessList        `json:"list,omitempty"`
	Events       []json.RawMessage         `json:"events,omitempty"`
	Questions    []*HarnessQuestionRequest `json:"questions,omitempty"`
	Reading      json.RawMessage           `json:"reading,omitempty"`
	// What the managed host may run for one type of work, as its own picker shows it.
	Picker *InferPicker `json:"picker,omitempty"`
	// Where the person's request to manage another member's device stands.
	Request *HarnessManagementRequest `json:"request,omitempty"`
	// Before this reply's events, the host dropped some that the view was never shown.
	Gap bool `json:"gap,omitempty"`
	// of a watch: the seq that each agent's events come after. One asked from 0 that starts past 0 has earlier events which
	// the other harness no longer keeps. An agent whose start is not known is not in it.
	Starts map[string]uint64 `json:"starts,omitempty"`
	// of a tune
	Tune *HarnessTuneReply `json:"tune,omitempty"`
	// of a names
	Names *HarnessNamesReply `json:"names,omitempty"`
	// of a run_act
	RunAct *HarnessRunActReply `json:"run_act,omitempty"`
}

// The ordinary root launch has no caller-selected profile, program or
// identity. Explicit budget amounts use nano-USD, as on the native host.
type HarnessRemoteLaunch struct {
	Name         string         `json:"name"`
	Model        string         `json:"model"`
	Instructions string         `json:"instructions"`
	Tools        []string       `json:"tools,omitempty"`
	Budget       *HarnessBudget `json:"budget,omitempty"`
	// The outside git repositories the person chose for it (HarnessAgentSpec.GitHostRepositories).
	GitRepositories []string `json:"git_repositories,omitempty"`
}

// Only agent text and stop. Approval and UI commands cannot pass here, and a
// deadline or a question's answer has its own operation.
type HarnessRemoteCommand struct {
	Agent string `json:"agent"`
	Mode  string `json:"mode"`
	Text  string `json:"text,omitempty"`
}

// One UI connection. The active operations and caller teardown share
// no locks with the transport's event callback.
type HarnessRemoteControl struct {
	terminalOwner func(context.Context) bool
	// Asks the person for one login as root in an enclave, before it opens: nil once they said yes. Nil is an app's own
	// control, whose UI asked them itself. ur daemon's is ssh_root_login.go's, since a confirmed call is any program's to
	// send.
	rootLogin func(ctx context.Context, login *SshReview) error
	terminals *sshPersonTerminals
	key       *sshKeyReview
	presence  func(*Sidecar) SidecarPresenceCheck
	settings  *HarnessSettings
	owner     context.Context
	end       context.CancelFunc
	core      *Sidecar
	// The member scope a listing is read over: an app's own replica, or ur daemon's follower for a person's control
	// session, which harness_remote_daemon.go alone sets. An opened view never takes it.
	listScope memberTeamScopeCapture
	// Asks for the person's permission to open links to one device, before the first and at every later one. Nil is an
	// app's own control, whose person's tap is enough; ur daemon's is harness_device_link.go's. A nil permission is a
	// target that opens over the member replica alone.
	permitLink func(ctx context.Context, name string) (*harnessLinkPermit, error)
	// this device's list of what its person redacted, nil for none, and its watch (harness_remote_shown.go)
	redactions func() *RedactionList
	shown      harnessShownWatch
	lock       sync.Mutex
	closed     bool
	views      map[Id]*harnessRemoteControlView
}

// What the name of an enclave of the member's begins with, in a listing and in a call.
const harnessOwnEnclaves = "enclave:"

// A person's permission for one control connection to open links to one other device, or to their own agents' enclaves.
type harnessLinkPermit struct {
	// ends with the permission, and every link opened by it with it
	life context.Context
	// the member scope its links are opened over
	capture memberTeamScopeCapture
	// whether it stands, by the clock too
	current func() bool
	// writes a link that was opened into this device's record, or refuses it
	opened func(session *HarnessRemoteSession) error
	// whether the device is another member's, whose owner granted its management (requestedSshDevice)
	requested bool
	// for the member's own agents' enclaves alone, and else for one device alone (harness_enclave_link.go)
	ownEnclaves bool
}

// The permission for one act or reading of the person's, or of ur daemon's for them, in their own agents' enclaves, whose
// caller checked who asks: its links end with life, and nobody else holds it. Nil in an app, whose links stand on its
// member replica (owner decisions 1671 and 1682).
func (self *Sidecar) ownEnclavePermit(life context.Context) *harnessLinkPermit {
	if self.registeredMemberReplica() != nil {
		return nil
	}
	return &harnessLinkPermit{life: life, capture: self.captureEnclaveCommandScope, current: func() bool { return life.Err() == nil },
		opened: func(*HarnessRemoteSession) error { return nil }, ownEnclaves: true}
}

// A view's requested session is independent of its shared management
// link. A second open creates another view, never replaces authority.
type harnessRemoteControlView struct {
	control *HarnessRemoteControl
	name    string
	// The target's own id where the person typed an import's name, and empty otherwise.
	enclave   string
	id        Id
	link      *HarnessManagement
	session   *HarnessRemoteSession
	attached  Id
	joined    bool
	pack      *programImportAttachment
	permit    *harnessLinkPermit
	stop      context.CancelFunc
	lock      sync.Mutex
	closed    bool
	events    []json.RawMessage
	byteCount int64
	overflow  bool
	// the last seq kept for the surface, by agent
	agentSeqs map[string]uint64
	// How many of the events kept for the surface come before each place where the host dropped some the view was never
	// shown, the first place first.
	gapAfters []int
	dialogs   map[string]*harnessRemoteDialog
	// those that this view answered, until the other side says that they ended
	answeredDialogs map[string]*harnessRemoteDialog
	// What the watched agents ask the person, by question id, until the host says how each one ended.
	questions map[Id]*HarnessQuestionRequest
	// Held while the view's own session is dialed again, and never with lock.
	resuming sync.Mutex
	// The lost session whose host the last dial for it did not reach, or nil.
	undialed *HarnessRemoteSession
}

// Replace every remote dialog id by a local opaque reference. The
// original id is usable only against this command's exact agent and view.
type harnessRemoteDialog struct {
	channel *HarnessRemoteSession
	agent   Id
	request *HarnessUiRequest
}

// A caller must already be the native UI or the verified daemon person.
// A new session never recovers a handle from a previous connection.
func (self *Sidecar) NewHarnessRemoteControl(ctx context.Context) *HarnessRemoteControl {
	settings := DefaultHarnessSettings()
	if self != nil && self.settings != nil && self.settings.Harness != nil {
		settings = self.settings.Harness
	}
	life, end := context.WithCancel(ctx)
	result := &HarnessRemoteControl{settings: settings, core: self, listScope: self.CaptureMemberTeamScope, owner: life, end: end, views: map[Id]*harnessRemoteControlView{}}
	if self != nil {
		result.redactions = self.activeRedactions
	}
	context.AfterFunc(ctx, result.Close)
	return result
}

// Release every attachment even on a disconnect with no final command.
func (self *HarnessRemoteControl) Close() {
	self.lock.Lock()
	self.closed = true
	self.key = nil
	if self.end != nil {
		self.end()
	}
	terminals := self.terminals
	self.terminals = nil
	entries := self.views
	self.views = nil
	self.lock.Unlock()
	self.shown.close()
	if terminals != nil {
		terminals.close()
	}
	for _, view := range entries {
		view.close()
	}
}

// Mark closed before releasing the connection, so no late events survive.
func (self *harnessRemoteControlView) close() {
	self.lock.Lock()
	if self.closed {
		self.lock.Unlock()
		return
	}
	self.closed = true
	self.events, self.dialogs, self.answeredDialogs, self.questions = nil, nil, nil, nil
	session := self.session
	self.lock.Unlock()
	self.stop()
	if session != nil {
		session.Close()
	}
	if self.link != nil {
		self.link.Close()
	}
}

// Parse an individual operation's arguments without alternate fields,
// trailing input or a null standing for an empty object.
func harnessRemoteBody(body json.RawMessage, dst any) bool {
	if len(body) == 0 {
		body = json.RawMessage("{}")
	}
	if !bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		return false
	}
	// A second spelling must not overwrite a scope or decision. The typed
	// decoder below additionally rejects fields not in the operation.
	keys := json.NewDecoder(bytes.NewReader(body))
	if _, err := keys.Token(); err != nil {
		return false
	}
	seen := map[string]bool{}
	for keys.More() {
		field, err := keys.Token()
		name, ok := field.(string)
		canonical := strings.ToLower(name)
		var raw json.RawMessage
		if err != nil || !ok || seen[canonical] || keys.Decode(&raw) != nil {
			return false
		}
		seen[canonical] = true
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	return decoder.Decode(dst) == nil && decoder.Decode(new(any)) == io.EOF
}

// The event is already filtered to the person and this target. A bound
// overflow ends the view's useful lifetime instead of concealing a gap. A
// watch from 0 can bring all that the other side keeps of an agent at once,
// so a view holds twice that and has room for what is said meanwhile.
func (self *harnessRemoteControlView) deliver(channel *HarnessRemoteSession, event *HarnessEvent) {
	if event == nil || event.Enclave != cmp.Or(self.enclave, self.name) {
		return
	}
	if self.enclave != "" {
		// the person's view knows the target only by the name they typed
		event = event.Clone()
		event.Enclave = self.name
	}
	id, ok := harnessWatchId(event.Agent)
	if !ok || self.attached != (Id{}) && self.attached != id {
		return
	}
	settings, list := self.control.settings, self.control.shownList()
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.overflow {
		return
	}
	if request := event.UiRequest(); request != nil {
		if self.joined {
			return
		}
		if len(self.dialogs) >= settings.DaemonViewEventCount {
			self.overflow = true
			return
		}
		key := NewId().String()
		self.dialogs[key] = &harnessRemoteDialog{channel: channel, agent: id, request: request}
		visible := *request
		visible.Id = key
		clean := NewHarnessUiRequestEvent(&visible)
		clean.Agent, clean.Seq, clean.Enclave = event.Agent, event.Seq, event.Enclave
		event = clean
	} else if event.Type == HarnessEventUiResponse {
		if event = self.endedWithLock(id, event); event == nil {
			return
		}
	}
	if !self.followQuestion(id, event) {
		return
	}
	self.keepWithLock(harnessRemoteShown(list, event))
}

// Has the surface told, once it read what was kept for it before, that
// what the agents did while the link was down is not all to be had.
func (self *harnessRemoteControlView) missed() {
	self.lock.Lock()
	defer self.lock.Unlock()
	if after := len(self.events); !slices.Contains(self.gapAfters, after) {
		self.gapAfters = append(self.gapAfters, after)
	}
}

// The end of a dialog of the agent as this view named it, nil for one that it
// never showed. Nothing answers it from here any more. With the lock held.
func (self *harnessRemoteControlView) endedWithLock(agent Id, event *HarnessEvent) *HarnessEvent {
	requestId := ""
	event.Decode("id", &requestId)
	for _, dialogs := range []map[string]*harnessRemoteDialog{self.dialogs, self.answeredDialogs} {
		for key, dialog := range dialogs {
			if dialog.agent == agent && dialog.request.Id == requestId {
				delete(dialogs, key)
				clean := NewHarnessUiResponseEvent(&HarnessUiResponse{Id: key})
				clean.Agent, clean.Seq, clean.Enclave = event.Agent, event.Seq, event.Enclave
				return clean
			}
		}
	}
	return nil
}

// Drain only the current view's bounded queue. A lost response closes
// the control connection and cannot trigger replay of a command.
func (self *harnessRemoteControlView) read() (events []json.RawMessage, gap bool, err error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.closed || self.overflow {
		return nil, false, ErrHarnessRpcClosed
	}
	settings := self.control.settings
	count := settings.DaemonViewReplyEventCount
	if len(self.gapAfters) != 0 && self.gapAfters[0] == 0 {
		gap, self.gapAfters = true, self.gapAfters[1:]
	}
	if len(self.gapAfters) != 0 {
		count = min(count, self.gapAfters[0])
	}
	events = []json.RawMessage{}
	size := 0
	for len(self.events) > 0 && len(events) < count {
		data := self.events[0]
		if size+len(data) > settings.DaemonViewReplyByteCount {
			break
		}
		events = append(events, data)
		size += len(data)
		self.events[0] = nil
		self.events = self.events[1:]
	}
	self.byteCount -= int64(size)
	for i := range self.gapAfters {
		self.gapAfters[i] -= len(events)
	}
	return events, gap, nil
}

// The surface learns only that an attach was refused, and this device's log why. The log has the session's id and not
// the host's name, which is what its person calls an enclave (I-13).
func (self *HarnessRemoteControl) notAttached(session Id, why string, err error) {
	if self.core.log != nil {
		self.core.log.Infof("[harness]session %s was not attached, %s: %v", session, why, sshEnclaveLogged(err))
	}
}

// Acquire a current authorized view. A session attach returns the actual
// agent id, verified against the selected session. A plain management
// login never opens an editor or authorizes a different session.
func (self *HarnessRemoteControl) open(ctx context.Context, p *HarnessRemoteParams) (*HarnessRemoteReply, error) {
	return self.openChecked(ctx, p, nil)
}

// A device selected by the terminal must still be the same member's
// device at admission. Other operations retain their own authorization.
func (self *HarnessRemoteControl) openChecked(ctx context.Context, p *HarnessRemoteParams, admit func(*HarnessManagement) bool) (*HarnessRemoteReply, error) {
	if p.Harness == "" || p.View != "" {
		return nil, ErrHarnessRpcRefused
	}
	var session Id
	joining := p.Operation == "join"
	var pack *programImportAttachment
	var permit *harnessLinkPermit
	if p.Operation == "talk_pack" {
		var request ProgramImportTalk
		if !importRequestFields(p.Body, false) || !harnessRemoteBody(p.Body, &request) || p.Harness != "import:"+request.Input {
			return nil, ErrHarnessRpcRefused
		}
		var err error
		if self.permitLink != nil {
			// the session of an import's agent is one in the member's own enclave
			if permit, err = self.permitLink(ctx, harnessOwnEnclaves); err != nil {
				return nil, err
			}
		}
		pack, err = self.core.importTalkTarget(ctx, permit, request)
		if err != nil {
			return nil, err
		}
		session = pack.session
	} else if p.Operation == "attach" || joining {
		var args struct {
			Session string `json:"session"`
		}
		var ok bool
		if !harnessRemoteBody(p.Body, &args) || joining && !harnessJoinExact(p.Body, args) {
			return nil, ErrHarnessRpcRefused
		}
		session, ok = harnessWatchId(args.Session)
		if !ok {
			return nil, ErrHarnessRpcRefused
		}
	} else if p.Operation != "manage" || !harnessRemoteBody(p.Body, &struct{}{}) {
		return nil, ErrHarnessRpcRefused
	}
	owner := self.owner
	if self.permitLink != nil && pack == nil {
		var err error
		if permit, err = self.permitLink(ctx, p.Harness); err != nil {
			self.core.notOpened(p.Harness, "no permission", err)
			return nil, err
		}
	}
	if permit != nil {
		owner = permit.life
	}
	life, cancel := context.WithCancel(owner)
	interrupted := context.AfterFunc(ctx, cancel)
	name, harness := p.Harness, p.Harness
	if pack == nil && !joining {
		harness = self.core.namedRemoteHarness(life, harness)
	}
	var link *HarnessManagement
	var err error
	if joining {
		life = context.WithValue(life, sshJoinTarget{}, session)
	} else {
		if pack != nil {
			name = pack.target.Name
			link, err = pack.acquire(life)
		} else {
			link, err = self.core.openHarnessManagementAs(life, permit, harness)
		}
		if err != nil {
			if session != (Id{}) {
				self.notAttached(session, "the host was not reached", err)
			}
			interrupted()
			cancel()
			return nil, err
		}
	}
	view := &harnessRemoteControlView{control: self, id: NewId(), name: name, pack: pack, permit: permit, link: link, joined: joining, stop: cancel, dialogs: map[string]*harnessRemoteDialog{}, questions: map[Id]*HarnessQuestionRequest{}}
	if link != nil {
		link.missed = view.missed
	}
	if harness != p.Harness {
		view.enclave = harness
	}
	keep := false
	defer func() {
		if !keep {
			interrupted()
			view.close()
		}
	}()
	if admit != nil && (link == nil || !admit(link)) {
		return nil, ErrHarnessRpcRefused
	}
	result := &HarnessRemoteReply{View: view.id.String(), Joined: joining}
	if session != (Id{}) {
		if pack != nil {
			result.PackTarget = name
			view.session, err = pack.open(life, session)
		} else {
			view.session, err = self.core.openRemoteHarnessAs(life, permit, harness, session)
		}
		if err != nil {
			self.notAttached(session, "it was not opened", err)
			return nil, err
		}
		if joining != sshJoinLink(view.session.codec.link, session) {
			return nil, ErrHarnessRpcRefused
		}
		row, err := view.session.SessionAgent(ctx)
		if err != nil || row == nil || row.Run != session || pack != nil && (!pack.matches(*row) || pack.current(ctx) != nil) {
			self.notAttached(session, "its agent was not named", errors.Join(err, view.session.codec.endedErr()))
			return nil, ErrHarnessRpcRefused
		}
		view.attached = row.Id
		if !joining {
			self.core.nameFileSession(view.session.targetName, row.Id)
		}
		result.Agent = row.Id.String()
		result.Agents = []HarnessManageAgent{*row}
	} else {
		result.Agents, err = link.Agents(ctx)
		if err != nil {
			self.core.notOpened(p.Harness, "its agents were not listed", err)
			return nil, err
		}
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if !interrupted() || ctx.Err() != nil || self.closed || life.Err() != nil || self.views[view.id] != nil {
		return nil, ErrHarnessRpcClosed
	}
	self.views[view.id] = view
	keep = true
	return result, nil
}

// Dispatch a typed operation on an existing control handle. A released,
// expired or foreign handle never falls back to a local agent of that id.
func (self *HarnessRemoteControl) Call(ctx context.Context, p *HarnessRemoteParams) (*HarnessRemoteReply, error) {
	if _, run := HarnessCallFromContext(ctx); run || self == nil || self.core == nil || p == nil || self.owner.Err() != nil || ctx.Err() != nil {
		return nil, ErrHarnessRpcRefused
	}
	self.lock.Lock()
	closed := self.closed
	self.lock.Unlock()
	if closed {
		return nil, ErrHarnessRpcClosed
	}
	if !p.forMemberOf(self.core) {
		return nil, ErrMemberTeamScopeRefused
	}
	switch p.Operation {
	case "ssh_preview", "ssh_open", "ssh_read", "ssh_write", "ssh_resize", "ssh_close":
		return self.terminalCall(ctx, p)
	case "register_key_preview", "register_key":
		return self.deviceKey(ctx, p)
	case HarnessRemotePermit:
		if p.View != "" || !harnessRemoteBody(p.Body, &struct{}{}) {
			return nil, ErrHarnessRpcRefused
		}
		if self.permitLink != nil {
			if _, err := self.permitLink(ctx, p.Harness); err != nil {
				return nil, err
			}
		}
		return &HarnessRemoteReply{}, nil
	case HarnessRemoteRequestManage:
		return self.requestManage(ctx, p)
	case "list":
		var fields map[string]json.RawMessage
		if harnessRemoteBody(p.Body, &fields) && fields["expected_member_id"] != nil {
			// Only the paired account check. Keep the separate live,
			// enclave-filtered and run-origin operations unchanged.
			if len(fields) != 1 || p.Harness != "" || p.View != "" {
				return nil, ErrHarnessRpcRefused
			}
			var text string
			if json.Unmarshal(fields["expected_member_id"], &text) != nil {
				return nil, ErrHarnessRpcRefused
			}
			member, ok := harnessWatchId(text)
			if !ok || member.String() != text {
				return nil, ErrHarnessRpcRefused
			}
			list, _, _, err := self.core.remoteHarnessTargetsFor(ctx, self.listScope, "", member)
			if errors.Is(err, ErrMemberTeamScopeRefused) {
				return nil, err
			}
			if err != nil || self.owner.Err() != nil || ctx.Err() != nil {
				return nil, ErrHarnessRpcRefused
			}
			return &HarnessRemoteReply{List: list}, nil
		}
		var filter struct {
			Enclave   string `json:"enclave,omitempty"`
			Live      bool   `json:"live,omitempty"`
			Untrusted bool   `json:"untrusted,omitempty"`
		}
		if p.View != "" || p.Harness != "" || !harnessRemoteBody(p.Body, &filter) {
			return nil, ErrHarnessRpcRefused
		}
		selected := ""
		if filter.Enclave != "" {
			selected = self.core.namedRemoteHarness(ctx, "enclave:"+filter.Enclave)
		}
		list, err := self.core.remoteHarnessSnapshot(ctx, self.listScope, selected, filter.Live)
		if err != nil {
			return nil, err
		}
		return &HarnessRemoteReply{List: list}, nil
	case "manage", "attach", "join", "talk_pack":
		if p.View == "" {
			return self.open(ctx, p)
		}
	}
	id, valid := harnessWatchId(p.View)
	if !valid || p.Harness == "" {
		return nil, ErrHarnessRpcRefused
	}
	self.lock.Lock()
	view := self.views[id]
	if view == nil || view.name != p.Harness {
		self.lock.Unlock()
		return nil, ErrHarnessRpcRefused
	}
	if view.permit != nil && !view.permit.current() {
		delete(self.views, id)
		self.lock.Unlock()
		view.close()
		return nil, ErrHarnessRpcRefused
	}
	if p.Operation == "unmanage" {
		if !harnessRemoteBody(p.Body, &struct{}{}) {
			self.lock.Unlock()
			return nil, ErrHarnessRpcRefused
		}
		delete(self.views, id)
		self.lock.Unlock()
		view.close()
		return &HarnessRemoteReply{}, nil
	}
	self.lock.Unlock()
	if view.pack != nil && (p.Operation == "manage" || p.Operation == "launch" || p.Operation == "attach" || p.Operation == "join" || p.Operation == "talk_pack") {
		return nil, ErrHarnessRpcRefused
	}
	if view.joined {
		return view.joinedCall(ctx, p)
	}
	return view.call(ctx, p)
}

// Verify live rights even when the operation only reads buffered events.
func (self *harnessRemoteControlView) current(ctx context.Context) bool {
	self.lock.Lock()
	live := !self.closed && !self.overflow
	self.lock.Unlock()
	if !live {
		return false
	}
	self.link.host.lock.Lock()
	_, err := self.link.currentWithLock(ctx)
	self.link.host.lock.Unlock()
	return err == nil && self.sessionCurrent(ctx)
}

// Whether the view may act on its host now. Where only its link is down, an
// act of its person dials the host again first. Nothing was sent, so nothing
// is replayed. Opening an attached agent again, which attaches and watches, is
// such an act, and takes up the view's session again too.
func (self *harnessRemoteControlView) acts(ctx context.Context, operation string) bool {
	if self.current(ctx) {
		return true
	}
	switch operation {
	case "manage", "command", "launch", "models", "attach", "watch", "respond_ui", HarnessRpcDeadline,
		HarnessRemoteTune, HarnessRemoteNames, HarnessRemoteStopAsking:
	default:
		return false
	}
	self.lock.Lock()
	live := !self.closed && !self.overflow && (self.session == nil || operation == "attach" || operation == "watch")
	self.lock.Unlock()
	if !live || self.away() && !self.down(ctx) {
		// a host that was just dialed for the view's own session, and not reached, is not dialed twice for one act
		return false
	}
	self.link.host.lock.Lock()
	_, err := self.link.dialedWithLock(ctx)
	self.link.host.lock.Unlock()
	return err == nil && self.current(ctx)
}

// Whether the view may still be given an answer its host already sent. A link
// that ended after the answer takes nothing back: the act is done, and a
// refusal would say that it is not. A right that ended does.
func (self *harnessRemoteControlView) answered(ctx context.Context) bool {
	if self.current(ctx) {
		return true
	}
	held := self.heldSession()
	return (held == nil || held.allowed(ctx) || self.cut(ctx, held)) && self.down(ctx)
}

// Whether the link of a still authorized, open view is down.
func (self *harnessRemoteControlView) down(ctx context.Context) bool {
	host := self.link.host
	host.lock.Lock()
	defer host.lock.Unlock()
	if ctx.Err() != nil || !host.owners[self.link] || self.link.life.Err() != nil || host.grant == nil || host.grant.verifyFollowed(ctx) != nil {
		return false
	}
	if host.link == nil && host.retry == nil || host.link != nil && !host.link.down() {
		return false
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	return !self.closed && !self.overflow
}

// Expose only the transport status while the same still-authorized
// caller awaits a fresh dial. A lost session lease is terminal. A session
// whose link was lost is dialed again beside the shared one, so the one the
// host's absence left behind is let go here: nothing else reads it, and its
// own end may not have been noticed. The shared link's end may not have been
// either, where the session's was found first and its host was not reached.
// The dialogs the person was shown stay: their agents wait for an answer over
// the next link too, and nothing shows them again.
func (self *harnessRemoteControlView) reconnecting(ctx context.Context) bool {
	session := self.heldSession()
	if ctx.Err() != nil || session != nil && !session.allowed(ctx) && !self.cut(ctx, session) {
		return false
	}
	if !self.down(ctx) && !self.away() {
		return false
	}
	if session != nil && self.pack == nil {
		session.Close()
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	return !self.closed && !self.overflow
}

// What an act that failed answers. A link can end after acts found it up: where the act then could not dial it again, or
// met its end before anything was written to it, on a view that may still act, nothing was sent. Any other error stands,
// since the host may have the act.
func (self *harnessRemoteControlView) unsent(ctx context.Context, err error) error {
	var unsent *harnessRemoteUnsent
	if errors.As(err, &unsent) && self.reconnecting(ctx) {
		return ErrHarnessRemoteReconnecting
	}
	return err
}

// Consume one current UI reference. Only the matching verified request
// can be answered; neither native ids nor a caller-supplied agent qualify.
// An answer that was not sent leaves its reference for the next one.
func (self *harnessRemoteControlView) answer(ctx context.Context, answer *HarnessUiResponse) error {
	key := answer.Id
	self.lock.Lock()
	pending := self.dialogs[key]
	if pending != nil {
		delete(self.dialogs, key)
		if self.answeredDialogs == nil || self.control.settings.DaemonViewEventCount <= len(self.answeredDialogs) {
			// a device of an earlier version never says that one ended
			self.answeredDialogs = map[string]*harnessRemoteDialog{}
		}
		self.answeredDialogs[key] = pending
	}
	self.lock.Unlock()
	if pending == nil {
		return ErrHarnessRpcRefused
	}
	answer.Id = pending.request.Id
	err := self.link.respondUi(ctx, pending.channel, pending.agent, pending.request, answer)
	var unsent *harnessRemoteUnsent
	if errors.As(err, &unsent) {
		self.lock.Lock()
		defer self.lock.Unlock()
		if !self.closed && !self.overflow {
			delete(self.answeredDialogs, key)
			self.dialogs[key] = pending
		}
	}
	return err
}

// The command operation accepts exactly prompt, steer, follow-up and
// abort. The management transport independently checks its role.
func (self *harnessRemoteControlView) call(ctx context.Context, p *HarnessRemoteParams) (*HarnessRemoteReply, error) {
	if !self.acts(ctx, p.Operation) {
		events := p.Operation == "events"
		if events && !harnessRemoteBody(p.Body, &struct{}{}) || !self.reconnecting(ctx) {
			return nil, ErrHarnessRpcRefused
		}
		if events {
			return &HarnessRemoteReply{Reconnecting: true}, nil
		}
		// nothing was sent, and a refusal would say that the act isn't this person's
		return nil, ErrHarnessRemoteReconnecting
	}
	// An agent can move to a different run without changing its id. Before
	// sending input, prove that the session still belongs to this installation.
	if self.pack != nil && p.Operation != "events" && !self.currentPackSession(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	reply := &HarnessRemoteReply{}
	var err error
	switch p.Operation {
	case "manage":
		if self.heldSession() != nil || !harnessRemoteBody(p.Body, &struct{}{}) {
			return nil, ErrHarnessRpcRefused
		}
		reply.View = self.id.String()
		reply.Agents, err = self.link.Agents(ctx)
		if err != nil && self.reconnecting(ctx) && self.acts(ctx, p.Operation) {
			// the link ended after the view found it up, and this only asks which agents stand
			reply.Agents, err = self.link.Agents(ctx)
		}
	case "attach":
		var args struct {
			Session string `json:"session"`
		}
		session := self.heldSession()
		if session == nil || !harnessRemoteBody(p.Body, &args) || args.Session != session.sessionId.String() {
			return nil, ErrHarnessRpcRefused
		}
		row, e := session.SessionAgent(ctx)
		if e != nil && session.down() && self.acts(ctx, p.Operation) {
			// the link ended after the view found it up, and this only asks which agent has the run
			row, e = self.heldSession().SessionAgent(ctx)
		}
		if e != nil && self.reconnecting(ctx) {
			return nil, ErrHarnessRemoteReconnecting
		}
		if e != nil || row.Id != self.attached || row.Run.String() != args.Session {
			return nil, ErrHarnessRpcRefused
		}
		reply.View, reply.Agent = self.id.String(), row.Id.String()
		reply.Agents = []HarnessManageAgent{*row}
	case "command":
		var args HarnessRemoteCommand
		if !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		id, ok := harnessWatchId(args.Agent)
		if !ok || self.attached != (Id{}) && self.attached != id {
			return nil, ErrHarnessRpcRefused
		}
		switch args.Mode {
		case HarnessRpcPrompt, HarnessRpcSteer, HarnessRpcFollowUp:
			if args.Text == "" {
				return nil, ErrHarnessRpcRefused
			}
		case HarnessRpcAbort:
			if args.Text != "" {
				return nil, ErrHarnessRpcRefused
			}
		default:
			return nil, ErrHarnessRpcRefused
		}
		err = self.link.Command(ctx, id, args.Mode, args.Text)
	case HarnessRpcDeadline:
		var args HarnessRemotePersonAct
		if !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		id, ok := harnessWatchId(args.Agent)
		if !ok || self.attached != (Id{}) && self.attached != id {
			return nil, ErrHarnessRpcRefused
		}
		reply.Reading, err = self.link.PersonAct(ctx, id, p.Operation, args.Params)
	case "launch":
		var args HarnessRemoteLaunch
		if self.attached != (Id{}) || !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		var id Id
		id, err = self.link.Launch(ctx, &HarnessAgentSpec{Name: args.Name, Model: args.Model, Tools: args.Tools, Instructions: args.Instructions, Budget: args.Budget, GitHostRepositories: args.GitRepositories})
		reply.Agent = id.String()
	case "models":
		var args HarnessRemoteModels
		if self.attached != (Id{}) || !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		reply.Picker, err = self.link.Models(ctx, &args)
	case "watch":
		var options HarnessWatchOptions
		if !harnessRemoteBody(p.Body, &options) {
			return nil, ErrHarnessRpcRefused
		}
		if self.attached != (Id{}) {
			if len(options.Agents) != 0 && (len(options.Agents) != 1 || options.Agents[0] != self.attached.String()) {
				return nil, ErrHarnessRpcRefused
			}
			options.Agents = []string{self.attached.String()}
		}
		reply.Starts, err = self.link.watchLink(ctx, &options, self.deliver)
	case HarnessRemoteTune:
		var args HarnessTuneCall
		if self.heldSession() != nil || !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		reply.Tune, err = self.link.Tune(ctx, &args)
	case HarnessRemoteNames:
		var args HarnessNamesCall
		if self.heldSession() != nil || !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		reply.Names, err = self.link.Names(ctx, &args)
	case HarnessRemoteRunAct:
		var args HarnessRunActCall
		if self.session != nil || !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		if id, ok := harnessWatchId(args.Agent); !ok || self.attached != (Id{}) && self.attached != id {
			return nil, ErrHarnessRpcRefused
		}
		reply.RunAct, err = self.link.RunAct(ctx, &args)
	case HarnessRemoteStopAsking:
		var args HarnessStopAskingCall
		if self.heldSession() != nil || !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		err = self.link.StopAsking(ctx, &args)
	case "events":
		if !harnessRemoteBody(p.Body, &struct{}{}) {
			return nil, ErrHarnessRpcRefused
		}
		reply.Events, reply.Gap, err = self.read()
	case "respond_ui":
		var args struct {
			Id        string  `json:"id"`
			Value     *string `json:"value,omitempty"`
			Confirmed *bool   `json:"confirmed,omitempty"`
			Cancelled bool    `json:"cancelled,omitempty"`
		}
		if !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		err = self.answer(ctx, &HarnessUiResponse{Id: args.Id, Value: args.Value, Confirmed: args.Confirmed, Cancelled: args.Cancelled})
	case "questions":
		var args HarnessRemoteQuestion
		if !harnessRemoteBody(p.Body, &args) || args.Response != nil {
			return nil, ErrHarnessRpcRefused
		}
		// a host that refuses the read still showed the watch its questions
		if err = self.readQuestions(ctx, args.Agent, args.Run); err == nil || errors.Is(err, ErrHarnessRpcRefused) {
			reply.Questions, err = self.pendingQuestions(args.Agent, args.Run), nil
		}
	case "answer_question":
		var args HarnessRemoteQuestion
		if !harnessRemoteBody(p.Body, &args) {
			return nil, ErrHarnessRpcRefused
		}
		err = self.answerQuestion(ctx, &args)
	default:
		return nil, ErrHarnessRpcRefused
	}
	if err != nil {
		if (p.Operation == "manage" || p.Operation == "models" || p.Operation == "watch") && self.reconnecting(ctx) {
			// the link ended after the view found it up, and none of these does anything on its host
			return nil, ErrHarnessRemoteReconnecting
		}
		return nil, self.unsent(ctx, err)
	}
	// the answer to a command may have taken its time, in which the run can move to another device
	if !self.answered(ctx) || self.pack != nil && (len(reply.Events)+len(reply.Questions) != 0 || p.Operation == "command") && !self.currentPackSession(ctx) {
		return nil, ErrHarnessRpcRefused
	}
	return reply, nil
}

// Decode once, requiring the exact spelling, no aliases, nulls or
// duplicates, even on requests carrying optional fields.
func sshControlFields(raw json.RawMessage, dst any, names ...string) bool {
	var fields map[string]json.RawMessage
	if !utf8.Valid(raw) || !harnessRemoteBody(raw, &fields) || !harnessRemoteBody(raw, dst) {
		return false
	}
	for _, name := range names {
		if value, present := fields[name]; present {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return false
			}
			delete(fields, name)
		}
	}
	return len(fields) == 0
}
