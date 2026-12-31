//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// In-process views and the authenticated daemon use identical closed
// operations. The daemon also checks peer process ancestry, network and
// control session before each dispatch and before returning its result.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
)

// A view belongs to a concrete control connection and hosted network.
// A process id by itself cannot identify a session after reconnect.
type harnessDaemonRemoteOwner struct {
	done    <-chan struct{}
	network Id
	core    *Sidecar
	peer    int64
}

// Keep the view until this session's reader reports closure. A caller
// with no connection lifetime can never open a view.
type harnessDaemonRemote struct {
	hosted   func() []DaemonNetwork
	presence func(*Sidecar) SidecarPresenceCheck
	lock     sync.Mutex
	controls map[harnessDaemonRemoteOwner]*HarnessRemoteControl
	reviews  map[*HarnessRemoteControl]harnessDeviceDecision
	person   func(context.Context, *DaemonCall) bool
	// how the computer's unlock is asked for before a link now, nil or answering nil for a computer with none
	askLink func() harnessLinkAsk
	// how the person is asked for a login as root in an enclave, nil for a daemon with no way to
	askRoot sshRootAsk
	// where this device's end of a link is written
	linkRecord func(*Sidecar) (RecordWriter, error)
	// the hosted network whose lost keys alone keep a call's caller from being told from an agent, nil for none and where
	// nobody can say
	lostNetwork func(context.Context, *DaemonCall) *Id
}

// Preserve the existing cross-network ancestry check on every request,
// including list, polling and release.
func (self *harnessDaemonRemote) admitted(ctx context.Context, call *DaemonCall) bool {
	if ctx.Err() != nil || call == nil || !call.Confirmed || call.Hello == nil || call.Hello.PeerPid <= 0 || call.SessionDone == nil ||
		call.Sidecar == nil || call.NetworkId == (Id{}) || self.person == nil {
		return false
	}
	select {
	case <-call.SessionDone:
		return false
	default:
	}
	if !self.person(ctx, call) {
		return false
	}
	enrolled := call.Sidecar.NetworkId()
	return enrolled != nil && *enrolled == call.NetworkId
}

// The refusal of a call that was not admitted. While a hosted network has lost its keys nobody can tell its sessions from
// the person's programs, so the person's own app is refused too, and reads why. A caller that a network knows as an
// agent's does not.
func (self *harnessDaemonRemote) notAdmitted(ctx context.Context, call *DaemonCall) error {
	if self.lostNetwork == nil || call == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Hello.fromContainer ||
		self.lostNetwork(ctx, call) == nil {
		return ErrHarnessPersonOnly
	}
	return &HarnessLinkRefusal{Reason: HarnessLinkUnlockKeysLost}
}

// Only the authenticated reader's session lifetime owns this table entry.
// A single request's shorter deadline cannot release a different view.
func (self *harnessDaemonRemote) control(call *DaemonCall) *HarnessRemoteControl {
	key := harnessDaemonRemoteOwner{done: call.SessionDone, network: call.NetworkId, core: call.Sidecar, peer: int64(call.Hello.PeerPid)}
	self.lock.Lock()
	defer self.lock.Unlock()
	if existing := self.controls[key]; existing != nil {
		return existing
	}
	ctx, cancel := context.WithCancel(context.Background())
	control := call.Sidecar.NewHarnessRemoteControl(ctx)
	control.listScope = harnessDaemonScope(call.Sidecar)
	links := self.deviceLinks(control.owner, call)
	control.permitLink = links.permit
	control.rootLogin = self.rootLogin(links)
	control.presence = self.presence
	control.terminalOwner = self.terminalOwner(call)
	self.controls[key] = control
	go func() {
		<-key.done
		cancel()
		self.lock.Lock()
		delete(self.controls, key)
		delete(self.reviews, control)
		self.lock.Unlock()
		control.Close()
	}()
	return control
}

// No arbitrary method names, signed origin overrides or untyped proxy
// requests can cross this boundary.
func (self *harnessDaemonRemote) handle(ctx context.Context, call *DaemonCall) (any, error) {
	if !self.admitted(ctx, call) {
		return nil, self.notAdmitted(ctx, call)
	}
	params := &HarnessRemoteParams{}
	if !harnessRemoteBody(call.Params, params) || params.Network != call.Network {
		return nil, errHarnessDaemonParams
	}
	if !params.forMemberOf(call.Sidecar) {
		return nil, ErrMemberTeamScopeRefused
	}
	control := self.control(call)
	if !self.admitted(ctx, call) {
		return nil, ErrHarnessPersonOnly
	}
	var result any
	var err error
	switch params.Operation {
	case HarnessDeviceManage, HarnessDeviceContinue:
		result, err = self.device(ctx, call, control, params)
	default:
		result, err = control.Call(ctx, params)
	}
	if !self.admitted(ctx, call) {
		return nil, ErrHarnessPersonOnly
	}
	for _, told := range []error{ErrHarnessRemoteReconnecting, ErrHarnessRemoteOutdated, ErrHarnessRemoteMissed, ErrHarnessTuneOutdated,
		ErrHarnessStopAskingOutdated, ErrHarnessNamesOutdated, ErrHarnessRunActOutdated} {
		if errors.Is(err, told) {
			return nil, told
		}
	}
	if errors.Is(err, ErrMemberTeamScopeRefused) && params.Operation == "list" {
		return nil, err
	}
	if refusal := (*HarnessLinkRefusal)(nil); errors.As(err, &refusal) {
		return nil, refusal
	}
	if err != nil && harnessKeyOperation(params.Operation) {
		// the person asked for their own device's key, and can act on why it is refused
		if message := harnessKeyRefusal(err); message != "" {
			return nil, errors.New(message)
		}
	}
	if err != nil {
		return nil, sshEnclaveRefusalOf(err, ErrHarnessRpcRefused)
	}
	if reply, ok := result.(*HarnessRemoteReply); ok && reply != nil && reply.List != nil {
		self.listed(reply.List)
	}
	return result, nil
}

// The member scope over the daemon's own follower, for the person's own control session (decided 2026-12-23, §7.10): it
// lists the member's other devices, which asks nothing and opens no link, and opens links to one by the person's
// permission (harness_device_link.go). What the person, their agents and their programs do in the member's own enclaves
// takes the same follower's scope by a name of its own (captureEnclaveCommandScope), and so does the link to a teammate's
// session that its person allowed this one (teamAgentWay; owner decision 1734), which no harness.remote call opens. A
// device that is to be asked for its agents without its link, and one that an agent names, keep the replica's form, which
// ur daemon has none of.
func harnessDaemonScope(core *Sidecar) memberTeamScopeCapture {
	return core.captureDaemonMemberTeamScope
}

// What ur harness ls asks ur daemon for, whose method checked that a person asks: every harness of the member's, or the
// one enclave of that name. live asks their own enclaves for their agents, each over a link that this reading ends (owner
// decision 1682), and no device, whose link needs the computer's unlock.
func (self *Sidecar) DaemonHarnessSnapshot(ctx context.Context, enclave string, live bool) (*RemoteHarnessList, error) {
	selected := ""
	if enclave != "" {
		selected = self.namedRemoteHarness(ctx, harnessOwnEnclaves+enclave)
	}
	list, err := self.remoteHarnessSnapshot(ctx, harnessDaemonScope(self), selected, live)
	if err != nil {
		return nil, err
	}
	harnessListedBare(list)
	return list, nil
}

// harnessListedBare, and on a computer with no unlock to ask for, that it opens no device, before anybody tries to.
func (self *harnessDaemonRemote) listed(list *RemoteHarnessList) {
	if list.DevicesDeniedBy == "" && self.linkAsk() == nil {
		list.DevicesDeniedBy = HarnessLinkUnlockUnsupported
	}
	harnessListedBare(list)
}

// Leaves names, ids and states in a listing that no link was opened for. What an agent wrote of its own work is for
// the person who joins it.
func harnessListedBare(list *RemoteHarnessList) {
	for _, row := range list.Harnesses {
		if row.Live {
			continue
		}
		for i := range row.Agents {
			row.Agents[i].Summary = nil
		}
	}
}

// How the computer's unlock is asked for now, nil for none.
func (self *harnessDaemonRemote) linkAsk() harnessLinkAsk {
	if self.askLink == nil {
		return nil
	}
	return self.askLink()
}

// A single connection owns the read side and its confirmed dispatch.
func newHarnessDaemonRemote(person func(context.Context, *DaemonCall) bool, presence func(*Sidecar) SidecarPresenceCheck, hosted func() []DaemonNetwork) *harnessDaemonRemote {
	return &harnessDaemonRemote{reviews: map[*HarnessRemoteControl]harnessDeviceDecision{}, controls: map[harnessDaemonRemoteOwner]*HarnessRemoteControl{}, person: person, presence: presence, hosted: hosted, linkRecord: harnessDaemonLinkRecord}
}

// Use only the existing local, confirmed network control path.
func (self *harnessDaemonRemote) method() *DaemonMethod {
	return &DaemonMethod{Name: HarnessDaemonMethodRemote, Network: true, Confirm: true, Handler: self.handle}
}

// Pin the confirmed control to the actual process. A recycled PID, an
// unreadable parent or a process inside a container is never a person.
func (self *harnessDaemonRemote) terminalOwner(call *DaemonCall) func(context.Context) bool {
	peer := int(call.Hello.PeerPid)
	if self.hosted == nil || call.Sidecar.settings == nil || call.Sidecar.settings.Ingest == nil ||
		call.Hello.Mode != DaemonModeControl || call.Hello.fromContainer || int64(peer) != call.Hello.PeerPid {
		return func(context.Context) bool { return false }
	}
	table := call.Sidecar.settings.Ingest.processTable()
	depth := call.Sidecar.settings.Ingest.AncestorDepthCount
	chain := sshProcessChain(table, peer, depth)
	if len(chain) == 0 || !call.Hello.PeerIs(chain[0]) {
		return func(context.Context) bool { return false }
	}
	witness := &DaemonCall{Hello: &DaemonHello{PeerPid: call.Hello.PeerPid, PeerStartMillis: call.Hello.PeerStartMillis, Mode: DaemonModeControl}, NetworkId: call.NetworkId, Sidecar: call.Sidecar, Confirmed: call.Confirmed, SessionDone: call.SessionDone}
	return func(ctx context.Context) bool {
		if !self.admitted(ctx, witness) {
			return false
		}
		if !slices.Equal(chain, sshProcessChain(table, peer, depth)) {
			return false
		}
		// The general ancestry reader skips unreadable run files.
		// No login, including a root login, can rely on that absence.
		if harnessDaemonHostedAncestor(ctx, witness, self.hosted, func(core *Sidecar, ctx context.Context, pid int) bool {
			store, err := core.Runs()
			if err != nil || pid != peer {
				return true
			}
			id, err := store.sshRun(ctx, chain)
			return err != nil || id != (Id{})
		}) {
			return false
		}
		return ctx.Err() == nil && slices.Equal(chain, sshProcessChain(table, peer, depth))
	}
}
