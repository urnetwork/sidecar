//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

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
	control.listScope = harnessDaemonListScope(call.Sidecar)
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
		return nil, ErrHarnessPersonOnly
	}
	params := &HarnessRemoteParams{}
	if !harnessRemoteBody(call.Params, params) || params.Network != call.Network {
		return nil, errHarnessDaemonParams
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
	for _, told := range []error{ErrHarnessRemoteOutdated, ErrHarnessRemoteMissed} {
		if errors.Is(err, told) {
			return nil, told
		}
	}
	if errors.Is(err, ErrMemberTeamScopeRefused) && params.Operation == "list" {
		return nil, err
	}
	if err != nil {
		return nil, ErrHarnessRpcRefused
	}
	if reply, ok := result.(*HarnessRemoteReply); ok && reply != nil && reply.List != nil {
		harnessDaemonListed(reply.List)
	}
	return result, nil
}

// The member scope over the daemon's own follower, for listing the member's other devices to the person's own control
// session (decided 2026-12-23, §7.10). A listing asks the person nothing, so it opens no link: a device's management, a
// joined session and an agent's tools keep the replica's form, which ur daemon has none of.
func harnessDaemonListScope(core *Sidecar) memberTeamScopeCapture {
	return core.captureDaemonMemberTeamScope
}

// Leaves names, ids and states in a listing that no link was opened for. What an agent wrote of its own work is for
// the person who joins it.
func harnessDaemonListed(list *RemoteHarnessList) {
	for _, row := range list.Harnesses {
		if row.Live {
			continue
		}
		for i := range row.Agents {
			row.Agents[i].Summary = nil
		}
	}
}

// A single connection owns the read side and its confirmed dispatch.
func newHarnessDaemonRemote(person func(context.Context, *DaemonCall) bool, presence func(*Sidecar) SidecarPresenceCheck, hosted func() []DaemonNetwork) *harnessDaemonRemote {
	return &harnessDaemonRemote{reviews: map[*HarnessRemoteControl]harnessDeviceDecision{}, controls: map[harnessDaemonRemoteOwner]*HarnessRemoteControl{}, person: person, presence: presence, hosted: hosted}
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
	table := SystemProcessTable()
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
