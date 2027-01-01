//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Native sessions and their member-scoped list (§7.10 and §15.3).
// Reading a roster uses local observations only. It performs no probe
// or remote execution and opens no transport.
package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
)

// The file editor's optional person-only session binding (§39.18).
// The editor owns the selected workspace and all file operations.
type remoteHarnessFileHost interface {
	AttachFileSession(string, interface {
		Call(context.Context, *HarnessRpcCommand) (*HarnessRpcResponse, error)
	}) (func(), error)
}

// Local sources for an app session. Open returns an already admitted link
// and a grant check for this exact target. Watch observes local changes.
type RemoteHarnessHost struct {
	scheduler   func(context.Context, RemoteHarnessTarget) (*HarnessHostSample, error)
	enclaveDial SshDeviceDial
	// the commands' connections to enclaves
	commands *sshCommandConnections
	shared   bool // native SSH management has a single transport per target
	// hears of each link to a target that opened, whatever a probe met before
	opened func(RemoteHarnessTarget)
	launch func(context.Context, *harnessAgent, RemoteHarnessTarget) (*HarnessRemoteSession, error)
	// Whether a device can be reached at all, by a connection that says nothing. Nil where only a launch can tell.
	answers func(context.Context, RemoteHarnessTarget) error
	// An agent can request current identifiers through this read-only source. It never opens a person's session.
	ListAgents func(context.Context, RemoteHarnessTarget) ([]HarnessManageAgent, error)
	Manage     func(context.Context, RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error)
	Enclaves   func(context.Context, Id) ([]RemoteHarnessEnclave, error)
	Observe    func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error)
	Open       func(context.Context, RemoteHarnessTarget, Id) (*HarnessRemoteSessionArgs, error)
	Watch      func(func()) func()
}

// A read or a session must be admitted by the current observation.
func (self *RemoteHarnessHost) valid() bool {
	return self.Observe != nil || self.Open == nil && self.Manage == nil && self.ListAgents == nil && self.launch == nil
}

// Restrict the opening request to a known target and an existing session.
func (self *Sidecar) AttachRemoteHarness(ctx context.Context, name string, sessionId Id) (*HarnessRemoteSession, error) {
	if sessionId == (Id{}) {
		return nil, ErrRemoteHarnessUnavailable
	}
	return self.openRemoteHarness(ctx, name, sessionId)
}

// Open the person's management view. Requested devices can be selected
// by exact id without exposing a directory of another member's devices.
// File commands belong only to the owner's separate session link.
func (self *Sidecar) ManageRemoteHarness(ctx context.Context, name string) (*HarnessRemoteSession, error) {
	if self == nil || ctx.Value(sshJoinTarget{}) != nil {
		return nil, ErrHarnessRpcRefused
	}
	if session, requested, err := self.requestedDeviceManagement(ctx, nil, name); requested {
		if err != nil {
			self.notOpened(name, "no link", err)
		}
		return session, err
	}
	return self.openRemoteHarness(ctx, name, Id{})
}

// The host binds the transport to the current target and admission. A
// detached binding must not authorize a later operation.
func (self *Sidecar) openRemoteHarness(ctx context.Context, name string, sessionId Id) (*HarnessRemoteSession, error) {
	return self.openRemoteHarnessAs(ctx, nil, name, sessionId)
}

// openRemoteHarness by permit, nil for an app's own over its member replica.
func (self *Sidecar) openRemoteHarnessAs(ctx context.Context, permit *harnessLinkPermit, name string, sessionId Id) (*HarnessRemoteSession, error) {
	capture := memberTeamScopeCapture(self.CaptureMemberTeamScope)
	if permit != nil {
		if !permit.current() {
			return nil, ErrHarnessRpcRefused
		}
		capture = permit.capture
	}
	holder, selected := name, name
	_, joining := ctx.Value(sshJoinTarget{}).(Id)
	if permit != nil && !joining && permit.ownEnclaves != strings.HasPrefix(name, harnessOwnEnclaves) {
		// refused below by its kind, so it isn't even asked whether it answers
		selected = remoteHarnessNoProbe
	}
	list, targets, host, err := self.remoteHarnessTargetsFor(ctx, capture, selected, Id{})
	if err != nil {
		return nil, err
	}
	if joining {
		name, err = sshJoinHarnessName(holder, targets)
		if err != nil {
			return nil, err
		}
	}
	rowIndex := slices.IndexFunc(list.Harnesses, func(row *RemoteHarnessListEntry) bool { return row.Id == name })
	if rowIndex < 0 {
		return nil, self.harnessAbsence(ctx, capture, list, name)
	}
	if err := list.Harnesses[rowIndex].refusal(targets[name]); err != nil {
		return nil, err
	}
	target := targets[name]
	if permit != nil && permit.ownEnclaves != (target.EnclaveId != (Id{})) {
		// a permission opens nothing of the other kind, whatever name led there
		return nil, ErrRemoteHarnessUnavailable
	}
	target.personOnly = permit != nil
	opened, err := self.openRemoteHarnessTarget(ctx, host, target, sessionId)
	if err != nil {
		return nil, err
	}
	if permit != nil {
		if err := permit.opened(opened); err != nil {
			opened.Close()
			return nil, err
		}
		// Only now that the link is in the record: a place for the steps of this computer's own agents, an enclave's
		// its free capacity alone, while the permission and the session last. A link that only manages is none.
		opened.onClose(self.attachRemoteHost(host, target, permit, opened))
	}
	if joining {
		// Keep event delivery bound to the identifier selected in T9. The
		// authenticated target name is still used for the transport itself.
		opened.targetName = holder
	}
	return opened, nil
}

// Read the list for a person or an agent that asks for it, or for one of its
// targets. A configuration that arrives meanwhile refuses the whole list, which
// is then read under the new one. So does a lock other work holds for a moment,
// which is waited for. On a computer that runs ur it is the member's own
// enclaves alone (internalHarnessScope).
func (self *Sidecar) remoteHarnessTargets(ctx context.Context, name string) (*RemoteHarnessList, map[string]RemoteHarnessTarget, *RemoteHarnessHost, error) {
	capture, name := self.internalHarnessScope(name)
	return self.remoteHarnessTargetsFor(ctx, capture, name, Id{})
}

// Open only an authorized and answering target.
func (self *RemoteHarnessListEntry) available() bool {
	return self.Reach == "allowed" && (self.State == "reachable" || self.State == "running")
}

// Why the row's target can't be opened, nil where opening may dial it.
func (self *RemoteHarnessListEntry) refusal(target RemoteHarnessTarget) error {
	switch {
	case self.DeniedBy != "":
		return &HarnessLinkRefusal{Reason: self.DeniedBy}
	case !self.openable(target):
		return ErrRemoteHarnessUnavailable
	}
	return nil
}

// Whether opening may dial target, the row's own. The roster asks a host at
// most once an interval (QD-1416), so its row can say for up to a minute what
// a probe met before the host woke, or nothing where the configuration moved
// since. The opening's own handshake decides then, under the same policy. An
// enclave names a writer only while it runs and is admitted, so one that is
// stopped or on its way is not dialed.
func (self *RemoteHarnessListEntry) openable(target RemoteHarnessTarget) bool {
	return self.available() || self.away() || self.Reach == RemoteHarnessReachUnknown && target.writer != (Id{})
}

// Whether the roster's last probe of an admitted target went unanswered.
func (self *RemoteHarnessListEntry) away() bool {
	return self.Reach == "allowed" && self.State == "not answering"
}

// Pin discovery and opening to the same member, caller and target. The
// transport has to check the exact grant again before each operation.
func (self *Sidecar) openRemoteHarnessTarget(ctx context.Context, host *RemoteHarnessHost, target RemoteHarnessTarget, sessionId Id) (*HarnessRemoteSession, error) {
	return self.openRemoteHarnessChecked(ctx, host, target, sessionId, nil)
}

// A narrower personal route may bind additional live conditions. It cannot
// replace the target's ordinary current authority or its transport check.
func (self *Sidecar) openRemoteHarnessChecked(ctx context.Context, host *RemoteHarnessHost, target RemoteHarnessTarget, sessionId Id, check func(context.Context) error) (*HarnessRemoteSession, error) {
	if check != nil && check(ctx) != nil {
		return nil, ErrHarnessRpcRefused
	}
	if value := ctx.Value(sshJoinTarget{}); value != nil {
		if held, ok := value.(Id); !ok || held == (Id{}) || held != sessionId ||
			ctx.Value(sshSchedulerTarget{}) != nil || ctx.Value(sshLaunchTarget{}) != nil || ctx.Value(sshCommandDialKey{}) != nil {
			return nil, ErrHarnessRpcRefused
		}
	}
	if target.scopeLock == nil {
		target.scopeLock = new(sync.Mutex)
	}
	if host == nil || ctx.Err() != nil || !target.standing() {
		return nil, ErrRemoteHarnessUnavailable
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil || component.current() != host {
		return nil, ErrRemoteHarnessUnavailable
	}
	var args *HarnessRemoteSessionArgs
	switch {
	case sessionId == (Id{}) && host.Manage != nil:
		args, err = host.Manage(ctx, target)
	case sessionId != (Id{}) && host.Open != nil:
		args, err = host.Open(ctx, target, sessionId)
	default:
		return nil, ErrRemoteHarnessUnavailable
	}
	if err != nil {
		return nil, err
	}
	if args == nil || args.Link == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	if host.opened != nil {
		host.opened(target)
	}
	options := *args
	options.target = target.writer
	options.targetName, options.sessionId = target.Name, sessionId
	authorize := options.Authorize
	options.Authorize = func(ctx context.Context, link HarnessAttachLink, caller Id) error {
		if caller != target.CallerId || authorize == nil {
			return ErrHarnessRpcRefused
		}
		if ctx.Err() != nil || component.current() != host || !target.standing() ||
			sshJoinedRun(link) != (Id{}) && !sshJoinTargetMatches(link, target) {
			return ErrHarnessRpcRefused
		}
		if check != nil && check(ctx) != nil {
			return ErrHarnessRpcRefused
		}
		return authorize(ctx, link, caller)
	}
	joinOnly, joining := ctx.Value(sshJoinTarget{}).(Id)
	if joining || sshJoinedRun(args.Link) != (Id{}) {
		if !joining || joinOnly != sessionId || !sshJoinLink(args.Link, sessionId) || !sshJoinTargetMatches(args.Link, target) {
			args.Link.Close()
			return nil, ErrHarnessRpcRefused
		}
		// No editor, host registration or management channel on Join.
		options.OnOpen = nil
		options.fileGuest = Id{}
		options.enclaveEntry = false
		return newHarnessRemoteEndpoint(ctx, &options, HarnessRpcCaller, HarnessRpcModeSession)
	}
	if sessionId == (Id{}) {
		return newHarnessRemoteEndpoint(ctx, &options, HarnessRpcCaller, HarnessRpcModeManage)
	}
	if target.personOnly && target.EnclaveId == (Id{}) {
		// The files of a session are the whole process's: under ur daemon any caller could use them, so another device's
		// stay closed. Its place for agents' steps is registered with the permission (openRemoteHarnessAs).
		return NewHarnessRemoteSession(ctx, &options)
	}
	if editor, ok := any(self).(remoteHarnessFileHost); ok {
		register := options.OnOpen
		options.OnOpen = func(session *HarnessRemoteSession) (func(), error) {
			var release func()
			if register != nil {
				var err error
				release, err = register(session)
				if err != nil || release == nil {
					return release, err
				}
			}
			detach, err := editor.AttachFileSession(target.Name, session)
			if err != nil || detach == nil {
				if detach != nil {
					detach()
				}
				if release != nil {
					release()
				}
				return nil, ErrRemoteHarnessUnavailable
			}
			return func() {
				detach()
				if release != nil {
					release()
				}
			}, nil
		}
	}
	if target.personOnly {
		// The files of a session in the person's own enclave are open to their other calls of ur daemon too, which could
		// open the session itself (harness_enclave_link.go).
		return NewHarnessRemoteSession(ctx, &options)
	}
	// Keep status ownership exactly as long as this session's other
	// registrations. The management transport above never invokes this hook.
	previous := options.OnOpen
	options.OnOpen = func(session *HarnessRemoteSession) (func(), error) {
		var disconnect func()
		if previous != nil {
			var err error
			disconnect, err = previous(session)
			if err != nil || disconnect == nil {
				return disconnect, err
			}
		}
		detach := self.attachRemoteHost(host, target, nil, session)
		return func() {
			detach()
			if disconnect != nil {
				disconnect()
			}
		}, nil
	}
	return NewHarnessRemoteSession(ctx, &options)
}

// A live list is an explicit, read-only request. Keep nonanswering rows
// visible without substituting cached agent data for an unavailable reply.
// Never open an unrelated target when the user selected one enclave.
func (self *Sidecar) RemoteHarnessSnapshot(ctx context.Context, enclave string, live bool) (*RemoteHarnessList, error) {
	selected := ""
	if enclave != "" {
		selected = self.namedRemoteHarness(ctx, "enclave:"+enclave)
	}
	return self.remoteHarnessSnapshot(ctx, self.CaptureMemberTeamScope, selected, live)
}

// Apply a verified filter before any observation or live read. ur daemon, which
// has no member replica, asks the member's own enclaves alone for their agents
// (owner decision 1682), over a permission made here for this one reading. A
// device keeps its row as it is listed: a link to one needs the unlock.
func (self *Sidecar) remoteHarnessSnapshot(ctx context.Context, capture memberTeamScopeCapture, selected string, live bool) (*RemoteHarnessList, error) {
	list, targets, host, err := self.remoteHarnessTargetsFor(ctx, capture, selected, Id{})
	if err != nil {
		return nil, err
	}
	if selected != "" {
		id := selected
		index := slices.IndexFunc(list.Harnesses, func(row *RemoteHarnessListEntry) bool { return row.Id == id })
		if index < 0 {
			return nil, ErrRemoteHarnessUnavailable
		}
		list.Harnesses = []*RemoteHarnessListEntry{list.Harnesses[index]}
	}
	if !live {
		return list, nil
	}
	if host == nil || host.Manage == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	life, end := context.WithCancel(ctx)
	defer end()
	permit := self.ownEnclavePermit(life)
	for _, row := range list.Harnesses {
		if permit != nil && targets[row.Id].EnclaveId == (Id{}) {
			if row.Id == selected {
				return nil, ErrMemberTeamScopeRefused
			}
			continue
		}
		row.Agents = nil
		if !row.available() {
			continue
		}
		if host.shared {
			link, err := self.openHarnessManagementAs(life, permit, row.Id)
			if err != nil {
				return nil, err
			}
			agents, err := link.Agents(ctx)
			link.Close()
			if err != nil {
				return nil, err
			}
			row.Agents, row.Live = agents, true
			continue
		}
		session, err := self.openRemoteHarnessTarget(ctx, host, targets[row.Id], Id{})
		if err != nil {
			return nil, err
		}
		agents, err := session.listAgents(ctx)
		session.Close()
		if err != nil {
			return nil, err
		}
		row.Agents, row.Live = agents, true
	}
	for _, row := range list.Harnesses {
		if !targets[row.Id].currentScope() {
			return nil, ErrMemberTeamScopeRefused
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return list, nil
}

// Read only the metadata reply from the native management endpoint.
func (self *HarnessRemoteSession) listAgents(ctx context.Context) ([]HarnessManageAgent, error) {
	if self.codec.Mode() != HarnessRpcModeManage {
		return nil, ErrHarnessRpcRefused
	}
	response, err := self.Call(ctx, NewHarnessRpcCommand(self.codec.newId(), HarnessRpcListAgents))
	if err != nil {
		return nil, err
	}
	var listing HarnessManageListReply
	if !response.Success || json.Unmarshal(response.Data, &listing) != nil || listing.Agents == nil {
		return nil, ErrHarnessRpcRefused
	}
	if sshRequestedManagement(self.codec.link) {
		harnessRequestedList(&listing)
	}
	return listing.Agents, nil
}
