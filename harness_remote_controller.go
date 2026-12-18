//go:build !ios_extension && !sidecar_http && !js

// Native sessions and their member-scoped list (§7.10 and §15.3).
// Reading a roster uses local observations only. It performs no probe
// or remote execution and opens no transport.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
)

// One target from the member's verified enclave settings. The indexer
// has no Harness. The host supplies only this member's agents' enclaves.
type RemoteHarnessEnclave struct {
	// The verified current agents' admission, if observed. No other device's cards are listed.
	SidecarId   Id
	Name        string
	EnclaveId   Id
	Incarnation uint64
	State       string
}

// An admission belongs to this exact enrolled caller and target, including
// the current incarnation when addressing an enclave.
type RemoteHarnessTarget struct {
	// The writer eligible for agent cards when verified by this list.
	writer      Id
	NetworkId   Id
	MemberId    Id
	CallerId    Id
	scope       *MemberTeamScope
	Name        string
	DeviceId    Id
	EnclaveId   Id
	Incarnation uint64
}

// Only the host that knows the current grant and the verified endpoint
// may supply an observation. A missing observation gives no permission.
type RemoteHarnessObservation struct {
	Allowed  bool
	Answered bool
	Agents   []HarnessManageAgent
}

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
	// An agent can request current identifiers through this read-only source. It never opens a person's session.
	ListAgents func(context.Context, RemoteHarnessTarget) ([]HarnessManageAgent, error)
	Manage     func(context.Context, RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error)
	Enclaves   func(context.Context, Id) ([]RemoteHarnessEnclave, error)
	Observe    func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error)
	Open       func(context.Context, RemoteHarnessTarget, Id) (*HarnessRemoteSessionArgs, error)
	Watch      func(func()) func()
}

// The local host is optional. The signed device roster needs no host.
type remoteHarnessComponent struct {
	stateLock sync.Mutex
	host      *RemoteHarnessHost
}

// Per-device controller component.
const remoteHarnessComponentName = "remote-harnesses"

// An attachment cannot be attempted without the host authorization checks.
var ErrRemoteHarnessUnavailable = errors.New("no authorized harness is available for this target")

// Each enrolled device owns its binding.
func init() {
	registerComputeComponent(remoteHarnessComponentName, func(*Sidecar) (*remoteHarnessComponent, error) {
		return &remoteHarnessComponent{}, nil
	}, nil)
}

// Bind one source of local observations. A late detach cannot clear a
// new host and outstanding sessions recheck the current binding.
func (self *Sidecar) InstallRemoteHarnessHost(host RemoteHarnessHost) (func(), error) {
	if (host.Open != nil || host.Manage != nil || host.ListAgents != nil) && host.Observe == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return nil, err
	}
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	if component.host != nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	component.host = &host
	return func() {
		component.stateLock.Lock()
		defer component.stateLock.Unlock()
		if component.host == &host {
			component.host = nil
		}
	}, nil
}

// Take a snapshot before invoking callbacks.
func (self *remoteHarnessComponent) current() *RemoteHarnessHost {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.host
}

// A device or enclave together with verified agent metadata. Keep
// member-only roster rows independent of this optional observation.
type RemoteHarnessListEntry struct {
	RemoteHarnessView
	Agents []HarnessManageAgent `json:"agents,omitempty"`
	Live   bool                 `json:"live,omitempty"`
}

// A merged, read-only list and the parts missing from this device.
type RemoteHarnessList struct {
	Harnesses []*RemoteHarnessListEntry `json:"harnesses"`
	NotBuilt  []string                  `json:"not_built"`
}

// Resolve the current signed member without accepting one from a remote
// command. CaptureMemberTeamScope rechecks enrollment and the signed head.
func (self *Sidecar) RemoteHarnessList(ctx context.Context) (*RemoteHarnessList, error) {
	list, _, _, err := self.remoteHarnessList(ctx)
	return list, err
}

// The current member's identities and observations travel together up to
// dispatch. A change to either the verified scope or host discards them.
func (self *Sidecar) remoteHarnessList(ctx context.Context) (*RemoteHarnessList, map[string]RemoteHarnessTarget, *RemoteHarnessHost, error) {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if err != nil || identity == nil || state.NetworkId() != identity.NetworkId {
		return nil, nil, nil, ErrMemberTeamScopeRefused
	}
	member, ok := configRowMember(state.SidecarRow(identity.SidecarId))
	if !ok {
		return nil, nil, nil, ErrMemberTeamScopeRefused
	}
	scope, err := self.CaptureMemberTeamScope(ctx, member)
	if err != nil {
		return nil, nil, nil, err
	}
	if scope.state != state || scope.owner.identity.SidecarId != identity.SidecarId {
		return nil, nil, nil, ErrMemberTeamScopeRefused
	}
	rows, err := self.RemoteHarnessesForMember(ctx, member)
	if err != nil {
		return nil, nil, nil, err
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return nil, nil, nil, err
	}
	host := component.current()
	list := &RemoteHarnessList{Harnesses: make([]*RemoteHarnessListEntry, 0, len(rows)), NotBuilt: []string{}}
	targets := map[string]RemoteHarnessTarget{}
	owner := RemoteHarnessTarget{NetworkId: identity.NetworkId, MemberId: member, CallerId: identity.SidecarId, scope: scope}
	for _, row := range rows {
		target := owner
		target.Name = row.Id
		target.DeviceId, err = ParseId(strings.TrimPrefix(row.Id, "device:"))
		if err != nil {
			return nil, nil, nil, ErrMemberTeamScopeRefused
		}
		target.writer = target.DeviceId
		targets[row.Id] = target
		list.Harnesses = append(list.Harnesses, &RemoteHarnessListEntry{RemoteHarnessView: *row})
	}
	if host == nil || host.Enclaves == nil {
		list.NotBuilt = append(list.NotBuilt, "enclaves")
	} else {
		enclaves, err := host.Enclaves(ctx, member)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, enclave := range enclaves {
			target := owner
			target.Name, target.EnclaveId, target.Incarnation = "enclave:"+enclave.Name, enclave.EnclaveId, enclave.Incarnation
			_, duplicate := targets[target.Name]
			if duplicate || enclave.EnclaveId == (Id{}) || enclave.Incarnation == 0 || enclave.Name == "" ||
				strings.TrimSpace(enclave.Name) != enclave.Name || strings.ContainsAny(enclave.Name, "/\\\r\n\x00") {
				return nil, nil, nil, ErrRemoteHarnessUnavailable
			}
			if enclave.SidecarId != (Id{}) {
				acl, err := state.Acl()
				admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(enclave.SidecarId))
				if err != nil || !ok || !admission.Agents || admission.MemberId != member ||
					admission.EnclaveTagId != EnclaveIdTagAtom(enclave.EnclaveId) || !acl.EvsMember(enclave.SidecarId, member, clockOrReal(self.clock).Now()) {
					return nil, nil, nil, ErrMemberTeamScopeRefused
				}
				target.writer = enclave.SidecarId
			}
			targets[target.Name] = target
			list.Harnesses = append(list.Harnesses, &RemoteHarnessListEntry{RemoteHarnessView: RemoteHarnessView{
				Id: target.Name, Name: enclave.Name, Kind: "enclave", State: enclave.State, Reach: RemoteHarnessReachUnknown,
			}})
		}
	}
	if host == nil || host.Observe == nil {
		list.NotBuilt = append(list.NotBuilt, "probe", "reach", "agents")
	} else {
		for _, row := range list.Harnesses {
			observation, err := host.Observe(ctx, targets[row.Id])
			if err != nil {
				return nil, nil, nil, err
			}
			if observation == nil {
				continue
			}
			if !observation.Allowed {
				row.Reach = "denied"
				continue
			}
			row.Reach = "allowed"
			if row.Kind == "device" {
				row.State = "not answering"
				if observation.Answered {
					row.State = "reachable"
				}
			}
			if observation.Answered {
				row.Agents = slices.Clone(observation.Agents)
			}
		}
	}
	if !scope.Current() || component.current() != host {
		return nil, nil, nil, ErrMemberTeamScopeRefused
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	return list, targets, host, nil
}

// Restrict the opening request to a known target and an existing session.
func (self *Sidecar) AttachRemoteHarness(ctx context.Context, name string, sessionId Id) (*HarnessRemoteSession, error) {
	if sessionId == (Id{}) {
		return nil, ErrRemoteHarnessUnavailable
	}
	return self.openRemoteHarness(ctx, name, sessionId)
}

// Open the person's management view. This endpoint supports the existing
// read-only list operation. File commands remain session-only.
func (self *Sidecar) ManageRemoteHarness(ctx context.Context, name string) (*HarnessRemoteSession, error) {
	return self.openRemoteHarness(ctx, name, Id{})
}

// The host binds the transport to the current target and admission. A
// detached binding must not authorize a later operation.
func (self *Sidecar) openRemoteHarness(ctx context.Context, name string, sessionId Id) (*HarnessRemoteSession, error) {
	list, targets, host, err := self.remoteHarnessList(ctx)
	if err != nil {
		return nil, err
	}
	rowIndex := slices.IndexFunc(list.Harnesses, func(row *RemoteHarnessListEntry) bool { return row.Id == name })
	if rowIndex < 0 || !list.Harnesses[rowIndex].available() {
		return nil, ErrRemoteHarnessUnavailable
	}
	return self.openRemoteHarnessTarget(ctx, host, targets[name], sessionId)
}

// Open only an authorized and answering target.
func (self *RemoteHarnessListEntry) available() bool {
	return self.Reach == "allowed" && (self.State == "reachable" || self.State == "running")
}

// Pin discovery and opening to the same member, caller and target. The
// transport has to check the exact grant again before each operation.
func (self *Sidecar) openRemoteHarnessTarget(ctx context.Context, host *RemoteHarnessHost, target RemoteHarnessTarget, sessionId Id) (*HarnessRemoteSession, error) {
	if host == nil || target.scope == nil || !target.scope.Current() {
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
	options := *args
	authorize := options.Authorize
	options.Authorize = func(ctx context.Context, link HarnessAttachLink, caller Id) error {
		if caller != target.CallerId || authorize == nil {
			return ErrHarnessRpcRefused
		}
		if component.current() != host || !target.scope.Current() {
			return ErrHarnessRpcRefused
		}
		return authorize(ctx, link, caller)
	}
	if sessionId == (Id{}) {
		return newHarnessRemoteEndpoint(ctx, &options, HarnessRpcCaller, HarnessRpcModeManage)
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
	return NewHarnessRemoteSession(ctx, &options)
}

// Forward local inventory notifications. A listener names no target and
// must read a new verified list to observe a change.
func (self *Sidecar) WatchRemoteHarnesses(changed func()) func() {
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil || changed == nil {
		return func() {}
	}
	host := component.current()
	if host == nil || host.Watch == nil {
		return func() {}
	}
	return host.Watch(func() {
		if component.current() == host {
			changed()
		}
	})
}

// A live list is an explicit, read-only request. Keep nonanswering rows
// visible without substituting cached agent data for an unavailable reply.
// Never open an unrelated target when the user selected one enclave.
func (self *Sidecar) RemoteHarnessSnapshot(ctx context.Context, enclave string, live bool) (*RemoteHarnessList, error) {
	list, targets, host, err := self.remoteHarnessList(ctx)
	if err != nil {
		return nil, err
	}
	if enclave != "" {
		id := "enclave:" + enclave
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
	for _, row := range list.Harnesses {
		row.Agents = nil
		if !row.available() {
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
		if !targets[row.Id].scope.Current() {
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
	return listing.Agents, nil
}
