//go:build !ios_extension && !sidecar_http

// Local roster and observation reads shared with the page Worker.
// No session, link or management client is needed for a listing.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// An optional, untrusted summary for a verified sponsor's personal view.
type HarnessManageSummary struct {
	Text      string `json:"text"`
	Writer    Id     `json:"writer"`
	Version   uint64 `json:"version"`
	Untrusted bool   `json:"untrusted"`
}

// One open agent in a receiving Harness's management listing.
type HarnessManageAgent struct {
	Summary *HarnessManageSummary `json:"summary,omitempty"`
	Name    string                `json:"name"`
	Id      Id                    `json:"id"`
	Model   string                `json:"model"`
	Run     Id                    `json:"run"`
	Parent  *Id                   `json:"parent,omitempty"`
	Status  AgentState            `json:"status"`
}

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
	scopeLock   *sync.Mutex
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

// The local host is optional. The signed device roster needs no host.
type remoteHarnessComponent struct {
	// The native controller closes all active links when the enrollment ends.
	links     interface{ close() }
	closed    bool
	stateLock sync.Mutex
	host      *RemoteHarnessHost
	// Room for the one person's request to manage another member's device being read and filed (AskHarnessManagement).
	askTurn chan struct{}
}

// Per-device controller component.
const remoteHarnessComponentName = "remote-harnesses"

// An attachment cannot be attempted without the host authorization checks.
var ErrRemoteHarnessUnavailable = errors.New("no authorized harness is available for this target")

// The holder of the member's enclave settings is away, so nothing is known of the target: it may be authorized still.
var errRemoteHarnessUnread = fmt.Errorf("%w: its settings cannot be read now", ErrRemoteHarnessUnavailable)

// Each enrolled device owns its binding.
func init() {
	registerComputeComponent(remoteHarnessComponentName, func(*Sidecar) (*remoteHarnessComponent, error) {
		return &remoteHarnessComponent{askTurn: make(chan struct{}, 1)}, nil
	}, func(component *remoteHarnessComponent) {
		component.stateLock.Lock()
		component.closed = true
		links := component.links
		component.host, component.links = nil, nil
		component.stateLock.Unlock()
		if links != nil {
			links.close()
		}
	})
}

// Bind one source of local observations. A late detach cannot clear a
// new host and outstanding sessions recheck the current binding.
func (self *Sidecar) InstallRemoteHarnessHost(host RemoteHarnessHost) (func(), error) {
	if !host.valid() {
		return nil, ErrRemoteHarnessUnavailable
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil {
		return nil, err
	}
	component.stateLock.Lock()
	defer component.stateLock.Unlock()
	if component.closed || component.host != nil {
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
	// The configuration the list was read under, where the enclaves' settings could not be read.
	unread *ConfigState
	// Whose list it is.
	member Id
}

// The name of the harness that writes as selected, "device:<sidecar id>". While the enclaves' settings cannot be read, one
// that the signed configuration names an enclave of the list's member is not refused: whoever asks waits for them. Another
// member's is refused at once, as it is once they are read. An admission that lapsed still waits, since a device that
// cannot read the settings may not have the configuration that renewed it either.
func (self *RemoteHarnessList) joinName(selected string, targets map[string]RemoteHarnessTarget) (string, error) {
	name, err := sshJoinHarnessName(selected, targets)
	if err == nil || self.unread == nil {
		return name, err
	}
	if writer, invalid := ParseId(strings.TrimPrefix(selected, "device:")); invalid == nil {
		row := self.unread.SidecarRow(writer)
		admission, ok := ConfigRowEnclaveAdmission(row)
		if ok && admission.Agents && admission.MemberId == self.member && row.GetRevokedAt() == 0 {
			return "", errRemoteHarnessUnread
		}
	}
	return "", err
}

// Resolve the current signed member without accepting one from a remote
// command. CaptureMemberTeamScope rechecks enrollment and the signed head.
func (self *Sidecar) RemoteHarnessList(ctx context.Context) (*RemoteHarnessList, error) {
	list, _, _, err := self.remoteHarnessTargetsFor(ctx, "", Id{})
	return list, err
}

// The selected app account is a restriction on the local signed
// enrollment. A stale account can neither probe another member's
// devices nor receive their observations.
func (self *Sidecar) RemoteHarnessListForMember(ctx context.Context, expectedMemberId Id) (*RemoteHarnessList, error) {
	if expectedMemberId == (Id{}) {
		return nil, ErrMemberTeamScopeRefused
	}
	list, _, _, err := self.remoteHarnessTargetsFor(ctx, "", expectedMemberId)
	return list, err
}

// Internal calls use the current signed enrollment.
func (self *Sidecar) remoteHarnessList(ctx context.Context, selected string) (*RemoteHarnessList, map[string]RemoteHarnessTarget, *RemoteHarnessHost, error) {
	return self.remoteHarnessListFor(ctx, selected, Id{})
}

// The list for the member an app's account names, or for whoever is enrolled
// where expected is zero, read again when the configuration moves meanwhile.
// Every browser build lists hosts, so this stays beside the list.
func (self *Sidecar) remoteHarnessTargetsFor(ctx context.Context, name string, expected Id) (*RemoteHarnessList, map[string]RemoteHarnessTarget, *RemoteHarnessHost, error) {
	for {
		var client *ConfigClient
		if authority, ok := self.authority().(*ConfigAuthority); ok && authority != nil && self.settings != nil {
			client = authority.client
		}
		var before *ConfigState
		if client != nil {
			sshFollowConfig(ctx, client, self.settings.Ssh)
			before = client.State()
		}
		list, targets, host, err := self.remoteHarnessListFor(ctx, name, expected)
		var busy *memberTeamScopeBusy
		if errors.As(err, &busy) && busy.wait(ctx) == nil {
			continue
		}
		if !errors.Is(err, ErrMemberTeamScopeRefused) || ctx.Err() != nil || client == nil ||
			!sshFollowConfig(ctx, client, self.settings.Ssh) && client.State() == before {
			return list, targets, host, err
		}
	}
}

// Wait until this device has followed the newest configuration it was told of.
// The answer is false where there was none to wait for, or it never came.
func sshFollowConfig(ctx context.Context, client *ConfigClient, settings *SshSettings) bool {
	if client == nil || settings == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, settings.ConfigWaitTimeout)
	defer cancel()
	return client.waitHinted(ctx)
}

// checkFollowed for a check that has no enrolled key of this device yet.
func sshCheckFollowed(ctx context.Context, client *ConfigClient, settings *SshSettings, check func() error) error {
	for {
		before := sshKeyConfigState(client)
		err := check()
		if err == nil || ctx.Err() != nil {
			return err
		}
		// A change that arrived since the check is as good as one waited for.
		followed := sshFollowConfig(ctx, client, settings)
		if after := sshKeyConfigState(client); !followed && (after == nil || after == before) {
			return err
		}
	}
}

// Whether this device waits for the consent of the member an Admin admitted it
// for, by the configuration it last verified.
func (self *Sidecar) DeviceUnconsented() bool {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if err != nil || identity == nil || state.NetworkId() != identity.NetworkId {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl.harnessUnconsented(AclSidecarSubject(identity.SidecarId), state.TimeMs())
}

// The current member's identities and observations travel together up to
// dispatch. A change to either the verified scope or host discards them.
// When a target was chosen, never probe another host on its behalf.
func (self *Sidecar) remoteHarnessListFor(ctx context.Context, selected string, expected Id) (*RemoteHarnessList, map[string]RemoteHarnessTarget, *RemoteHarnessHost, error) {
	identity := self.currentIdentity()
	state, err := self.verifiedConfigState()
	if err != nil || identity == nil || state.NetworkId() != identity.NetworkId {
		return nil, nil, nil, ErrMemberTeamScopeRefused
	}
	member, ok := configRowMember(state.SidecarRow(identity.SidecarId))
	if !ok || (expected != (Id{}) && member != expected) {
		return nil, nil, nil, ErrMemberTeamScopeRefused
	}
	if self.DeviceUnconsented() {
		return nil, nil, nil, ErrDeviceUnconsented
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
	list := &RemoteHarnessList{Harnesses: make([]*RemoteHarnessListEntry, 0, len(rows)), NotBuilt: []string{}, member: member}
	targets := map[string]RemoteHarnessTarget{}
	// All copies from this discovery check the same pinned enrollment.
	owner := RemoteHarnessTarget{NetworkId: identity.NetworkId, MemberId: member, CallerId: identity.SidecarId, scope: scope, scopeLock: new(sync.Mutex)}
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
		if errors.Is(err, errRemoteHarnessUnread) && !strings.HasPrefix(selected, "enclave:") {
			// the devices are listed without them, and the list says so; only an enclave that was asked for is an error
			enclaves, err = nil, nil
			list.NotBuilt, list.unread = append(list.NotBuilt, "enclaves"), state
		}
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
				if !remoteHarnessEnclaveAdmitted(state, enclave.SidecarId, enclave.EnclaveId, member, clockOrReal(self.clock).Now().UnixMilli()) {
					return nil, nil, nil, ErrMemberTeamScopeRefused
				}
				target.writer = enclave.SidecarId
			}
			targets[target.Name] = target
			list.Harnesses = append(list.Harnesses, &RemoteHarnessListEntry{RemoteHarnessView: RemoteHarnessView{
				Id: target.Name, Name: enclave.Name, Kind: "enclave", State: enclave.State, Reach: RemoteHarnessReachUnknown,
			}})
		}
		if len(enclaves) != 0 {
			nameImportHarnesses(list, targets, self.importEnclaveNames(ctx))
		}
	}
	if _, joining := ctx.Value(sshJoinTarget{}).(Id); joining {
		selected, err = list.joinName(selected, targets)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	if host == nil || host.Observe == nil {
		list.NotBuilt = append(list.NotBuilt, "probe", "reach", "agents")
	} else {
		for _, row := range list.Harnesses {
			if selected != "" && selected != row.Id {
				continue
			}
			target := targets[row.Id]
			if target.DeviceId != (Id{}) {
				acl, err := state.Acl()
				now := time.UnixMilli(max(state.TimeMs(), clockOrReal(self.clock).Now().UnixMilli()))
				if err != nil || !acl.AllowsDeviceHarnessAttach(AclSidecarSubject(target.CallerId), AclSidecarSubject(target.DeviceId), "agent", now) {
					row.Reach = "denied"
					continue
				}
			}
			observation, err := host.Observe(ctx, target)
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
			if row.Kind == "enclave" && target.writer != (Id{}) {
				row.State = "not answering"
				if observation.Answered {
					row.State = "running"
				}
			}
			if observation.Answered {
				row.Agents = slices.Clone(observation.Agents)
			}
		}
	}
	if !owner.currentScope() || component.current() != host {
		return nil, nil, nil, ErrMemberTeamScopeRefused
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	return list, targets, host, nil
}

// Forward local inventory notifications. A listener names no target and
// must read a new verified list to observe a change.
func (self *Sidecar) WatchRemoteHarnesses(changed func()) func() {
	component, err := sidecarComputeComponent[remoteHarnessComponent](self, remoteHarnessComponentName)
	if err != nil || changed == nil {
		return func() {}
	}
	host := component.current()
	var detach func()
	stop := make(chan struct{})
	publish := func() {
		select {
		case <-stop:
			return
		default:
			changed()
		}
	}
	if host != nil && host.Watch != nil {
		detach = host.Watch(func() {
			if component.current() == host {
				publish()
			}
		})
	}
	// A device admission or withdrawal can change the signed roster
	// independently of a host observation. Never copy rows into events.
	if authority, ok := self.authority().(*ConfigAuthority); ok && authority != nil && authority.client != nil {
		client := authority.client
		if client.position != nil && client.ctx != nil {
			_, next := client.position.Get()
			go func() {
				for {
					select {
					case <-stop:
						return
					case <-client.ctx.Done():
						return
					case <-next:
						_, next = client.position.Get()
						publish()
					}
				}
			}()
		}
	}
	return sync.OnceFunc(func() {
		close(stop)
		if detach != nil {
			detach()
		}
	})
}

// QD-2098. Only the native Join caller supplies this context marker. The
// SSH client proves the same exact run on the verified target channel.
type sshJoinTarget struct{}

// The vault names the actual signer. A current enclave has its own
// writer, bound to the signed member, tag and incarnation by the roster.
// Resolve the selected id exactly once, before probing any endpoint.
func sshJoinHarnessName(selected string, targets map[string]RemoteHarnessTarget) (string, error) {
	var found string
	for name, target := range targets {
		if target.writer == (Id{}) || "device:"+target.writer.String() != selected {
			continue
		}
		device := target.DeviceId == target.writer && name == selected && target.EnclaveId == (Id{}) && target.Incarnation == 0
		enclave := target.DeviceId == (Id{}) && target.EnclaveId != (Id{}) && target.Incarnation != 0 && strings.HasPrefix(name, "enclave:") && name != "enclave:"
		if found != "" || target.Name != name || (!device && !enclave) {
			return "", ErrRemoteHarnessUnavailable
		}
		found = name
	}
	_, alias := targets[selected]
	if found == "" || (found != selected && alias) {
		return "", ErrRemoteHarnessUnavailable
	}
	return found, nil
}

// The member's scope for one request of this device's person. The device's own
// work may hold what the capture reads for a moment, as following a new repo
// does. That says nothing of the host that was asked for, so it is waited out,
// but not for ever.
func (self *Sidecar) settledMemberScope(ctx context.Context, memberId Id) (*MemberTeamScope, error) {
	settings := DefaultSshSettings()
	if held := self.settings; held != nil && held.Ssh != nil {
		settings = held.Ssh
	}
	ctx, cancel := context.WithTimeout(ctx, settings.ScopeBusyTimeout)
	defer cancel()
	return self.captureSettledMemberTeamScope(ctx, memberId)
}

// Serialize checks on one live target. Its scope uses a nonblocking
// snapshot. Concurrent watcher and request checks must not invalidate
// one another, and neither may reuse a previous authorization. This device's
// own work, or a check on another target, may hold what the snapshot reads for
// a moment. The check waits that out, since a refusal ends the link for good.
func (self RemoteHarnessTarget) currentScope() bool {
	if self.scopeLock != nil {
		self.scopeLock.Lock()
		defer self.scopeLock.Unlock()
	}
	if self.scope == nil || self.scope.host == nil {
		return false
	}
	settings := DefaultSshSettings()
	if held := self.scope.host.settings; held != nil && held.Ssh != nil {
		settings = held.Ssh
	}
	if self.scope.host.ctx == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(self.scope.host.ctx, settings.ScopeBusyTimeout)
	defer cancel()
	return remoteHarnessScopeStands(ctx, self.scope)
}

// Whether a link to this target may be opened or used now. A list belongs to
// one configuration, and a link outlives it. So where another one arrived, the
// target is asked for again under that: the same enrollment here, and still
// one of the member's devices with a live key, or the same enclave of the
// member's with its incarnation admitted. The link's transport checks its own
// grant under it as well.
func (self RemoteHarnessTarget) standing() bool {
	if self.currentScope() {
		return true
	}
	if (self.DeviceId == (Id{})) == (self.EnclaveId == (Id{})) {
		return false
	}
	state := self.scope.standing()
	if state == nil {
		return false
	}
	nowMs := clockOrReal(self.scope.host.clock).Now().UnixMilli()
	if self.EnclaveId != (Id{}) {
		return remoteHarnessEnclaveAdmitted(state, self.writer, self.EnclaveId, self.MemberId, nowMs)
	}
	return remoteHarnessDeviceIds(state, self.CallerId, self.MemberId, nowMs, self.scope.host.PairedSshKeys())[self.DeviceId]
}

// Whether state admits the sidecar as an incarnation of the member's own
// agents' enclave, at nowMs or the state's own time past it: a device whose
// clock is behind the entry that admitted the enclave still lists it.
func remoteHarnessEnclaveAdmitted(state *ConfigState, sidecarId Id, enclaveId Id, memberId Id, nowMs int64) bool {
	acl, err := state.Acl()
	admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(sidecarId))
	return err == nil && ok && admission.Agents && admission.MemberId == memberId && admission.EnclaveTagId == EnclaveIdTagAtom(enclaveId) &&
		acl.EvsMember(sidecarId, memberId, time.UnixMilli(max(state.TimeMs(), nowMs)))
}
