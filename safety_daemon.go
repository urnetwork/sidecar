//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's passive approval settings read uses the existing network follower and EVS component.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
)

// The control read shared by ur approvals and paired desktop apps.
const DaemonMethodApprovalsSettings = "approvals.settings"

// The optional network selector for the approval settings read.
type DaemonApprovalsSettingsParams struct {
	Network string `json:"network,omitempty"`
}

// Reads the selected Sidecar's stored preference and current personal acknowledgment.
func DaemonSafetyApprovalSettingsMethod() *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodApprovalsSettings,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil {
				return nil, errors.New("an approval settings read requires a network in a control session")
			}
			if !validDaemonApprovalsSettingsParams(call.Params) {
				return nil, errors.New("approval settings accepts only an optional network string")
			}
			settings, err := call.Sidecar.safetyApprovalSettingsFrom(ctx, call.Sidecar.daemonSafetyApprovalScope,
				call.Sidecar.observeDaemonApprovalEvs, call.Sidecar.checkDaemonSafetyApprovalScope)
			if err != nil {
				return nil, err
			}
			return settings, nil
		},
	}
}

// The daemon resolves network selection. The read admits one object with at most the network string.
func validDaemonApprovalsSettingsParams(params json.RawMessage) bool {
	if len(params) == 0 {
		return true
	}
	object, err := parseHarnessJsonObject(params, 0, len(params))
	if err != nil {
		return false
	}
	if len(object.members) == 0 {
		return true
	}
	if len(object.members) != 1 || object.members[0].key != "network" {
		return false
	}
	member := object.members[0]
	var network *string
	return json.Unmarshal(params[member.valueStart:member.valueEnd], &network) == nil && network != nil
}

// Takes the existing daemon follower and file client under the member's verified network authority.
func (self *Sidecar) daemonSafetyApprovalScope() (safetyApprovalScope, error) {
	if self.isClosed() || self.ctx == nil || self.ctx.Err() != nil {
		return safetyApprovalScope{}, ErrSidecarClosed
	}
	identity := self.safetyApprovalIdentity()
	follower := self.ConfigFollower()
	if identity == nil || self.instance == nil || follower == nil || follower.sidecar != self {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	instanceState, instanceChanged := self.instance.State()
	client, followerChanged := follower.daemonApprovalClient(identity.NetworkId)
	evs := self.installedDaemonApprovalEvs()
	if instanceState != SidecarInstanceOpen || client == nil || evs == nil || evs.NetworkId() != identity.NetworkId ||
		client.NetworkId() != identity.NetworkId || client.Fork() != nil {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	state := client.State()
	self.authorities.stateLock.Lock()
	authority, _ := self.authorities.authority.(*ConfigAuthority)
	changes := self.authorities.changes
	self.authorities.stateLock.Unlock()
	if authority == nil || authority.client != client || state == nil || state.NetworkId() != identity.NetworkId ||
		!bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) {
		return safetyApprovalScope{}, ErrHarnessConfigUnavailable
	}
	return safetyApprovalScope{
		follower: follower, lifetime: follower.ctx, identity: identity, client: client, state: state, evs: evs,
		authorityChanges: changes, instanceChanged: instanceChanged, followerChanged: followerChanged,
	}, nil
}

// Returns the client's standing lifetime only while the anchored network remains trusted.
func (self *SidecarConfigFollower) daemonApprovalClient(networkId Id) (*ConfigClient, <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state, changed := self.state.Get()
	client := self.client
	if state != SidecarConfigFollowerStanding || self.genesisRefused || self.ctx == nil || self.ctx.Err() != nil ||
		self.removeAuthority == nil || self.networkId == nil || *self.networkId != networkId ||
		client == nil || client.ctx == nil || client.ctx.Err() != nil {
		return nil, nil
	}
	return client, changed
}

// Observes the daemon file client's verified config and device generation. Its getters can wait.
func (self *Sidecar) observeDaemonApprovalEvs(scope safetyApprovalScope) error {
	evs := self.installedDaemonApprovalEvs()
	if evs != scope.evs || evs.args.Config == nil || evs.args.Identity == nil {
		return ErrHarnessConfigUnavailable
	}
	state, _ := evs.args.Config().(*ConfigState)
	identity := evs.args.Identity()
	if state != scope.state || identity == nil || identity.NetworkId != scope.identity.NetworkId ||
		identity.SidecarId != scope.identity.SidecarId || identity.ClientId != scope.identity.ClientId ||
		identity.Generation != scope.identity.Generation ||
		!bytes.Equal(identity.IdentityPublicKey, scope.identity.IdentityPublicKey) {
		return ErrHarnessConfigUnavailable
	}
	return nil
}

// Rechecks the installed ownership after the file client's observations and the signed policy judgment.
func (self *Sidecar) checkDaemonSafetyApprovalScope(scope safetyApprovalScope) error {
	if err := self.checkSafetyApprovalScope(scope); err != nil {
		return err
	}
	if self.installedDaemonApprovalEvs() != scope.evs || self.ConfigFollower() != scope.follower {
		return ErrHarnessConfigUnavailable
	}
	client, changed := scope.follower.daemonApprovalClient(scope.identity.NetworkId)
	if client != scope.client || changed != scope.followerChanged {
		return ErrHarnessConfigUnavailable
	}
	return nil
}

// Reads the daemon's attached EVS client from the component registry without invoking a client callback.
func (self *Sidecar) installedDaemonApprovalEvs() *EvsClient {
	if !self.memberReplicaLock.TryLock() {
		return nil
	}
	hasReplica := self.memberReplica != nil
	self.memberReplicaLock.Unlock()
	leg, ok := self.leg.(*sidecarConnectLeg)
	if !ok || hasReplica {
		return nil
	}
	for _, component := range leg.componentList() {
		if evs, ok := component.(*EvsComponent); ok {
			return evs.Client()
		}
	}
	return nil
}
