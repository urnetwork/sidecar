//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ErrMemberTeamScopeRefused means the device cannot establish a current verified member scope.
var ErrMemberTeamScopeRefused = errors.New("the current member configuration is unavailable")

// memberTeamIdentityRecord is the committed identity's name in the already open keychain.
const memberTeamIdentityRecord = sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName

// MemberTeamScope pins the local enrollment and an immutable verified config state for a Team read.
type MemberTeamScope struct {
	host            *Sidecar
	owner           connectionStatusOwner
	generation      *sidecarGeneration
	instanceChanged <-chan struct{}
	network         SidecarNetworkRecord
	keychain        *keychain
	identityHash    [sha256.Size]byte
	follower        *SidecarConfigFollower
	followerChanged <-chan struct{}
	client          *ConfigClient
	log             *ConfigLog
	state           *ConfigState
	authority       *ConfigAuthority
	authorityEpoch  uint64
}

// CaptureMemberTeamScope verifies that the expected member owns the active local replica.
func (self *Sidecar) CaptureMemberTeamScope(ctx context.Context, expectedMemberId Id) (*MemberTeamScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if expectedMemberId == (Id{}) || self.instance == nil || self.instance.ctx == nil || self.instance.ctx.Err() != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	owner, err := self.connectionStatusOwner()
	if err != nil || owner.replica == nil || owner.replica.follower == nil {
		return nil, ErrMemberTeamScopeRefused
	}
	identity := owner.identity
	instanceState, instanceChanged := self.instance.State()
	network, opened := cachedMemberTeamNetwork(self.instance, identity.NetworkId)
	if instanceState != SidecarInstanceOpen || opened == nil || network.ReplaceRequired ||
		network.SidecarId != identity.SidecarId || network.ClientId != identity.ClientId ||
		(network.Generation != 0 && network.Generation != identity.Generation) {
		return nil, ErrMemberTeamScopeRefused
	}
	encoded, err := opened.getRecord(memberTeamIdentityRecord)
	if err != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	defer clear(encoded)
	bound, err := decodeSidecarIdentityRecord(encoded)
	if err != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	bound.keys.erase()
	if !connectionStatusIdentityMatches(identity, bound.identity) {
		return nil, ErrMemberTeamScopeRefused
	}
	binding, err := VerifySidecarIdentityBinding(bound.binding)
	if err != nil || binding.NetworkId != identity.NetworkId || binding.SidecarId != identity.SidecarId ||
		binding.ClientId != identity.ClientId || binding.Generation != identity.Generation ||
		!bytes.Equal(binding.IdentityPublicKey, identity.IdentityPublicKey) || !bytes.Equal(binding.ClientPublicKey, identity.ClientPublicKey) {
		return nil, ErrMemberTeamScopeRefused
	}

	follower := owner.replica.follower
	client, followerChanged := memberTeamFollowerClient(follower)
	if client == nil || client.Fork() != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	log := client.configLog.Load()
	if log == nil {
		return nil, ErrMemberTeamScopeRefused
	}
	state := log.State()
	if state == nil || state.NetworkId() != identity.NetworkId ||
		!bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) || state.Member(expectedMemberId) == nil {
		return nil, ErrMemberTeamScopeRefused
	}
	admission := state.Sidecar(identity.SidecarId)
	// A Team member device has no admission deadline in verified config.
	if admission == nil || admission.Row == nil || admission.MemberId != expectedMemberId ||
		admission.Row.GetRevokedAt() != 0 || admission.Row.GetNotAfter() != 0 {
		return nil, ErrMemberTeamScopeRefused
	}
	acl, err := state.Acl()
	if err != nil || !acl.ConsentedFor(identity.SidecarId, expectedMemberId) {
		return nil, ErrMemberTeamScopeRefused
	}

	if !self.authorities.stateLock.TryLock() {
		return nil, ErrMemberTeamScopeRefused
	}
	authority, _ := self.authorities.authority.(*ConfigAuthority)
	epoch := self.authorities.changes
	self.authorities.stateLock.Unlock()
	if authority == nil || authority.client != client {
		return nil, ErrMemberTeamScopeRefused
	}
	scope := &MemberTeamScope{
		host: self, owner: owner, generation: self.runningGeneration(), instanceChanged: instanceChanged,
		network: network, keychain: opened, identityHash: sha256.Sum256(encoded),
		follower: follower, followerChanged: followerChanged, client: client, log: log, state: state,
		authority: authority, authorityEpoch: epoch,
	}
	if !scope.Current() {
		return nil, ErrMemberTeamScopeRefused
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return scope, nil
}

// MemberRole answers the member's role in the captured signed config. Check Current before publishing it.
func (self *MemberTeamScope) MemberRole(memberId Id) (bridge.MemberRole, bool) {
	if self == nil || self.state == nil {
		return 0, false
	}
	row := self.state.Member(memberId)
	if row == nil {
		return 0, false
	}
	return row.GetRole(), true
}

// NetworkId is the network of the captured enrolled identity.
func (self *MemberTeamScope) NetworkId() Id {
	if self == nil || self.owner.identity == nil {
		return Id{}
	}
	return self.owner.identity.NetworkId
}

// cachedMemberTeamNetwork samples the committed row and open keychain without opening storage.
func cachedMemberTeamNetwork(instance *SidecarInstance, networkId Id) (SidecarNetworkRecord, *keychain) {
	if !instance.stateLock.TryLock() {
		return SidecarNetworkRecord{}, nil
	}
	defer instance.stateLock.Unlock()
	if instance.document != nil {
		for _, record := range instance.document.NetworkRecords {
			if record.NetworkId == networkId {
				return record, instance.networkIdKeychains[networkId]
			}
		}
	}
	return SidecarNetworkRecord{}, nil
}

// memberTeamFollowerClient samples the exact standing client and its lifetime.
func memberTeamFollowerClient(follower *SidecarConfigFollower) (*ConfigClient, <-chan struct{}) {
	if !follower.stateLock.TryLock() {
		return nil, nil
	}
	defer follower.stateLock.Unlock()
	return memberTeamFollowerClientWithLock(follower)
}

// memberTeamFollowerClientWithLock also checks refusals and closes before public standing state changes.
func memberTeamFollowerClientWithLock(follower *SidecarConfigFollower) (*ConfigClient, <-chan struct{}) {
	if follower.state == nil || follower.genesisRefused || follower.ctx == nil || follower.ctx.Err() != nil ||
		!follower.state.stateLock.TryLock() {
		return nil, nil
	}
	defer follower.state.stateLock.Unlock()
	client := follower.client
	if follower.state.value != SidecarConfigFollowerStanding || client == nil || client.ctx == nil || client.ctx.Err() != nil {
		return nil, nil
	}
	return client, follower.state.notify
}

// Current rechecks the pinned enrollment and config without waiting on a busy owner or opening storage.
func (self *MemberTeamScope) Current() bool {
	if self == nil || self.host == nil {
		return false
	}
	host, identity := self.host, self.owner.identity
	instance := host.instance
	if host.ctx == nil || host.ctx.Err() != nil || instance.ctx.Err() != nil || !host.enrollLock.TryLock() {
		return false
	}
	defer host.enrollLock.Unlock()
	if !instance.operationLock.TryLock() {
		return false
	}
	defer instance.operationLock.Unlock()
	network, opened := cachedMemberTeamNetwork(instance, identity.NetworkId)
	if network != self.network || opened != self.keychain || !opened.persistLock.TryLock() {
		return false
	}
	defer opened.persistLock.Unlock()
	if !opened.stateLock.TryLock() {
		return false
	}
	defer opened.stateLock.Unlock()
	record, found := opened.records[memberTeamIdentityRecord]
	if opened.closed || !found || sha256.Sum256(record) != self.identityHash {
		return false
	}

	if !host.memberReplicaLock.TryLock() {
		return false
	}
	defer host.memberReplicaLock.Unlock()
	if !host.stateLock.TryLock() {
		return false
	}
	defer host.stateLock.Unlock()
	replica := self.owner.replica
	if host.closed || host.networkId == nil || *host.networkId != identity.NetworkId || host.memberReplica != replica ||
		!connectionStatusIdentityMatches(host.identity, identity) || host.endedGeneration >= identity.Generation ||
		host.generation != self.generation || replica.ctx.Err() != nil ||
		replica.identity.NetworkId != identity.NetworkId || replica.identity.SidecarId != identity.SidecarId ||
		!bytes.Equal(replica.identity.IdentityPublicKey, identity.IdentityPublicKey) {
		return false
	}
	if generation := self.generation; generation != nil && (generation.ctx.Err() != nil ||
		generation.generation != identity.Generation || !connectionStatusIdentityMatches(generation.identity, identity)) {
		return false
	}
	if !host.authorities.stateLock.TryLock() {
		return false
	}
	defer host.authorities.stateLock.Unlock()
	if host.authorities.authority != self.authority || host.authorities.changes != self.authorityEpoch ||
		host.configFollower.Load() != self.follower || !self.follower.stateLock.TryLock() {
		return false
	}
	defer self.follower.stateLock.Unlock()
	client, changed := memberTeamFollowerClientWithLock(self.follower)
	if client != self.client || changed != self.followerChanged || !self.log.stateLock.TryLock() {
		return false
	}
	defer self.log.stateLock.Unlock()
	select {
	case <-self.instanceChanged:
		return false
	default:
		return host.ctx.Err() == nil && replica.ctx.Err() == nil && instance.ctx.Err() == nil &&
			self.follower.ctx.Err() == nil && client.ctx.Err() == nil && client.startFork.Load() == nil &&
			client.unconfirmed.Load() == nil && client.configLog.Load() == self.log && self.log.fork == nil &&
			self.log.rederive == nil && self.log.State() == self.state
	}
}
