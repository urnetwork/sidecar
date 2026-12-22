//go:build !ios_extension && !sidecar_http

// The verified local member scope an app's Team read publishes under (the sdk's SidecarTeam.MembersForMemberWithApi;
// AN-86 of the Android needs): CaptureMemberTeamScope pins this device's committed enrollment (its network row, the
// opened keychain and the hash of its signed identity record, whose inner binding it verifies again), the standing
// config client with its log and state, and the installed ConfigAuthority, and refuses unless the expected member is
// the signed, consented member this device's admission names, an admission with no deadline and no revocation (a
// Team member device's). Current checks every pin again
// without waiting on a busy owner: a lock it cannot take at once, a later head, a fork, a new authority, a closed
// replica, follower or client, an ended generation, a locked instance or a changed identity record each answer false,
// and the caller publishes nothing. A network ur daemon hosts has no replica: its running generation stands in the
// replica's place there, with the config component that follows for it.
//
// The one wait is the first capture's. A caller whose ctx has a deadline waits for the keychain's persistence gate
// (keys_keychain.go's persistLock), so a write in flight on the same keychain delays the capture rather than refusing
// it; ctx, the Sidecar, its instance, the replica, the follower and its client each end that wait, and Current then
// checks the original pins. A caller with no deadline keeps the immediate refusal.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device cannot establish a current verified member scope.
var ErrMemberTeamScopeRefused = errors.New("the current member configuration is unavailable")

// The scope could not be read just now, since its owner held one of its locks. That says nothing of whether it stands.
var errMemberTeamScopeBusy = fmt.Errorf("%w: its owner is busy", ErrMemberTeamScopeRefused)

// The committed identity's name in the already open keychain.
const memberTeamIdentityRecord = sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName

// The local enrollment and immutable verified config state pinned for a Team read.
type MemberTeamScope struct {
	host       *Sidecar
	owner      connectionStatusOwner
	generation *sidecarGeneration
	// ends with the replica, or with the generation where there is none
	sourceCtx       context.Context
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

// The follower behind owner's verified reads, with the ctx its source ends by: the member replica's own, or the
// config component of a generation no replica stands in front of, as ur daemon runs one.
func (self *Sidecar) memberTeamFollower(owner connectionStatusOwner) (*SidecarConfigFollower, context.Context) {
	switch {
	case owner.replica != nil:
		return owner.replica.follower, owner.replica.ctx
	case owner.generation != nil:
		return self.ConfigFollower(), owner.generation.ctx
	}
	return nil, nil
}

// Verifies that the expected member owns this device's enrollment, through its active local replica or the generation
// a daemon runs.
func (self *Sidecar) CaptureMemberTeamScope(ctx context.Context, expectedMemberId Id) (*MemberTeamScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if expectedMemberId == (Id{}) || self.instance == nil || self.instance.ctx == nil || self.instance.ctx.Err() != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	owner, err := self.connectionStatusOwner()
	if err != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	follower, sourceCtx := self.memberTeamFollower(owner)
	if follower == nil {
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
	identityHash := sha256.Sum256(encoded)
	bound, err := decodeSidecarIdentityRecord(encoded)
	clear(encoded)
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
		host: self, owner: owner, generation: self.runningGeneration(), sourceCtx: sourceCtx, instanceChanged: instanceChanged,
		network: network, keychain: opened, identityHash: identityHash,
		follower: follower, followerChanged: followerChanged, client: client, log: log, state: state,
		authority: authority, authorityEpoch: epoch,
	}
	if _, bounded := ctx.Deadline(); bounded {
		if err := scope.waitForKeychainIdle(ctx); err != nil {
			return nil, err
		}
	}
	if !scope.Current() {
		return nil, ErrMemberTeamScopeRefused
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return scope, nil
}

// Waits on the captured keychain's persistence gate before taking any proof locks. Current checks the
// original scope after the permit has been released and takes every proof lock in its usual order.
func (self *MemberTeamScope) waitForKeychainIdle(ctx context.Context) error {
	if self.host.ctx == nil {
		return ErrMemberTeamScopeRefused
	}
	lock := self.keychain.persistLock
	select {
	case <-ctx.Done():
	case <-self.host.ctx.Done():
	case <-self.host.instance.ctx.Done():
	case <-self.instanceChanged:
	case <-self.sourceCtx.Done():
	case <-self.follower.ctx.Done():
	case <-self.followerChanged:
	case <-self.client.ctx.Done():
	case lock <- struct{}{}:
		lock.Unlock()
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrMemberTeamScopeRefused
}

// Answers the member's role in the captured signed config. Check Current before publishing it.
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

// The network of the captured enrolled identity.
func (self *MemberTeamScope) NetworkId() Id {
	if self == nil || self.owner.identity == nil {
		return Id{}
	}
	return self.owner.identity.NetworkId
}

// Samples the committed network row and open keychain without opening storage.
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

// Samples the exact standing config client and its lifetime.
func memberTeamFollowerClient(follower *SidecarConfigFollower) (*ConfigClient, <-chan struct{}) {
	if !follower.stateLock.TryLock() {
		return nil, nil
	}
	defer follower.stateLock.Unlock()
	return memberTeamFollowerClientWithLock(follower)
}

// Checks refusals and closes before public standing state changes. The follower lock is held.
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

// Rechecks the pinned enrollment and config without waiting on a busy owner or opening storage.
func (self *MemberTeamScope) Current() bool {
	return self.withCurrent(nil) == nil
}

// Rechecks as Current does, but waits out an owner that is only busy, for at most timeout. A scope that ended is
// refused at once. The caller holds none of the owner's locks.
func (self *MemberTeamScope) currentWhenIdle(timeout, interval time.Duration) bool {
	err := self.withCurrent(nil)
	if !errors.Is(err, errMemberTeamScopeBusy) {
		return err == nil
	}
	if self.host.ctx == nil || timeout <= 0 || interval <= 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(self.host.ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
		if err := self.withCurrent(nil); !errors.Is(err, errMemberTeamScopeBusy) {
			return err == nil
		}
	}
}

// Holds the enrollment and verified configuration across a local action that takes none of their locks itself.
func (self *MemberTeamScope) withCurrent(use func() error) error {
	if self == nil || self.host == nil {
		return ErrMemberTeamScopeRefused
	}
	if !self.host.enrollLock.TryLock() {
		return errMemberTeamScopeBusy
	}
	defer self.host.enrollLock.Unlock()
	if use != nil {
		// The native client publishes configuration states under followLock, including the log's atomic state swap.
		if !self.client.followLock.TryLock() {
			return errMemberTeamScopeBusy
		}
		defer self.client.followLock.Unlock()
	}
	return self.withCurrentEnrollment(use)
}

// Checks the scope with the owner's enrollment lock already held.
func (self *MemberTeamScope) withCurrentEnrollment(use func() error) error {
	host, identity := self.host, self.owner.identity
	instance := host.instance
	if host.ctx == nil || host.ctx.Err() != nil || instance.ctx.Err() != nil {
		return ErrMemberTeamScopeRefused
	}
	if !instance.operationLock.TryLock() {
		return errMemberTeamScopeBusy
	}
	defer instance.operationLock.Unlock()
	network, opened := cachedMemberTeamNetwork(instance, identity.NetworkId)
	if opened == nil {
		return errMemberTeamScopeBusy
	}
	if network != self.network || opened != self.keychain {
		return ErrMemberTeamScopeRefused
	}
	if !opened.persistLock.TryLock() {
		return errMemberTeamScopeBusy
	}
	defer opened.persistLock.Unlock()
	if !opened.stateLock.TryLock() {
		return errMemberTeamScopeBusy
	}
	record, found := opened.records[memberTeamIdentityRecord]
	sameRecord := !opened.closed && found && sha256.Sum256(record) == self.identityHash
	opened.stateLock.Unlock()
	// The instance and persistence gates keep the checked record installed while a local action uses the keychain.
	if !sameRecord {
		return ErrMemberTeamScopeRefused
	}

	if !host.memberReplicaLock.TryLock() {
		return errMemberTeamScopeBusy
	}
	defer host.memberReplicaLock.Unlock()
	if !host.stateLock.TryLock() {
		return errMemberTeamScopeBusy
	}
	defer host.stateLock.Unlock()
	replica := self.owner.replica
	installed, _ := host.memberReplica.(*MemberReplica)
	if host.closed || host.networkId == nil || *host.networkId != identity.NetworkId || installed != replica ||
		!connectionStatusIdentityMatches(host.identity, identity) || host.endedGeneration >= identity.Generation ||
		host.generation != self.generation || self.sourceCtx.Err() != nil {
		return ErrMemberTeamScopeRefused
	}
	if replica == nil && self.generation != self.owner.generation {
		return ErrMemberTeamScopeRefused
	}
	if replica != nil && (replica.identity.NetworkId != identity.NetworkId || replica.identity.SidecarId != identity.SidecarId ||
		!bytes.Equal(replica.identity.IdentityPublicKey, identity.IdentityPublicKey)) {
		return ErrMemberTeamScopeRefused
	}
	if generation := self.generation; generation != nil && (generation.ctx.Err() != nil ||
		generation.generation != identity.Generation || !connectionStatusIdentityMatches(generation.identity, identity)) {
		return ErrMemberTeamScopeRefused
	}
	if !host.authorities.stateLock.TryLock() {
		return errMemberTeamScopeBusy
	}
	defer host.authorities.stateLock.Unlock()
	if host.authorities.authority != self.authority || host.authorities.changes != self.authorityEpoch ||
		host.configFollower.Load() != self.follower {
		return ErrMemberTeamScopeRefused
	}
	if !self.follower.stateLock.TryLock() {
		return errMemberTeamScopeBusy
	}
	defer self.follower.stateLock.Unlock()
	client, changed := memberTeamFollowerClientWithLock(self.follower)
	if client == nil {
		return errMemberTeamScopeBusy
	}
	if client != self.client || changed != self.followerChanged {
		return ErrMemberTeamScopeRefused
	}
	if !self.log.stateLock.TryLock() {
		return errMemberTeamScopeBusy
	}
	defer self.log.stateLock.Unlock()
	select {
	case <-self.instanceChanged:
		return ErrMemberTeamScopeRefused
	default:
	}
	if host.ctx.Err() != nil || self.sourceCtx.Err() != nil || instance.ctx.Err() != nil ||
		self.follower.ctx.Err() != nil || client.ctx.Err() != nil || client.startFork.Load() != nil ||
		client.unconfirmed.Load() != nil || client.configLog.Load() != self.log || self.log.fork != nil ||
		self.log.rederive != nil || self.log.State() != self.state {
		return ErrMemberTeamScopeRefused
	}
	if use != nil {
		return use()
	}
	return nil
}
