//go:build !ios_extension && !sidecar_http

// The verified local member scope an app's Team read publishes under (the sdk's SidecarTeam.MembersForMemberWithApi;
// AN-86 of the Android needs): CaptureMemberTeamScope pins this device's committed enrollment (its network row, the
// opened keychain and the hash of its signed identity record, whose inner binding it verifies again), the standing
// config client with its log and state, and the installed ConfigAuthority, and refuses unless the expected member is
// the signed, consented member this device's admission names, an admission with no deadline and no revocation (a
// Team member device's). Current checks every pin again
// without waiting on a busy owner: a lock it cannot take at once, a later head, a fork, a new authority, a closed
// replica, follower or client, an ended generation, a locked instance or a changed identity record each answer false,
// and the caller publishes nothing. SettledCurrent is that check for work a person may already have approved, which a
// lock held for a moment must not refuse: it waits such a lock out, under its ctx, and checks every pin again. A
// network ur daemon hosts has no replica: its running generation stands in the replica's place there, with the config
// component that follows for it.
//
// The other wait is the first capture's. A caller whose ctx has a deadline waits for the keychain's persistence gate
// (keys_keychain.go's persistLock), so a write in flight on the same keychain delays the capture rather than refusing
// it; ctx, the Sidecar, its instance, the replica, the follower and its client each end that wait, and Current then
// checks the original pins. A caller with no deadline keeps the immediate refusal.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device cannot establish a current verified member scope.
var ErrMemberTeamScopeRefused = errors.New("the current member configuration is unavailable")

// What a check answers beside ErrMemberTeamScopeRefused when it met a lock other work holds, and a capture whose config
// moved on before it was done: it says nothing of the scope then, and a caller outside this package that can wait may
// ask again.
var ErrMemberTeamScopeBusy = errors.New("other work holds what the member configuration check reads")

// A check that met a lock other work holds, so it says nothing of the scope. A caller that does not wait reads it as
// ErrMemberTeamScopeRefused.
type memberTeamScopeBusy struct {
	// ends once that work lets the lock go, or with ctx's error
	wait func(ctx context.Context) error
}

// The refusal, with why.
func (self *memberTeamScopeBusy) Error() string {
	return ErrMemberTeamScopeRefused.Error() + ": other work holds what the check reads"
}

// ErrMemberTeamScopeRefused, so a busy check fails closed wherever it is not taken again.
func (self *memberTeamScopeBusy) Unwrap() error {
	return ErrMemberTeamScopeRefused
}

// ErrMemberTeamScopeBusy too, for a caller that asks again.
func (self *memberTeamScopeBusy) Is(target error) bool {
	return target == ErrMemberTeamScopeBusy
}

// The busy check that met one of locks. With none there is nothing to wait for, and it may be made again at once.
func memberTeamScopeHeld(locks ...sync.Locker) error {
	return &memberTeamScopeBusy{wait: func(ctx context.Context) error {
		for _, lock := range locks {
			if err := recordLockContext(ctx, lock); err != nil {
				return err
			}
			lock.Unlock()
		}
		return nil
	}}
}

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
	if errors.Is(err, errConnectionReadMoved) {
		return nil, memberTeamScopeHeld(&self.memberReplicaLock, &self.stateLock)
	}
	if err != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	follower, sourceCtx := self.memberTeamFollower(owner)
	if follower == nil {
		return nil, ErrMemberTeamScopeRefused
	}
	identity := owner.identity
	instanceState, instanceChanged := self.instance.State()
	if !self.instance.stateLock.TryLock() {
		return nil, memberTeamScopeHeld(&self.instance.stateLock)
	}
	network, opened := cachedMemberTeamNetworkWithLock(self.instance, identity.NetworkId)
	self.instance.stateLock.Unlock()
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

	if !follower.stateLock.TryLock() {
		return nil, memberTeamScopeHeld(&follower.stateLock)
	}
	client, followerChanged, held := memberTeamFollowerClientWithLock(follower)
	follower.stateLock.Unlock()
	if held != nil {
		return nil, memberTeamScopeHeld(held)
	}
	if client == nil {
		return nil, ErrMemberTeamScopeRefused
	}
	forked, held := memberTeamClientForked(client)
	if held != nil {
		return nil, memberTeamScopeHeld(held)
	}
	if forked {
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
	if !memberTeamAdmitted(state, identity.SidecarId, expectedMemberId) {
		return nil, ErrMemberTeamScopeRefused
	}

	if !self.authorities.stateLock.TryLock() {
		return nil, memberTeamScopeHeld(&self.authorities.stateLock)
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
	if err := scope.withCurrent(nil); err != nil {
		if !errors.Is(err, ErrMemberTeamScopeBusy) && client.State() != state {
			// the config moved on since it was pinned here, for as long as a keychain write took: that says nothing of the
			// member, and a capture under the config that stands now does
			return nil, memberTeamScopeHeld()
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return scope, nil
}

// Whether state admits the sidecar as the member's own consented device. A Team member device has no admission
// deadline in verified config.
func memberTeamAdmitted(state *ConfigState, sidecarId Id, memberId Id) bool {
	admission := state.Sidecar(sidecarId)
	if admission == nil || admission.Row == nil || admission.MemberId != memberId ||
		admission.Row.GetRevokedAt() != 0 || admission.Row.GetNotAfter() != 0 {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl.ConsentedFor(sidecarId, memberId)
}

// CaptureMemberTeamScope, once every lock it reads that other work holds has been let go. See SettledCurrent.
func (self *Sidecar) captureSettledMemberTeamScope(ctx context.Context, expectedMemberId Id) (*MemberTeamScope, error) {
	for {
		scope, err := self.CaptureMemberTeamScope(ctx, expectedMemberId)
		var busy *memberTeamScopeBusy
		if !errors.As(err, &busy) {
			return scope, err
		}
		if err := busy.wait(ctx); err != nil {
			return nil, err
		}
	}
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
	return cachedMemberTeamNetworkWithLock(instance, networkId)
}

// The same with instance's state lock held.
func cachedMemberTeamNetworkWithLock(instance *SidecarInstance, networkId Id) (SidecarNetworkRecord, *keychain) {
	if instance.document != nil {
		for _, record := range instance.document.NetworkRecords {
			if record.NetworkId == networkId {
				return record, instance.networkIdKeychains[networkId]
			}
		}
	}
	return SidecarNetworkRecord{}, nil
}

// Samples the exact standing config client and its lifetime. Checks refusals and closes before public standing state
// changes. The follower lock is held. The last result is the state's own lock where other work held it, and nothing was
// read.
func memberTeamFollowerClientWithLock(follower *SidecarConfigFollower) (*ConfigClient, <-chan struct{}, *sync.Mutex) {
	if follower.state == nil || follower.genesisRefused || follower.ctx == nil || follower.ctx.Err() != nil {
		return nil, nil, nil
	}
	if !follower.state.stateLock.TryLock() {
		return nil, nil, &follower.state.stateLock
	}
	defer follower.state.stateLock.Unlock()
	client := follower.client
	if follower.state.value != SidecarConfigFollowerStanding || client == nil || client.ctx == nil || client.ctx.Err() != nil {
		return nil, nil, nil
	}
	return client, follower.state.notify, nil
}

// Whether client's log stopped, as ConfigClient.Fork answers it, without waiting for a log's lock, which a follow holds
// while it applies a page. The last result is that lock where other work held it, and nothing was told.
func memberTeamClientForked(client *ConfigClient) (bool, *sync.Mutex) {
	for _, log := range []*ConfigLog{client.configLog.Load(), client.unconfirmed.Load()} {
		if log == nil {
			continue
		}
		if !log.stateLock.TryLock() {
			return false, &log.stateLock
		}
		fork := log.forkWithLock()
		log.stateLock.Unlock()
		if fork != nil {
			return true, nil
		}
	}
	return client.startFork.Load() != nil || client.keptHold.Load() != nil, nil
}

// Rechecks the pinned enrollment and config without waiting on a busy owner or opening storage.
func (self *MemberTeamScope) Current() bool {
	return self.withCurrent(nil) == nil
}

// Current, once every lock it reads that other work holds has been let go, each waited out with nothing held. False where
// the scope no longer stands, at once, and where a lock is still held as ctx ends.
func (self *MemberTeamScope) SettledCurrent(ctx context.Context) bool {
	for {
		err := self.withCurrent(nil)
		var busy *memberTeamScopeBusy
		if !errors.As(err, &busy) {
			return err == nil
		}
		if err := busy.wait(ctx); err != nil {
			return false
		}
	}
}

// Holds the enrollment and verified configuration across a local action that takes none of their locks itself.
func (self *MemberTeamScope) withCurrent(use func() error) error {
	if self == nil || self.host == nil {
		return ErrMemberTeamScopeRefused
	}
	// Every link to another device asks this, so it counts as a short check. A run that reads its instructions
	// meanwhile waits for it and is not refused.
	unlock, held := self.host.tryEnrollCheck()
	if held != nil {
		return memberTeamScopeHeld(held)
	}
	defer unlock()
	if use != nil {
		// The native client publishes configuration states under followLock, including the log's atomic state swap.
		if !self.client.followLock.TryLock() {
			return memberTeamScopeHeld(&self.client.followLock)
		}
		defer self.client.followLock.Unlock()
	}
	return self.withCurrentEnrollment(use)
}

// The newest configuration the captured enrollment stands under, nil where it ended. It is for a link the scope
// opened, which stays up for hours and checks its own grant under the newest configuration as well. Current refuses a
// later head and a busy owner, since what was read under a scope belongs to one configuration, so with it a key that
// registers on a third device, or a keychain write, would end every link. Here each lock is taken alone, in its turn.
func (self *MemberTeamScope) standing() *ConfigState {
	if self == nil || self.host == nil {
		return nil
	}
	host, identity := self.host, self.owner.identity
	select {
	case <-self.instanceChanged:
		return nil
	default:
	}
	if host.ctx == nil || host.ctx.Err() != nil || host.instance.ctx.Err() != nil || self.sourceCtx.Err() != nil ||
		self.follower.ctx.Err() != nil || self.client.ctx.Err() != nil || self.generation != nil && self.generation.ctx.Err() != nil {
		return nil
	}
	same := func(lock sync.Locker, check func() bool) bool {
		lock.Lock()
		defer lock.Unlock()
		return check()
	}
	if !same(&self.keychain.stateLock, func() bool {
		record, found := self.keychain.records[memberTeamIdentityRecord]
		return !self.keychain.closed && found && sha256.Sum256(record) == self.identityHash
	}) || !same(&host.stateLock, func() bool {
		return !host.closed && host.networkId != nil && *host.networkId == identity.NetworkId &&
			connectionStatusIdentityMatches(host.identity, identity) && host.endedGeneration < identity.Generation &&
			host.generation == self.generation
	}) || !same(&host.authorities.stateLock, func() bool {
		return host.authorities.authority == self.authority && host.authorities.changes == self.authorityEpoch
	}) || !same(&self.follower.stateLock, func() bool { return !self.follower.genesisRefused }) {
		return nil
	}
	if host.configFollower.Load() != self.follower || self.follower.Client() != self.client || self.client.Fork() != nil {
		return nil
	}
	state, before := self.client.State(), self.state.Sidecar(identity.SidecarId)
	if state == nil || state.NetworkId() != identity.NetworkId || state.Member(before.MemberId) == nil ||
		!bytes.Equal(state.IdentityKey(identity.SidecarId), identity.IdentityPublicKey) ||
		!memberTeamAdmitted(state, identity.SidecarId, before.MemberId) || state.Suspended(identity.SidecarId) {
		return nil
	}
	return state
}

// Checks the scope with the owner's enrollment lock already held.
func (self *MemberTeamScope) withCurrentEnrollment(use func() error) error {
	host, identity := self.host, self.owner.identity
	instance := host.instance
	if host.ctx == nil || host.ctx.Err() != nil || instance.ctx.Err() != nil {
		return ErrMemberTeamScopeRefused
	}
	if !instance.operationLock.TryLock() {
		return memberTeamScopeHeld(&instance.operationLock)
	}
	defer instance.operationLock.Unlock()
	if !instance.stateLock.TryLock() {
		return memberTeamScopeHeld(&instance.stateLock)
	}
	network, opened := cachedMemberTeamNetworkWithLock(instance, identity.NetworkId)
	instance.stateLock.Unlock()
	if network != self.network || opened != self.keychain {
		return ErrMemberTeamScopeRefused
	}
	if !opened.persistLock.TryLock() {
		return &memberTeamScopeBusy{wait: self.waitForKeychainIdle}
	}
	defer opened.persistLock.Unlock()
	if !opened.stateLock.TryLock() {
		return memberTeamScopeHeld(&opened.stateLock)
	}
	record, found := opened.records[memberTeamIdentityRecord]
	sameRecord := !opened.closed && found && sha256.Sum256(record) == self.identityHash
	opened.stateLock.Unlock()
	// The instance and persistence gates keep the checked record installed while a local action uses the keychain.
	if !sameRecord {
		return ErrMemberTeamScopeRefused
	}

	if !host.memberReplicaLock.TryLock() {
		return memberTeamScopeHeld(&host.memberReplicaLock)
	}
	defer host.memberReplicaLock.Unlock()
	if !host.stateLock.TryLock() {
		return memberTeamScopeHeld(&host.stateLock)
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
		return memberTeamScopeHeld(&host.authorities.stateLock)
	}
	defer host.authorities.stateLock.Unlock()
	if host.authorities.authority != self.authority || host.authorities.changes != self.authorityEpoch ||
		host.configFollower.Load() != self.follower {
		return ErrMemberTeamScopeRefused
	}
	if !self.follower.stateLock.TryLock() {
		return memberTeamScopeHeld(&self.follower.stateLock)
	}
	defer self.follower.stateLock.Unlock()
	client, changed, held := memberTeamFollowerClientWithLock(self.follower)
	if held != nil {
		return memberTeamScopeHeld(held)
	}
	if client != self.client || changed != self.followerChanged {
		return ErrMemberTeamScopeRefused
	}
	if !self.log.stateLock.TryLock() {
		return memberTeamScopeHeld(&self.log.stateLock)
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
