//go:build !ios_extension && !sidecar_http

// The verified local member scope an app's Team read publishes under (the sdk's SidecarTeam.MembersForMemberWithApi;
// AN-86 of the Android needs), over the member replica an app opens. ur daemon opens none, so CaptureMemberTeamScope
// refuses there; the daemon's team.read and member.review.* methods take the scope over the daemon's own config follower,
// by the name captureDaemonMemberTeamScope, and so does a person's control session that lists the member's other devices
// (harness_remote_daemon.go). Nothing else does: opening an agent on another device, a device's management, an enclave's
// tools, an agent's own listing and a program's export stay refused without a replica. A capture pins this device's
// committed enrollment (its network row, the
// opened keychain and the hash of its signed identity record, whose inner binding it verifies again), the standing
// config client with its log and state, and the installed ConfigAuthority, and refuses unless the expected member is
// the signed, consented member this device's admission names, an admission with no deadline and no revocation (a
// Team member device's). Current checks every pin again
// without waiting on a busy owner: a lock it cannot take at once, a later head, a fork, a new authority, a closed
// replica, follower or client, an ended generation, a locked instance or a changed identity record each answer false,
// and the caller publishes nothing.
//
// The one wait is the first capture's. A caller whose ctx has a deadline waits for the keychain's persistence gate
// (keys_keychain.go's persistLock), so a write in flight on the same keychain delays the capture rather than refusing
// it; ctx, the Sidecar, its instance, the replica, the follower and its client each end that wait, and Current then
// checks the original pins. A caller with no deadline keeps the immediate refusal.
//
// A capture that met a held lock, or a pin that moved while it ran, says ErrMemberTeamScopeBusy: that is no answer
// about the member, so a caller with one yes or no to give captures again.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device cannot establish a current verified member scope.
var ErrMemberTeamScopeRefused = errors.New("the current member configuration is unavailable")

// A refusal that is no answer about the member: a lock was held, or a pin moved during the capture. It is an
// ErrMemberTeamScopeRefused too.
var ErrMemberTeamScopeBusy = fmt.Errorf("%w: it was busy", ErrMemberTeamScopeRefused)

// The committed identity's name in the already open keychain.
const memberTeamIdentityRecord = sidecarCoreSecretsNamespace + "/" + sidecarIdentityRecordName

// The local enrollment and immutable verified config state pinned for a Team read.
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

// Reads the member scope one named owner gives: a review that reads its scope again keeps the form it opened with.
type memberTeamScopeCapture func(ctx context.Context, expectedMemberId Id) (*MemberTeamScope, error)

// Verifies that the expected member owns the active local enrollment of this app's member replica. A Sidecar with no
// replica is refused.
func (self *Sidecar) CaptureMemberTeamScope(ctx context.Context, expectedMemberId Id) (*MemberTeamScope, error) {
	return self.captureMemberTeamScopeFrom(ctx, expectedMemberId, func(owner connectionStatusOwner) *SidecarConfigFollower {
		if owner.replica == nil {
			return nil
		}
		return owner.replica.follower
	})
}

// CaptureMemberTeamScope for ur daemon's own team.read and member.review.* methods and its listing of the member's other
// devices, which check the person's own control session first: where no replica is registered, the verified config is the daemon's own follower's.
func (self *Sidecar) captureDaemonMemberTeamScope(ctx context.Context, expectedMemberId Id) (*MemberTeamScope, error) {
	return self.captureMemberTeamScopeFrom(ctx, expectedMemberId, self.memberTeamFollower)
}

// The expected member's scope over the follower that followerOf names for the active owner, refused where it names none.
func (self *Sidecar) captureMemberTeamScopeFrom(ctx context.Context, expectedMemberId Id,
	followerOf func(owner connectionStatusOwner) *SidecarConfigFollower) (*MemberTeamScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if expectedMemberId == (Id{}) || self.instance == nil || self.instance.ctx == nil || self.instance.ctx.Err() != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	owner, err := self.connectionStatusOwner()
	if errors.Is(err, errConnectionStatusBusy) {
		return nil, ErrMemberTeamScopeBusy
	}
	if err != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	follower := followerOf(owner)
	if follower == nil {
		return nil, ErrMemberTeamScopeRefused
	}
	identity := owner.identity
	instanceState, instanceChanged := self.instance.State()
	network, opened, sampled := cachedMemberTeamNetwork(self.instance, identity.NetworkId)
	if !sampled {
		return nil, ErrMemberTeamScopeBusy
	}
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

	client, followerChanged, sampled := memberTeamFollowerClient(follower)
	if !sampled {
		return nil, ErrMemberTeamScopeBusy
	}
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
		return nil, ErrMemberTeamScopeBusy
	}
	authority, _ := self.authorities.authority.(*ConfigAuthority)
	epoch := self.authorities.changes
	self.authorities.stateLock.Unlock()
	if authority == nil || authority.client != client {
		return nil, ErrMemberTeamScopeRefused
	}
	scope := &MemberTeamScope{
		host: self, owner: owner, generation: self.runningGeneration(), instanceChanged: instanceChanged,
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
		return nil, err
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
	case <-self.owner.done():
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
	return ErrMemberTeamScopeBusy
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

// Samples the committed network row and open keychain without opening storage. False when the instance is busy.
func cachedMemberTeamNetwork(instance *SidecarInstance, networkId Id) (SidecarNetworkRecord, *keychain, bool) {
	if !instance.stateLock.TryLock() {
		return SidecarNetworkRecord{}, nil, false
	}
	defer instance.stateLock.Unlock()
	if instance.document != nil {
		for _, record := range instance.document.NetworkRecords {
			if record.NetworkId == networkId {
				return record, instance.networkIdKeychains[networkId], true
			}
		}
	}
	return SidecarNetworkRecord{}, nil, true
}

// The follower owner's verified config comes from: its replica's, or the one a daemon runs. Nil for a stopped one.
func (self *Sidecar) memberTeamFollower(owner connectionStatusOwner) *SidecarConfigFollower {
	if owner.replica != nil {
		return owner.replica.follower
	}
	follower := self.ConfigFollower()
	if follower == nil || follower.sidecar != self {
		return nil
	}
	return follower
}

// The file client of the captured owner: its replica's, or the daemon's own. Nil where it has none for this network.
func (self *MemberTeamScope) evs() *EvsClient {
	evs := self.host.EvsClient()
	if replica := self.owner.replica; replica != nil {
		evs = replica.Evs()
	}
	if evs == nil || evs.NetworkId() != self.NetworkId() {
		return nil
	}
	return evs
}

// Samples the exact standing config client and its lifetime. False when the follower is busy.
func memberTeamFollowerClient(follower *SidecarConfigFollower) (*ConfigClient, <-chan struct{}, bool) {
	if !follower.stateLock.TryLock() {
		return nil, nil, false
	}
	defer follower.stateLock.Unlock()
	return memberTeamFollowerClientWithLock(follower)
}

// Checks refusals and closes before public standing state changes. The follower lock is held. False when its state is
// busy.
func memberTeamFollowerClientWithLock(follower *SidecarConfigFollower) (*ConfigClient, <-chan struct{}, bool) {
	if follower.state == nil || follower.genesisRefused || follower.ctx == nil || follower.ctx.Err() != nil {
		return nil, nil, true
	}
	if !follower.state.stateLock.TryLock() {
		return nil, nil, false
	}
	defer follower.state.stateLock.Unlock()
	client := follower.client
	if follower.state.value != SidecarConfigFollowerStanding || client == nil || client.ctx == nil || client.ctx.Err() != nil {
		return nil, nil, true
	}
	return client, follower.state.notify, true
}

// Rechecks the pinned enrollment and config without waiting on a busy owner or opening storage.
func (self *MemberTeamScope) Current() bool {
	return self.withCurrent(nil) == nil
}

// Holds the enrollment and verified configuration across a local action that takes none of their locks itself.
func (self *MemberTeamScope) withCurrent(use func() error) error {
	if self == nil || self.host == nil {
		return ErrMemberTeamScopeRefused
	}
	if !self.host.enrollLock.TryLock() {
		return ErrMemberTeamScopeBusy
	}
	defer self.host.enrollLock.Unlock()
	if use != nil {
		// The native client publishes configuration states under followLock, including the log's atomic state swap.
		if !self.client.followLock.TryLock() {
			return ErrMemberTeamScopeBusy
		}
		defer self.client.followLock.Unlock()
	}
	return self.withCurrentEnrollment(use)
}

// Checks the scope with the owner's enrollment lock already held. ErrMemberTeamScopeBusy is a held lock or a pin that
// moved, which a new capture settles; a lasting end or refusal is ErrMemberTeamScopeRefused.
func (self *MemberTeamScope) withCurrentEnrollment(use func() error) error {
	host, identity := self.host, self.owner.identity
	instance := host.instance
	if host.ctx == nil || host.ctx.Err() != nil || instance.ctx.Err() != nil {
		return ErrMemberTeamScopeRefused
	}
	if !instance.operationLock.TryLock() {
		return ErrMemberTeamScopeBusy
	}
	defer instance.operationLock.Unlock()
	network, opened, sampled := cachedMemberTeamNetwork(instance, identity.NetworkId)
	if !sampled || network != self.network || opened != self.keychain || !opened.persistLock.TryLock() {
		return ErrMemberTeamScopeBusy
	}
	defer opened.persistLock.Unlock()
	if !opened.stateLock.TryLock() {
		return ErrMemberTeamScopeBusy
	}
	record, found := opened.records[memberTeamIdentityRecord]
	sameRecord := !opened.closed && found && sha256.Sum256(record) == self.identityHash
	opened.stateLock.Unlock()
	// The instance and persistence gates keep the checked record installed while a local action uses the keychain.
	if !sameRecord {
		return ErrMemberTeamScopeBusy
	}

	if !host.memberReplicaLock.TryLock() {
		return ErrMemberTeamScopeBusy
	}
	defer host.memberReplicaLock.Unlock()
	if !host.stateLock.TryLock() {
		return ErrMemberTeamScopeBusy
	}
	defer host.stateLock.Unlock()
	registered, known := host.registeredMemberReplicaWithLock()
	if !known || host.closed || host.networkId == nil || *host.networkId != identity.NetworkId ||
		!connectionStatusIdentityMatches(host.identity, identity) || host.endedGeneration >= identity.Generation {
		return ErrMemberTeamScopeRefused
	}
	if registered != self.owner.replica || host.generation != self.generation {
		return ErrMemberTeamScopeBusy
	}
	if self.owner.ended() {
		return ErrMemberTeamScopeRefused
	}
	if replica := self.owner.replica; replica != nil &&
		(replica.identity.NetworkId != identity.NetworkId || replica.identity.SidecarId != identity.SidecarId ||
			!bytes.Equal(replica.identity.IdentityPublicKey, identity.IdentityPublicKey)) {
		return ErrMemberTeamScopeRefused
	}
	if generation := self.generation; generation != nil && (generation.ctx.Err() != nil ||
		generation.generation != identity.Generation || !connectionStatusIdentityMatches(generation.identity, identity)) {
		return ErrMemberTeamScopeRefused
	}
	if !host.authorities.stateLock.TryLock() {
		return ErrMemberTeamScopeBusy
	}
	defer host.authorities.stateLock.Unlock()
	if host.configFollower.Load() != self.follower {
		return ErrMemberTeamScopeRefused
	}
	if host.authorities.authority != self.authority || host.authorities.changes != self.authorityEpoch ||
		!self.follower.stateLock.TryLock() {
		return ErrMemberTeamScopeBusy
	}
	defer self.follower.stateLock.Unlock()
	client, changed, sampled := memberTeamFollowerClientWithLock(self.follower)
	if !sampled || client != self.client || changed != self.followerChanged || !self.log.stateLock.TryLock() {
		return ErrMemberTeamScopeBusy
	}
	defer self.log.stateLock.Unlock()
	select {
	case <-self.instanceChanged:
		return ErrMemberTeamScopeBusy
	default:
	}
	if host.ctx.Err() != nil || self.owner.ended() || instance.ctx.Err() != nil ||
		self.follower.ctx.Err() != nil || client.ctx.Err() != nil || client.startFork.Load() != nil ||
		client.unconfirmed.Load() != nil || self.log.fork != nil || self.log.rederive != nil {
		return ErrMemberTeamScopeRefused
	}
	if client.configLog.Load() != self.log || self.log.State() != self.state {
		return ErrMemberTeamScopeBusy
	}
	if use != nil {
		return use()
	}
	return nil
}
