//go:build !ios_extension && !sidecar_http

// The verified local member scope an app's Team read publishes under (the sdk's SidecarTeam.MembersForMemberWithApi;
// AN-86 of the Android needs), over the member replica an app opens. ur daemon opens none, so CaptureMemberTeamScope
// refuses there; the daemon's team.read and member.review.* methods take the scope over the daemon's own config follower,
// by the name captureDaemonMemberTeamScope, and so does a person's control session that lists the member's other devices
// (harness_remote_daemon.go), searches the member's sessions (session_search_member_daemon.go), or exports or shares a
// program (withDaemonMemberTeamScope; program_export_daemon.go, program_share_daemon.go), and so does harness_run's
// start on another device (harness_subagent_remote.go; DESIGN-MCP 51.11), which the person approves with its device,
// model, limit and whole text, and so does all that an app does in the member's own enclaves, by the same callers and with
// the checks, the approvals and the limits it has there (captureEnclaveCommandScope; owner decision 1682): a person's login,
// the map of a port and an agent's enclave tools (1664), a run that goes on in one (1671; harness_remote_continue.go), the
// sessions there that a person's control session opens (1681; harness_enclave_link.go), a program or a template that the
// person runs there (program_enclave_entry.go), the agents there that ur harness ls and an agent's own listing ask for, an
// agent that an agent here starts there (internalHarnessScope), and the person's decision about a thread that one holds
// (thread_owner_link.go), and so does the link to a teammate's session that its person allowed this one, for the daemon's
// team methods alone (teamAgentWay; owner decision 1734). Nothing else does: opening an agent on another device by any
// other call, a device's management,
// an agent's own listing of devices and a program's export by any other call stay refused without a replica. A capture
// pins this device's committed enrollment (its network row, the opened keychain and the hash of its signed identity
// record, whose inner binding it verifies again), the standing config client with its log and state, and the installed
// ConfigAuthority, and refuses unless the expected member is the signed, consented member this device's admission
// names, an admission with no deadline and no revocation (a Team member device's). Current checks every pin again
// without waiting on a busy owner: a lock it cannot take at once, a later head, a fork, a new authority, a closed
// replica, follower or client, an ended generation, a locked instance or a changed identity record each answer false,
// and the caller publishes nothing. SettledCurrent is that check for work a person may already have approved, which a
// lock held for a moment must not refuse: it waits such a lock out, under its ctx, and checks every pin again. In the
// daemon's own form the running generation stands in the replica's place, with the config component that follows for
// it.
//
// The other wait is the first capture's. A caller whose ctx has a deadline waits for the keychain's persistence gate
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
	"sync"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device cannot establish a current verified member scope.
var ErrMemberTeamScopeRefused = errors.New("the current member configuration is unavailable")

// A refusal that is no answer about the member: a lock was held, or a pin moved. It is an ErrMemberTeamScopeRefused too,
// and a caller that can wait may ask again.
var ErrMemberTeamScopeBusy = fmt.Errorf("%w: it was busy", ErrMemberTeamScopeRefused)

// The busy check whose pin moved under it, which a new capture settles. No lock was held, so nothing is there to wait for.
var errMemberTeamScopeMoved = fmt.Errorf("%w: what it was read under moved", ErrMemberTeamScopeBusy)

// A check that met a lock other work holds, so it says nothing of the scope. A caller that does not wait reads it as
// ErrMemberTeamScopeRefused.
type memberTeamScopeBusy struct {
	// ends once that work lets the lock go, or with ctx's error
	wait func(ctx context.Context) error
}

// The refusal, with why.
func (self *memberTeamScopeBusy) Error() string {
	return ErrMemberTeamScopeBusy.Error() + ": other work holds what the check reads"
}

// ErrMemberTeamScopeBusy, and with it ErrMemberTeamScopeRefused, so a busy check fails closed wherever it is not taken
// again.
func (self *memberTeamScopeBusy) Unwrap() error {
	return ErrMemberTeamScopeBusy
}

// The busy check that met one of locks.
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
	// ends with the replica, with the generation where there is none, or with the follower a daemon that is offline runs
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

// CaptureMemberTeamScope for ur daemon's own team.read and member.review.* methods, its listing of the member's other
// devices, its search of the member's sessions and its program.export and program.share methods, which check the person's
// own control session first, for captureEnclaveCommandScope and for teamAgentWay: where no replica is registered, the
// verified config is the daemon's own follower's.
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
	if errors.Is(err, errConnectionReadMoved) {
		return nil, memberTeamScopeHeld(self.memberReplicaLock.RLocker(), &self.stateLock)
	}
	if err != nil {
		return nil, ErrMemberTeamScopeRefused
	}
	follower := followerOf(owner)
	if follower == nil {
		return nil, ErrMemberTeamScopeRefused
	}
	sourceCtx := follower.ctx
	if owner.replica != nil {
		sourceCtx = owner.replica.ctx
	} else if owner.generation != nil {
		sourceCtx = owner.generation.ctx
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

// The scope that a command in the member's own enclave stands on, and with it all else that an app does there, for a
// computer that runs ur as for an app (owner decisions 1664, 1671, 1681 and 1682; DESIGN-COMPUTE 7.10), once every lock it
// reads that other work holds has been let go. Who asks is the caller's to check: the person's control session, a confirmed
// map, a live run of an agent, or the person's yes to the continuation. What is opened over it is the caller's too: an
// enclave of the member's own alone, never a device. An enclave's own sidecar, which carries a tag, commands no enclave.
func (self *Sidecar) captureEnclaveCommandScope(ctx context.Context, expectedMemberId Id) (*MemberTeamScope, error) {
	scope, err := self.settleMemberTeamScope(ctx, self.captureDaemonMemberTeamScope, expectedMemberId)
	if err != nil {
		return nil, err
	}
	if memberId, untagged := configRowMember(scope.state.SidecarRow(scope.owner.identity.SidecarId)); !untagged || memberId != expectedMemberId {
		return nil, ErrMemberTeamScopeRefused
	}
	return scope, nil
}

// The mark of a ctx whose caller is a daemon method that checked the person's control session.
type daemonMemberTeamScopeKey struct{}

// ctx for what a daemon's own method does once it checked the person's control session, where the member's scope is read
// below it (memberTeamScopeCaptureOf).
func withDaemonMemberTeamScope(ctx context.Context) context.Context {
	return context.WithValue(ctx, daemonMemberTeamScopeKey{}, true)
}

// ctx with the form of the member's scope that caller has, for a check of caller's own that is asked again in the course of
// what it started under a context of another's: a run's, which ends with its Harness.
func withMemberTeamScopeOf(ctx context.Context, caller context.Context) context.Context {
	if checked, _ := caller.Value(daemonMemberTeamScopeKey{}).(bool); checked {
		return withDaemonMemberTeamScope(ctx)
	}
	return ctx
}

// The form of the member's scope that ctx's caller may take: the daemon's own under withDaemonMemberTeamScope, else the
// one an app's member replica gives.
func (self *Sidecar) memberTeamScopeCaptureOf(ctx context.Context) memberTeamScopeCapture {
	if checked, _ := ctx.Value(daemonMemberTeamScopeKey{}).(bool); checked {
		return self.captureDaemonMemberTeamScope
	}
	return self.CaptureMemberTeamScope
}

// The scope capture gives, once every lock it reads that other work holds has been let go, and captured again at once where
// a pin moved meanwhile, as at a head that arrived: a daemon's own method, which checked the person's control session,
// hands its own form over.
func (self *Sidecar) settleMemberTeamScope(ctx context.Context, capture memberTeamScopeCapture, expectedMemberId Id) (*MemberTeamScope, error) {
	for {
		scope, err := capture(ctx, expectedMemberId)
		if errors.Is(err, errMemberTeamScopeMoved) && ctx.Err() == nil {
			continue
		}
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
	return errMemberTeamScopeMoved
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
	record, opened := cachedMemberTeamNetworkWithLock(instance, networkId)
	return record, opened, true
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
	return client.stoppedAtStart(), nil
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
		return errMemberTeamScopeMoved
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
		return errMemberTeamScopeMoved
	}

	if !host.memberReplicaLock.TryRLock() {
		return memberTeamScopeHeld(host.memberReplicaLock.RLocker())
	}
	defer host.memberReplicaLock.RUnlock()
	if !host.stateLock.TryLock() {
		return memberTeamScopeHeld(&host.stateLock)
	}
	defer host.stateLock.Unlock()
	registered, known := host.registeredMemberReplicaWithLock()
	if !known || host.closed || host.networkId == nil || *host.networkId != identity.NetworkId ||
		!connectionStatusIdentityMatches(host.identity, identity) || host.endedGeneration >= identity.Generation {
		return ErrMemberTeamScopeRefused
	}
	replica := self.owner.replica
	if registered != replica || host.generation != self.generation ||
		self.owner.generation != nil && self.generation != self.owner.generation {
		return errMemberTeamScopeMoved
	}
	if self.sourceCtx.Err() != nil {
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
	if host.configFollower.Load() != self.follower {
		return ErrMemberTeamScopeRefused
	}
	if host.authorities.authority != self.authority || host.authorities.changes != self.authorityEpoch {
		return errMemberTeamScopeMoved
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
		return errMemberTeamScopeMoved
	}
	if !self.log.stateLock.TryLock() {
		return memberTeamScopeHeld(&self.log.stateLock)
	}
	defer self.log.stateLock.Unlock()
	select {
	case <-self.instanceChanged:
		return errMemberTeamScopeMoved
	default:
	}
	if host.ctx.Err() != nil || self.sourceCtx.Err() != nil || instance.ctx.Err() != nil ||
		self.follower.ctx.Err() != nil || client.ctx.Err() != nil || client.stoppedAtStart() ||
		client.unconfirmed.Load() != nil || self.log.fork != nil || self.log.rederive != nil {
		return ErrMemberTeamScopeRefused
	}
	if client.configLog.Load() != self.log || self.log.State() != self.state {
		return errMemberTeamScopeMoved
	}
	if use != nil {
		return use()
	}
	return nil
}
