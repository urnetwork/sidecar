//go:build !ios_extension

// An enrolled member app's verified configuration, key intake and EVS client share one network lifetime.
// The HTTP Worker reads the same encrypted heads and keys as a native app.
package sidecar

import (
	"bytes"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One enrolled network's replica, closed by its host or when either owner context ends.
type MemberReplica struct {
	running  *Sidecar
	ctx      context.Context
	hostCtx  context.Context
	cancel   context.CancelFunc
	identity SidecarIdentity
	// opened for a page's sign-in, which is all of its device; an app's own replica isn't, whatever it trusts first
	browserSignIn    bool
	trustFirstUse    bool
	pageConfigWrites bool
	// a page that only reads files no request and spends none
	hostApprovals  bool
	presenceLock   sync.Mutex
	presence       SidecarPresenceCheck
	headsLock      sync.Mutex
	heads          *EvsConfigHeadReader
	configRepoId   Id
	evs            *EvsClient
	removeEvs      func()
	group          *GkmGroupClient
	hints          *GkmHints
	upkeep         *GkmUpkeep
	removeRecovery func()
	removeRevoke   func()
	follower       *SidecarConfigFollower
	closeOnce      sync.Once

	removeSearchRequester func()

	// The store this Sidecar's clients use (sidecar_store_handle.go), under storeLock, which orders every swap of the
	// clients' store, the listener's and open's, so no older store lands after a newer one: the clients its listener
	// points at a new one, each set once built; the newest store it heard that this device can reach; and the count of
	// the listener's calls, so a move while the clients were built is not missed.
	removeStore func()
	storeLock   sync.Mutex
	storeEvs    *EvsClient
	storeGkm    *GkmApi
	storeHeard  *StorageStoreHandle
	storeMoves  uint64
}

// Opens the enrolled identity's replica. Calls for the same identity share the same replica and its lifetime.
func (self *Sidecar) OpenMemberReplica(ctx context.Context) (*MemberReplica, error) {
	return self.openMemberReplica(ctx, false)
}

// The native SDK marks a child in its durable network record. An HTTP member
// identifies its top-level browser sign-in explicitly after the account handoff.
func (self *Sidecar) openMemberReplica(ctx context.Context, browserSignIn bool) (*MemberReplica, error) {
	return self.openMemberReplicaWith(ctx, browserSignIn, false, nil)
}

// Opens the replica a page Worker admitted as a full member device writes config through, when pageConfigWrites.
func (self *Sidecar) openMemberReplicaWithPageWriter(ctx context.Context, browserSignIn bool, pageConfigWrites bool) (*MemberReplica, error) {
	return self.openMemberReplicaWith(ctx, browserSignIn, pageConfigWrites, nil)
}

// The presence check, the trust in a first log and the optional attachment to carry over when a join replaces the replica.
type memberReplicaStoreJoin struct {
	presence      SidecarPresenceCheck
	trustFirstUse bool
	attach        func(*MemberReplica) error
}

// The join owns replica construction while it changes the selected store.
var memberReplicaJoinPending func(*Sidecar) bool

// AwaitStoreClients' refusal, an ErrStorageStoreUnreachable that says so in a person's words alone.
type storeClientsAwaitedError struct{}

// What a person reads while the change of storage is under way.
func (self storeClientsAwaitedError) Error() string {
	return "this device is still changing over to the storage it uses now, try again in a moment"
}

// The store cannot be reached yet, which is how a caller handles it.
func (self storeClientsAwaitedError) Unwrap() error {
	return ErrStorageStoreUnreachable
}

// Reports whether a verified join is replacing this Sidecar's store clients, or a store that left it.
func (self *Sidecar) StorageJoinRebinding() bool {
	return memberReplicaJoinPending != nil && memberReplicaJoinPending(self)
}

// Reuses a matching live replica or opens its replacement with any settings carried over by a join. A replica
// opened for a page's config writes is never shared with a read-only open of the same identity, nor the reverse.
func (self *Sidecar) openMemberReplicaWith(ctx context.Context, browserSignIn bool, pageConfigWrites bool, join *memberReplicaStoreJoin) (*MemberReplica, error) {
	self.memberReplicaLock.Lock()
	defer self.memberReplicaLock.Unlock()
	if self.ctx == nil || self.ctx.Err() != nil || ctx.Err() != nil {
		return nil, ErrSidecarClosed
	}
	if join == nil && self.StorageJoinRebinding() {
		return nil, ErrStorageStoreUnreachable
	}
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if current, ok := self.memberReplica.(*MemberReplica); ok {
		sameIdentity := current.identity.SidecarId == identity.SidecarId && current.identity.NetworkId == identity.NetworkId &&
			bytes.Equal(current.identity.IdentityPublicKey, identity.IdentityPublicKey)
		if current.ctx.Err() == nil && sameIdentity && current.pageConfigWrites == pageConfigWrites &&
			(!browserSignIn || current.trustFirstUse || current.Config() != nil) {
			return current, nil
		}
		current.Close()
	}
	runCtx, cancel := context.WithCancel(ctx)
	replica := &MemberReplica{ctx: runCtx, hostCtx: ctx, cancel: cancel, running: self, identity: *identity,
		browserSignIn: browserSignIn, trustFirstUse: browserSignIn || self.Paired() || self.networkStartAsk() != 0, pageConfigWrites: pageConfigWrites,
		hostApprovals: memberReplicaHostsApprovals(browserSignIn, pageConfigWrites)}
	if join != nil {
		replica.presence, replica.trustFirstUse = join.presence, replica.trustFirstUse || join.trustFirstUse
	}
	if err := replica.open(); err != nil {
		replica.Close()
		return nil, err
	}
	// an app's composition adds the replica's evs component itself; a page that is a full device has none to do it
	var attach func(*MemberReplica) error
	if join != nil && join.attach != nil {
		attach = join.attach
	} else if pageConfigWrites {
		attach = (*MemberReplica).attachEvs
	}
	if attach != nil {
		if err := attach(replica); err != nil {
			replica.Close()
			return nil, err
		}
	}
	self.memberReplica = replica
	self.notifyMemberReplicaWithLock()
	context.AfterFunc(replica.ctx, self.memberReplicaChanged)
	go func() {
		select {
		case <-self.ctx.Done():
		case <-runCtx.Done():
		}
		replica.Close()
	}()
	return replica, nil
}

// Whether a replica's core hosts its network's approval gate: a native app's and a full page's, which act for their person.
func memberReplicaHostsApprovals(browserSignIn bool, pageConfigWrites bool) bool {
	return !browserSignIn || pageConfigWrites
}

// Waits while this device goes over to another store, whose clients are being made: for a second or two the store in use
// is the new one already and nothing can be asked of it. A call a person made then goes on as soon as the clients stand,
// and is refused past Storage.Device.StoreClientsTimeout in words for a person. It returns at once at any other time. The
// going over itself never calls it.
func (self *Sidecar) AwaitStoreClients(ctx context.Context) error {
	var timeout <-chan time.Time
	for {
		// armed before the look, so what lands between them wakes the wait
		replica, changed := self.WatchMemberReplica()
		if !self.StorageJoinRebinding() && (timeout == nil || replica == nil || replica.Evs() != nil) {
			return nil
		}
		if timeout == nil {
			bound := DefaultSidecarStorageSettings().Device.StoreClientsTimeout
			if device := self.storageSettings().Device; device != nil && 0 < device.StoreClientsTimeout {
				bound = device.StoreClientsTimeout
			}
			timeout = self.clock.After(bound)
		}
		select {
		case <-changed:
		case <-timeout:
			return storeClientsAwaitedError{}
		case <-ctx.Done():
			return ctx.Err()
		case <-self.ctx.Done():
			return ErrSidecarClosed
		}
	}
}

// Closes when the replica retires so callers can stop work tied to its store.
func (self *MemberReplica) Done() <-chan struct{} {
	return self.ctx.Done()
}

// Returns the current replica and a signal for its next lifecycle or readiness change. The agents' upkeep looks at each
// entry of the network's log and the daemon at each call, so a watch shares the replica with the checks beside it, which
// find no vault client while the lock is held alone (installedDaemonApprovalEvs).
func (self *Sidecar) WatchMemberReplica() (*MemberReplica, <-chan struct{}) {
	self.memberReplicaLock.RLock()
	defer self.memberReplicaLock.RUnlock()
	// the signal first, so a change after the look closes it
	changed := self.memberReplicaSignal()
	replica, _ := self.memberReplica.(*MemberReplica)
	if replica != nil && replica.ctx.Err() != nil {
		replica = nil
	}
	return replica, changed
}

// The channel that the replica's next change closes. The caller holds memberReplicaLock, as a reader or alone.
func (self *Sidecar) memberReplicaSignal() <-chan struct{} {
	self.memberReplicaWakeLock.Lock()
	defer self.memberReplicaWakeLock.Unlock()
	if self.memberReplicaWake == nil {
		self.memberReplicaWake = make(chan struct{})
	}
	return self.memberReplicaWake
}

// Wakes observers to check the current replica and its readiness.
func (self *Sidecar) memberReplicaChanged() {
	self.memberReplicaLock.RLock()
	defer self.memberReplicaLock.RUnlock()
	self.notifyMemberReplicaWithLock()
}

// Signals the current watchers and clears their channel. The caller holds the replica lock, as a reader or alone.
func (self *Sidecar) notifyMemberReplicaWithLock() {
	self.memberReplicaWakeLock.Lock()
	defer self.memberReplicaWakeLock.Unlock()
	if self.memberReplicaWake != nil {
		close(self.memberReplicaWake)
		self.memberReplicaWake = nil
	}
}

// The member replica this host opened, nil before enrollment or after close.
func (self *Sidecar) MemberReplica() *MemberReplica {
	replica := self.registeredMemberReplica()
	if replica == nil || self.ctx.Err() != nil || replica.ctx.Err() != nil {
		return nil
	}
	return replica
}

// A closed app replica still identifies the host as a member. Its components
// cannot fall back to a previously attached raw EVS client while closing.
func (self *Sidecar) registeredMemberReplica() *MemberReplica {
	self.memberReplicaLock.RLock()
	defer self.memberReplicaLock.RUnlock()
	replica, _ := self.memberReplica.(*MemberReplica)
	return replica
}

// The file client once the enrollment anchor and configuration have been verified.
func (self *MemberReplica) Evs() *EvsClient {
	if self.running.StorageJoinRebinding() {
		return nil
	}
	config := self.Config()
	if config == nil || !self.running.Admitted() {
		return nil
	}
	state := config.State()
	if state == nil || !bytes.Equal(state.IdentityKey(self.identity.SidecarId), self.identity.IdentityPublicKey) {
		return nil
	}
	return self.evs
}

// The configuration only once its follower has verified the enrolled anchor.
func (self *MemberReplica) Config() *ConfigClient {
	if self.activeIdentity() == nil {
		return nil
	}
	return self.follower.Client()
}

// The live identity for file and record access. The core retains the public
// identity while locked, although the instance can no longer serve member data.
func (self *MemberReplica) activeIdentity() *SidecarIdentity {
	if self.ctx.Err() != nil || self.running.ctx.Err() != nil {
		return nil
	}
	if state, _ := self.running.instance.State(); state != SidecarInstanceOpen {
		return nil
	}
	identity := self.running.Identity()
	if identity == nil || identity.SidecarId != self.identity.SidecarId || identity.NetworkId != self.identity.NetworkId ||
		!bytes.Equal(identity.IdentityPublicKey, self.identity.IdentityPublicKey) {
		return nil
	}
	return identity
}

// Ends the follower, hints and key upkeep, and releases any open repo subscriptions.
func (self *MemberReplica) Close() {
	self.closeOnce.Do(func() {
		self.cancel()
		if self.removeStore != nil {
			self.removeStore()
		}
		if self.removeSearchRequester != nil {
			self.removeSearchRequester()
		}
		if self.follower != nil {
			self.follower.Close()
		}
		if self.removeEvs != nil {
			self.removeEvs()
		}
		if self.evs != nil {
			self.evs.Close()
		}
		if self.removeRevoke != nil {
			self.removeRevoke()
		}
		if self.removeRecovery != nil {
			self.removeRecovery()
		}
		if self.upkeep != nil {
			self.upkeep.Close()
		}
		if self.hints != nil {
			self.hints.Close()
		}
	})
}

// Points the replica's gkm and evs clients at the store this Sidecar's clients now use (D-CORE-21, D-EVS-80), as the
// daemon's clients follow it: each swaps atomically at its next attempt, and a call already sent ends where it went. A
// store this device cannot reach leaves them where they are. The Sidecar's store listener, called in order of change.
func (self *MemberReplica) storeMoved(handle *StorageStoreHandle) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	self.storeMoves += 1
	if err := handle.Err(); err != nil {
		self.running.log.Warningf("[member]the store moved where this device cannot reach it: %v", err)
		return
	}
	self.storeHeard = handle
	self.pointAtStoreWithLock(handle)
}

// Points the built clients at handle's endpoints. Under storeLock.
func (self *MemberReplica) pointAtStoreWithLock(handle *StorageStoreHandle) {
	if self.storeGkm != nil {
		if err := self.storeGkm.SetStoreEndpoint(handle.Gkm()); err != nil {
			self.running.log.Warningf("[member]gkm kept its store: %v", err)
		}
	}
	if self.storeEvs != nil {
		if err := self.storeEvs.SetStoreEndpoint(handle.Evs()); err != nil {
			self.running.log.Warningf("[member]evs kept its store: %v", err)
		}
	}
}

// How many calls the store listener has heard, which open reads before the clients take their endpoints.
func (self *MemberReplica) storeMovesHeard() uint64 {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	return self.storeMoves
}

// Keeps a client just built, api or evs, either nil, for the listener; where it heard a call since moves, which open
// read before the clients took their endpoints, the store moved while they were built, so the built clients take the
// newest store it heard that this device can reach.
func (self *MemberReplica) keepStoreClients(moves uint64, api *GkmApi, evs *EvsClient) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	if api != nil {
		self.storeGkm = api
	}
	if evs != nil {
		self.storeEvs = evs
	}
	if self.storeMoves != moves && self.storeHeard != nil {
		self.pointAtStoreWithLock(self.storeHeard)
	}
}

// Open EVS before the follower so even its first anchored base can read the config repo over that same client.
func (self *MemberReplica) open() error {
	running := self.running
	// the store the clients reach follows the one this Sidecar's clients use, heard from before they take its endpoints
	self.removeStore = running.AddStoreListener(self.storeMoved)
	moves := self.storeMovesHeard()
	apiArgs, err := running.GkmApiArgs()
	if err != nil {
		return err
	}
	api, err := NewGkmApi(apiArgs)
	if err != nil {
		return err
	}
	self.keepStoreClients(moves, api, nil)
	self.hints, err = NewGkmHints(self.ctx, &GkmHintsArgs{Clock: running.clock, Settings: running.settings.Gkm, Log: running.log})
	if err != nil {
		return err
	}
	upkeepArgs, err := running.GkmUpkeepArgs(api, self.hints)
	if err != nil {
		return err
	}
	self.upkeep, err = NewGkmUpkeep(self.ctx, upkeepArgs)
	if err != nil {
		return err
	}
	groupArgs, err := running.GkmGroupClientArgs(api)
	if err != nil {
		return err
	}
	groupArgs.ReaderPrivateKey = self.upkeep.ReaderPrivateKey
	groupArgs.ReaderKeySha256 = self.upkeep.RepoReaderKeySha256
	groupArgs.PublishReaderKey = self.upkeep.Refresh
	groupArgs.CheckReaderKey = self.upkeep.CheckReaderKey
	keys := &memberReplicaKeys{replica: self, api: api}
	groupArgs.ReaderRepoIds = keys.readerRepos
	group, err := NewGkmGroupClient(groupArgs)
	if err != nil {
		return err
	}
	keys.GkmGroupClient = group
	self.group = group
	self.installRecovery(group)
	// a device or person removed here loses the keys at once (identity_revoke_group.go)
	self.removeRevoke = running.InstallGroupRevokeEffects(group)
	group.AttachHints(self.ctx, self.hints)
	args, err := running.EvsClientArgs(keys, self.verifiedConfig, nil)
	if err != nil {
		return err
	}
	args.Identity = self.activeIdentity
	self.setStatementPoster(args)
	self.evs, err = NewEvsClient(args)
	if err != nil {
		return err
	}
	// a move while the clients took their endpoints: each takes the newest store the listener heard
	self.keepStoreClients(moves, nil, self.evs)
	running.BindEvs(self.evs)
	// a new file is versioned as the repo's, the network's or the platform's rules say
	running.BindEvsVersioningRules(self.evs)
	self.evs.EnablePrefixRules(running.EvsPrefixRulesArgs())
	running.BindMemberSearch(self.ctx, func() (*EvsClient, error) {
		evs := self.Evs()
		if evs == nil {
			return nil, ErrSidecarSearchUnavailable
		}
		return evs, nil
	})
	if err := running.BindSearchWrites(self.evs); err != nil {
		return err
	}
	self.follower, err = running.FollowConfig(&SidecarConfigFollowerArgs{
		Heads:     self,
		Gkm:       keys,
		Hints:     self.hints,
		Settings:  self.followerSettings(),
		RecordEvs: func() (*EvsClient, error) { return self.evs, nil },
		HeadCheckClients: func() (*GkmGroupClient, *EvsClient) {
			return self.group, self.evs
		},
		HostApprovals: self.hostApprovals,
		// an app's device may be its network's first, which signs the Genesis at its first use, or its own island's
		// (§7.9); a store join anchors the replica it opens to the joined store, whose Genesis is its holder's
		BootstrapFirstOwner: self.running.Paired(),
		// but an app's starts one only as its person asked, who may restore an export in its place
		PairedWaits: true,
		// a full member page's browser may hold its own island, which its person starts too
		BootstrapOwnIsland: self.pageConfigWrites,
	})
	if err != nil {
		return err
	}
	if err := self.follower.followIdentity(&self.identity); err != nil {
		return err
	}
	return self.bindSearchRequester()
}

// A signed-in member without an invitation may have no stored anchor. The follower records the first self-verified
// genesis of this network for its admitter's safety-number comparison. How much of the log it keeps is its host's
// (SidecarSettings.RetainFullAuthLog).
func (self *MemberReplica) followerSettings() *SidecarConfigFollowerSettings {
	settings := DefaultSidecarConfigFollowerSettings()
	settings.TrustFirstUse = self.trustFirstUse
	settings.ConfigClient = DefaultConfigClientSettings()
	settings.ConfigClient.RetainFullTail = self.running.settings.RetainFullAuthLog
	settings.ConfigClient.LogSettings = DefaultConfigLogSettings()
	settings.ConfigClient.LogSettings.AclSpendCheck = NewSpendCheck(nil)
	return settings
}

// A config head's verifier may need its previously verified rows while the initial anchor check is in progress.
func (self *MemberReplica) verifiedConfig() GkmAuthView {
	if self.activeIdentity() == nil {
		return nil
	}
	follower := self.running.ConfigFollower()
	if follower != nil {
		if state := follower.VerifiedState(); state != nil {
			return state
		}
	}
	return nil
}

// The config repo is the only candidate during a rows-only join. Once standing, the
// verified ACL also identifies the other repos that admit this device as a reader.
func (self *memberReplicaKeys) readerRepos() []Id {
	view, configId, confirmed, err := self.joiningState()
	if err != nil {
		return nil
	}
	if !confirmed {
		return []Id{configId}
	}
	state, ok := view.(*ConfigState)
	if !ok {
		return nil
	}
	var candidates []Id
	if configId, err = IdFromBytes(state.Genesis().GetConfigRepoId()); err == nil {
		candidates = append(candidates, configId)
	}
	if acl, err := state.Acl(); err == nil {
		candidates = append(candidates, acl.RepoIds()...)
	}
	var repos []Id
	for _, repoId := range candidates {
		if !slices.Contains(repos, repoId) && slices.Contains(state.RepoReaders(repoId), self.replica.identity.SidecarId) {
			repos = append(repos, repoId)
		}
	}
	return repos
}

// Uses the immutable config repo named by the pinned genesis. Its reader keeps the verified tree across checks.
func (self *MemberReplica) headReader(genesis *bridge.Genesis) (*EvsConfigHeadReader, error) {
	if genesis == nil {
		if state, ok := self.verifiedConfig().(*ConfigState); ok {
			genesis = state.Genesis()
		}
	}
	repoId, err := IdFromBytes(genesis.GetConfigRepoId())
	if err != nil {
		return nil, ErrConfigHeadUnavailable
	}
	self.headsLock.Lock()
	defer self.headsLock.Unlock()
	if self.heads != nil {
		if self.configRepoId != repoId {
			return nil, ErrConfigHeadUnavailable
		}
		return self.heads, nil
	}
	self.heads, err = NewEvsConfigHeadReader(&EvsConfigHeadReaderArgs{Repo: self.evs.Repo(repoId), KeepHeads: true})
	self.configRepoId = repoId
	return self.heads, err
}

// Reads an ordinary base at the verified chain.
func (self *MemberReplica) ReadConfigHead(ctx context.Context, version uint64, digest []byte) (*ConfigHead, error) {
	reader, err := self.headReader(nil)
	if err != nil {
		return nil, err
	}
	return reader.ReadConfigHead(ctx, version, digest)
}

// The head at version whose chain value is digest, where this replica verified and still holds it, else nil: nothing is
// read. The network's names and its policy come from it, also after the app started again and the log had nothing new.
func (self *MemberReplica) CachedConfigHead(version uint64, digest []byte) *ConfigHead {
	reader := func() *EvsConfigHeadReader {
		self.headsLock.Lock()
		defer self.headsLock.Unlock()
		return self.heads
	}()
	if reader == nil {
		return nil
	}
	return reader.CachedConfigHead(version, digest)
}

// Reads an anchored base under its own genesis and rows.
func (self *MemberReplica) ReadConfigHeadAtAnchor(ctx context.Context, version uint64, digest []byte, anchor ConfigHeadAnchor) (*ConfigHead, error) {
	if anchor == nil {
		return nil, ErrConfigHeadUnavailable
	}
	reader, err := self.headReader(anchor.Genesis())
	if err != nil {
		return nil, err
	}
	return reader.ReadConfigHeadAtAnchor(ctx, version, digest, anchor)
}

// The group's verified or joining state also supplies the scopes requested at the GKM token exchange.
type memberReplicaKeys struct {
	*GkmGroupClient
	replica    *MemberReplica
	api        *GkmApi
	scopesLock sync.Mutex
}

// Publish the current state to the key client after selecting its scoped tokens.
func (self *memberReplicaKeys) AuthAdvanced(view GkmAuthView) {
	self.scopesLock.Lock()
	defer self.scopesLock.Unlock()
	self.GkmGroupClient.AuthAdvanced(view)
	self.setScopes()
	self.replica.hints.Resync()
}

// The rows-only pass can ask for the config repo's key alone.
func (self *memberReplicaKeys) AuthUnconfirmed(view GkmAuthView, repoId Id) {
	self.scopesLock.Lock()
	defer self.scopesLock.Unlock()
	self.GkmGroupClient.AuthUnconfirmed(view, repoId)
	self.setScopes()
	self.replica.hints.Resync()
}

// Derives the requested scopes from the latest state the group accepted. An unconfirmed state's, the config repo's
// alone (QD-817), are handed as unconfirmed, so no call of them waits on the exchange (SetUnconfirmedRepoScopes).
func (self *memberReplicaKeys) setScopes() {
	view, configId, confirmed, err := self.joiningState()
	if err != nil {
		return
	}
	state, ok := view.(*ConfigState)
	if !ok {
		return
	}
	acl, err := state.Acl()
	if err != nil {
		return
	}
	subject := AclSidecarSubject(self.replica.identity.SidecarId)
	now := self.replica.running.clock.Now()
	var scopes []GkmRepoScope
	for _, repoId := range acl.RepoIds() {
		if !confirmed && repoId != configId {
			continue
		}
		rights := acl.EvsAccess(subject, repoId, AclTokenAudienceGkm, now).Rights
		var role string
		switch {
		case rights.Has(AclEvsAdmin):
			role = GkmScopeRoleAdmin
		case rights.Has(AclEvsWrite):
			role = GkmScopeRoleWrite
		case rights.Has(AclEvsRead):
			role = GkmScopeRoleRead
		case rights.Has(AclEvsDeposit):
			role = GkmScopeRoleDeposit
		default:
			continue
		}
		scopes = append(scopes, GkmRepoScope{RepoId: repoId, Role: role})
	}
	if !confirmed {
		self.api.SetUnconfirmedRepoScopes(scopes)
		return
	}
	self.api.SetRepoScopes(scopes)
}
