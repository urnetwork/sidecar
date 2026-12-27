//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"slices"
)

// The app opens its local engine after its follower verifies enrollment. SEARCH uses the same engine and state.
type memberRequesterLocal struct {
	member *memberSearchHost
}

// Runs the requester's local search on the enrolled member's engine.
func (self memberRequesterLocal) Search(ctx context.Context, request *SearchRequest) (*SearchStream, error) {
	engine, err := self.member.open()
	if err != nil {
		return nil, err
	}
	return engine.Search(ctx, request)
}

// Reports local coverage for the requested repo, or for every repo when repo is nil.
func (self memberRequesterLocal) Status(repo *Id) (*SearchStatus, error) {
	engine, err := self.member.open()
	if err != nil {
		return nil, err
	}
	return engine.Status(repo)
}

// Drops the member engine's local search data for the requested scope.
func (self memberRequesterLocal) DropCache(repo *Id) error {
	engine, err := self.member.open()
	if err != nil {
		return err
	}
	return engine.DropCache(repo)
}

// Registers once per enrolled app replica. A new connect generation reattaches the same network's client and
// retains its served memory and open cursors. Ending the replica removes the component and closes those cursors.
func (self *MemberReplica) bindSearchRequester() error {
	running := self.running
	if !running.settings.Search.RemoteAsk {
		return nil
	}
	state, err := running.SearchState()
	if err != nil {
		return err
	}
	search := running.searchOf()
	search.stateLock.Lock()
	member := search.member
	search.stateLock.Unlock()
	if member == nil || member.ctx != self.ctx {
		return ErrSidecarSearchUnavailable
	}
	local := memberRequesterLocal{member: member}
	authority := newSearchRemoteHostAuthority(running, self.identity.NetworkId)
	client, err := NewSearchRemoteClient(&SearchRemoteClientArgs{
		Settings: running.settings.Search, Wire: &running.settings.ProtocolSettings.Search, State: state, Local: local,
		Config: authority.config, Services: authority.services, SelfId: func() (Id, bool) {
			if self.activeIdentity() == nil || !running.Admitted() {
				return Id{}, false
			}
			return self.identity.SidecarId, true
		},
		Foreground: running.SearchForeground, Conditions: func() SearchConditions {
			reported, _ := running.SearchConditions()
			foreground, _ := running.SearchForeground()
			return searchConditionsOf(reported, foreground, false)
		},
		ConfigWatch: self.watchRequesterConfig, DeviceName: self.searchDeviceName,
		MemberName: func(memberId Id) string { return running.computeConfigMemberEmails()[memberId] },
		OwnIndex:   local.ownIndex, Masked: local.masked, DocKey: local.docKey, Keep: local.keep,
		Events: running.emitEvent, Clock: running.clock, Log: running.log,
	})
	if err != nil {
		return err
	}
	remove, err := running.AddComponent(client)
	if err != nil {
		client.Close()
		return err
	}
	search.stateLock.Lock()
	if search.member != member || search.networkId != self.identity.NetworkId {
		search.stateLock.Unlock()
		remove()
		return ErrSidecarSearchUnavailable
	}
	search.requester = client
	search.stateLock.Unlock()
	opened := client.openedCheck()
	self.evs.openedCheck.Store(opened)
	self.removeSearchRequester = func() {
		self.evs.openedCheck.CompareAndSwap(opened, nil)
		search.stateLock.Lock()
		if search.requester == client {
			search.requester = nil
		}
		search.stateLock.Unlock()
		remove()
	}
	return nil
}

// The generation may attach while the follower is still verifying its first head.
func (self *MemberReplica) watchRequesterConfig(notify func()) func() {
	ctx, cancel := context.WithCancel(self.ctx)
	go func() {
		client, err := self.follower.WaitStanding(ctx)
		if err != nil {
			return
		}
		remove := client.AddEntryCallback(func(*SidecarAuthorityEntry) { notify() })
		defer remove()
		notify()
		<-ctx.Done()
	}()
	return cancel
}

// Read the device label at the exact verified config head, without fetching it for a search.
func (self *MemberReplica) searchDeviceName(id Id) string {
	client := self.Config()
	if client == nil || client.Fork() != nil {
		return ""
	}
	state := client.State()
	if state == nil || state.Base() == nil {
		return ""
	}
	self.headsLock.Lock()
	heads := self.heads
	self.headsLock.Unlock()
	if heads == nil {
		return ""
	}
	base := state.Base()
	head := heads.CachedConfigHead(base.GetConfigVersion(), base.GetConfigHeadSha256())
	if head == nil {
		return ""
	}
	table, err := head.Names()
	if err != nil {
		return ""
	}
	names, err := ConfigNames(table, state.Rows().GetSidecars(), state.TeamScopeLabels())
	if err != nil {
		return ""
	}
	return names[id]
}

// Returns the local index pin and its recent chain values for judging an indexer's coverage.
func (self memberRequesterLocal) ownIndex(repo, ref Id) (SearchSyncPin, bool, []SearchSyncPinPair, bool) {
	engine, err := self.member.open()
	if err != nil {
		return SearchSyncPin{}, false, nil, false
	}
	indexId := engine.args.Scope.(*memberSearchSource).indexId(repo, ref)
	if indexId == (Id{}) {
		return SearchSyncPin{}, false, nil, false
	}
	syncer := engine.args.Sync
	syncer.stateLock.Lock()
	defer syncer.stateLock.Unlock()
	held := syncer.refs[[2]Id{repo, indexId}]
	if held == nil || held.manifest == nil || syncer.closed ||
		!held.manifest.readyForRoot(indexRepoRoot(held.args.repoKind, held.args.groupInbox)) {
		return SearchSyncPin{}, false, nil, false
	}
	return held.manifest.Pin, searchRootCompanion(held.manifest.Root), slices.Clone(held.manifest.Pins), true
}

// A document's key on a ref, under the K_ref this device derives from the generation it holds.
func (self memberRequesterLocal) docKey(repo, ref Id, name []byte, chunk uint32) ([16]byte, error) {
	key := self.member.running.GkmHeldKey(repo, 1)
	if key == nil {
		return [16]byte{}, ErrEvsKeyMissing
	}
	refKey, err := NewEvsRefKey(key)
	if err != nil {
		return [16]byte{}, err
	}
	return indexDocKey(refKey.key, ref, name, chunk)
}

// Registers drop among what a lock of the instance ends, and answers nil while it is locked. The lock's state moves
// before it ends anything, so one that ran before the registration is seen here.
func (self memberRequesterLocal) keep(drop func()) func() {
	cache, err := self.member.running.SearchCache()
	if err != nil {
		return nil
	}
	remove := cache.AddCursor(drop)
	if cache.instanceError() != nil {
		remove()
		return nil
	}
	return remove
}

// An indexer's claim must survive our own ERASE, CUT and ref tombstones even if the remote cursor predates them.
// A missing local index is normal on a phone. Its independent sealed erasure masks still apply.
func (self memberRequesterLocal) masked(repo, ref Id, key [16]byte, version uint64) bool {
	engine, err := self.member.open()
	if err != nil {
		return true
	}
	indexId := engine.args.Scope.(*memberSearchSource).indexId(repo, ref)
	if indexId == (Id{}) {
		return true
	}
	return searchRowMasked(engine.args.Sync, engine.args.Cache, repo, indexId, ref, key, version)
}

// Whether this device's own index of a ref, or its erasure masks where the index holds nothing, ends a row of ref at
// version. An index followed before its first run was made has a snapshot with no version table: only the masks apply.
func searchRowMasked(syncer *SearchSync, cache *SearchCache, repo, indexId, ref Id, key [16]byte, version uint64) bool {
	snapshot, err := syncer.Snapshot(repo, indexId)
	switch {
	case err == nil:
		defer snapshot.Release()
		if versions := snapshot.Versions(); versions != nil {
			probe, err := versions.Probe(key, &ref)
			return err != nil || version <= probe.ErasedThrough || version < probe.RefTombstoneVersion ||
				(probe.Tombstone && version <= probe.Version)
		}
	case errors.Is(err, ErrSearchSyncUnfollowed), errors.Is(err, ErrSidecarStoreAbsent):
	default:
		return true
	}
	mask, err := cache.erasedMask(repo, indexId, key)
	return err != nil || mask.Erase || version <= mask.Through
}
