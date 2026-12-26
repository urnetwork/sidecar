//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// What a lost read or an ERASE deletes from a device's index cache as the config log or the erasure says so
// (search_lost_read.go; §5.9's delete row).

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Dana's grant to one repo ends: her laptop drops that repo's index and keeps the other's. What ended while it was off
// is found at its next start, and nothing opens the cache while no repo it read is gone.
func TestALostReadTakesTheReposIndexWithoutASearch(t *testing.T) {
	net := newTestConfigNet(t)
	dana, laptop := net.consentedMember("dana")
	grant := func(label string) Id {
		t.Helper()
		repoId := testConfigId(label)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: net.header(), RepoId: repoId.Bytes(), Subject: dana.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
		})
		return repoId
	}
	revoke := func(repoId Id) {
		t.Helper()
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: net.header(), RepoId: repoId.Bytes(), Subject: dana.Bytes()})
	}
	first, second, third := grant("first repo"), grant("second repo"), grant("third repo")
	source, _ := newTestMemberReposOf(t, net, laptop, testConfigId("directory repo"))
	cache, err := source.host.running.SearchCache()
	if err != nil {
		t.Fatal(err)
	}
	for _, repoId := range []Id{first, second, third} {
		record := newTestSearchRecord(t, SearchCacheKey{RepoId: repoId, RefId: evsTestId("main"), Path: ".ur-index/i1/b/20080/s/0", Version: 1},
			SearchCachePartition{StartDay: 20080}, testSearchPlaintext("a word of the repo", 1500))
		if err := cache.PutRecord(t.Context(), record.record); err != nil {
			t.Fatal(err)
		}
	}
	opened := 0
	start := func() *searchLostReads {
		return &searchLostReads{
			state: net.log.State, clock: newTestConfigClock(), log: NewNoopLogger(), self: laptop.sidecarId, wake: make(chan struct{}, 1),
			cache: func() (*SearchCache, error) {
				opened++
				return cache, nil
			},
		}
	}
	look := func(when string, lost *searchLostReads, openedCount int, want ...Id) {
		t.Helper()
		if err := lost.look(t.Context()); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		held, err := cache.RepoIds()
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(want, Id.Cmp)
		if !slices.Equal(held, want) || opened != openedCount {
			t.Fatalf("%s: the cache holds %v and was opened %d times, want %v and %d", when, held, opened, want, openedCount)
		}
	}

	running := start()
	look("at the start", running, 1, first, second, third)
	look("at an entry that takes nothing", running, 1, first, second, third)
	revoke(first)
	look("once the first grant ended", running, 2, second, third)
	revoke(second)
	look("at the next start", start(), 3, third)

	// the device itself leaves the network
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	look("once the laptop is removed", running, 4)
}

// The index cache of a device that nobody searches on, with a vault's index files under two keys of one slot, one more
// in a bucket kept past its roll-up, and another vault's file.
type testErasedIndex struct {
	t     *testing.T
	cache *SearchCache
	slot  *testSearchSlot
	// under the slot's first key, under its second, under the second in the retained bucket, and the other vault's
	erased, stays, retained, other SearchCacheKey
	// each end of a repo's searches the cache asked for
	ended chan Id
}

func newTestErasedIndex(t *testing.T, sidecar *Sidecar, repoId Id, otherRepoId Id) *testErasedIndex {
	t.Helper()
	cache, err := sidecar.SearchCache()
	if err != nil {
		t.Fatal(err)
	}
	test := &testErasedIndex{t: t, cache: cache, slot: newTestSearchSlot(repoId, "a shard"), ended: make(chan Id, 8)}
	otherSlot := newTestSearchSlot(otherRepoId, "another vault's shard")
	test.slot.addKey(t, 0, 1)
	test.slot.addKey(t, 1, 1)
	otherSlot.addKey(t, 0, 1)
	refId := evsTestId("index")
	keep := func(slot *testSearchSlot, path string, startDay uint32, keyIndex uint16) SearchCacheKey {
		t.Helper()
		key := SearchCacheKey{RepoId: slot.repoId, RefId: refId, Path: path, Version: 1}
		record := slot.record(t, key, SearchCachePartition{StartDay: startDay}, testSearchPlaintext(path, 900), keyIndex, 1)
		if err := cache.PutRecord(t.Context(), record.record); err != nil {
			t.Fatal(err)
		}
		return key
	}
	test.erased = keep(test.slot, ".ur-index/i1/b/20080/s/0", 20080, 0)
	test.stays = keep(test.slot, ".ur-index/i1/b/20080/s/1", 20080, 1)
	test.retained = keep(test.slot, ".ur-index/i1/b/20073/s/0", 20073, 1)
	test.other = keep(otherSlot, ".ur-index/i1/b/20080/s/0", 20080, 0)
	if err := cache.RetainBucket(repoId, refId, 20073, 7, sidecar.clock.Now()); err != nil {
		t.Fatal(err)
	}
	remove, err := cache.AddDeleteHooks(&SearchDeleteHooks{EndRepo: func(repoId Id) { test.ended <- repoId }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	return test
}

// The cache holds want of the four files and none of the others.
func (self *testErasedIndex) expect(when string, want ...SearchCacheKey) {
	self.t.Helper()
	for _, key := range []SearchCacheKey{self.erased, self.stays, self.retained, self.other} {
		_, err := self.cache.OpenRecord(key)
		if err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			self.t.Fatal(err)
		}
		if held := err == nil; held != slices.Contains(want, key) {
			self.t.Errorf("%s: the cache holds %s of repo %s: %t", when, key.Path, key.RepoId, held)
		}
	}
}

// An entry of Dana's vault is erased while nobody searches on her laptop: the index file it keeps under the slot key the
// ERASE destroyed goes as the laptop learns of the ERASE, with the bucket it kept past a roll-up, and the vault's open
// searches end. What stands under other keys, and another repo's index, stays.
func TestAnErasureTakesTheIndexFilesOfItsKeysWithoutASearch(t *testing.T) {
	net := newTestConfigNet(t)
	dana, laptop := net.consentedMember("dana")
	vaultId, repoId := testConfigId("dana's vault"), testConfigId("a repo she reads")
	net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: dana.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	source, _ := newTestMemberReposOf(t, net, laptop, testConfigId("directory repo"))
	running := source.host.running
	index := newTestErasedIndex(t, running, vaultId, repoId)
	index.expect("before the ERASE", index.erased, index.stays, index.retained, index.other)

	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, callbacks: NewCallbackList[SidecarAuthorityEntryFunction]()}
	config.configLog.Store(net.log)
	follower := &SidecarConfigFollower{
		sidecar: running, ctx: t.Context(), client: config, clock: running.clock, log: NewNoopLogger(), state: NewMonitorValue(SidecarConfigFollowerStanding),
	}
	evs := newEvsTestWorldOf(t, vaultId).reader(t, laptop.sidecarId).client
	stop := follower.bindLostReads(config, evs, laptop.sidecarId)
	evs.Repo(vaultId).holdErasures(&EvsErasure{Version: 1, ErasureId: evsTestId("erasure"), Keys: []*EvsErasedKey{{SlotId: index.slot.slotId}}})
	timeout := time.After(sidecarTestTimeout)
	// before the deletion and past it
	for range 2 {
		select {
		case ended := <-index.ended:
			if ended != vaultId {
				t.Errorf("the ERASE ended the searches of repo %s", ended)
			}
		case <-timeout:
			t.Fatal("the laptop learned of the ERASE and its index cache was not told")
		}
	}
	stop()
	index.expect("past the ERASE", index.stays, index.other)

	evs.Repo(vaultId).holdErasures(&EvsErasure{Version: 2, ErasureId: evsTestId("erasure"), Keys: []*EvsErasedKey{{SlotId: index.slot.slotId, KeyIndex: 1}}})
	index.expect("once the laptop follows the network no longer", index.stays, index.other)
}

// An ERASE a device learns of while its index cache cannot open, as with a locked keychain, is applied at the next wake.
// One of keys the cache keeps nothing under ends no search, and a completion destroys none of the keys it names.
func TestAnErasureWaitsForTheIndexCacheToOpen(t *testing.T) {
	repoId, otherRepoId := evsTestId("vault"), evsTestId("another vault")
	index := newTestErasedIndex(t, newSearchTestSidecar(t, nil).sidecar, repoId, otherRepoId)
	locked := errors.New("the keychain is locked")
	var refusal error
	lost := &searchLostReads{
		log: NewNoopLogger(), wake: make(chan struct{}, 1),
		cache: func() (*SearchCache, error) {
			if refusal != nil {
				return nil, refusal
			}
			return index.cache, nil
		},
	}
	evs := &EvsClient{}
	evs.setSearchErased(lost.takeErased)
	erase := func(repoId Id, completion bool, slotId Id) {
		evs.Repo(repoId).holdErasures(&EvsErasure{
			Version: 1, ErasureId: evsTestId("erasure"), Keys: []*EvsErasedKey{{SlotId: slotId}}, Complete: completion, Completion: completion,
		})
	}

	erase(repoId, true, index.slot.slotId)
	if len(lost.wake) != 0 {
		t.Error("a completion, which destroys no key, asked for a look")
	}
	erase(repoId, false, evsTestId("a slot never held"))
	erase(otherRepoId, false, index.slot.slotId)
	if len(lost.wake) != 1 {
		t.Fatal("an ERASE asked for no look")
	}
	<-lost.wake
	if err := lost.dropErased(); err != nil || len(index.ended) != 0 {
		t.Fatalf("an ERASE of keys the cache keeps nothing under ended %d searches: %v", len(index.ended), err)
	}
	index.expect("past ERASEs of nothing it holds", index.erased, index.stays, index.retained, index.other)

	refusal = locked
	erase(repoId, false, index.slot.slotId)
	if err := lost.dropErased(); !errors.Is(err, locked) {
		t.Fatalf("a look while the cache cannot open: %v", err)
	}
	index.expect("while the cache cannot open", index.erased, index.stays, index.retained, index.other)
	refusal = nil
	if err := lost.dropErased(); err != nil || len(lost.repoIdErased) != 0 {
		t.Fatalf("keys of %d repos wait once the cache opened: %v", len(lost.repoIdErased), err)
	}
	index.expect("once the cache opened", index.stays, index.other)
}

// The look is bound with the device's record: once the follower binds that, the index of a repo whose grant ended while
// the laptop was off goes with no search and no call of anybody's, and the vault's stays.
func TestALostReadsIndexGoesAsTheRecordIsBound(t *testing.T) {
	net := newTestConfigNet(t)
	dana, laptop := net.consentedMember("dana")
	vaultId, repoId := testConfigId("dana's vault"), testConfigId("a repo she reads")
	net.mustPost(laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
		Header: net.header(), RepoId: repoId.Bytes(), Subject: dana.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
	})
	source, _ := newTestMemberReposOf(t, net, laptop, testConfigId("directory repo"))
	running := source.host.running
	index := newTestErasedIndex(t, running, vaultId, repoId)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_REVOKE, &protocol.RepoRevoke{Header: net.header(), RepoId: repoId.Bytes(), Subject: dana.Bytes()})
	index.expect("before the record is bound", index.erased, index.stays, index.retained, index.other)

	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, callbacks: NewCallbackList[SidecarAuthorityEntryFunction]()}
	config.configLog.Store(net.log)
	evs := newEvsTestWorldOf(t, vaultId).reader(t, laptop.sidecarId).client
	evs.args.NetworkId, evs.args.Identity = net.networkId, running.Identity
	running.leg = &sidecarConnectLeg{sidecar: running, components: []SidecarComponent{&EvsComponent{client: evs}}}
	follower := &SidecarConfigFollower{
		sidecar: running, ctx: t.Context(), client: config, clock: running.clock, log: NewNoopLogger(), state: NewMonitorValue(SidecarConfigFollowerStanding),
		args: &SidecarConfigFollowerArgs{RecordEvs: func() (*EvsClient, error) { return evs, nil }},
	}
	stop, err := follower.bindRecord(config)
	if err != nil {
		t.Fatal(err)
	}
	timeout := time.After(sidecarTestTimeout)
	// before the deletion and past it
	for range 2 {
		select {
		case ended := <-index.ended:
			if ended != repoId {
				t.Errorf("the lost read ended the searches of repo %s", ended)
			}
		case <-timeout:
			stop()
			t.Fatal("the laptop's record is bound and the lost repo's index stays")
		}
	}
	index.expect("once the record is bound", index.erased, index.stays, index.retained)

	// that look is over, and only the entry that ends her reading of the vault wakes the next
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	for _, callback := range config.callbacks.Get() {
		callback(&SidecarAuthorityEntry{})
	}
	timeout = time.After(sidecarTestTimeout)
	for range 2 {
		select {
		case ended := <-index.ended:
			if ended != vaultId {
				t.Errorf("the entry ended the searches of repo %s", ended)
			}
		case <-timeout:
			stop()
			t.Fatal("the laptop is removed at an entry and its vault's index stays")
		}
	}
	stop()
	index.expect("once the laptop is removed")
}
