//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// What a lost read deletes from a device's index cache as the config log says so (search_lost_read.go; §5.9's delete
// row).

import (
	"slices"
	"testing"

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
