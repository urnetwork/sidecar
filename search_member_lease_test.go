//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The lease that keeps a member's searched index current (search_member_lease.go).

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The index a search follows is synced at once and again after each push that changes it, a push evs's hint names
// asking for its own round (EvsClient.ReceiveHint), and a push of files alone asks for none. The lease is the index
// root's, stands once however often the app opens, beside another feature's of the same repo, and ends with the follow.
func TestMemberSearchLeaseKeepsAFollowedIndexCurrent(t *testing.T) {
	world := newEvsTestWorld(t)
	leases := newEvsTestLeases(world)
	store := newEvsTestStore(t)
	world.push(&evsTestChange{path: "docs/a", content: []byte("a")})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	earlier := newEvsSubscribeTest(t, world, leases, store)
	for _, path := range []string{".ur-index", "docs"} {
		if _, err := earlier.client.Repo(world.repoId).Subscribe(ctx, &EvsSubscribeArgs{RefId: &world.refId, Paths: []string{path}}); err != nil {
			t.Fatal(err)
		}
	}
	earlier.client.Close()

	test := newEvsSubscribeTest(t, world, leases, store)
	// the hourly resync half an hour on, out of this test's way
	test.client.subscriber.random = func(limit time.Duration) time.Duration { return limit / 2 }
	syncWorld := newTestSyncWorld(t, false)
	syncer := syncWorld.sync
	if err := syncer.Follow(&searchSyncRefArgs{
		repoId: world.repoId, refId: world.refId, repoKind: protocol.RepoKind_REPO_KIND_GENERAL, source: syncWorld.source,
		mayErase: func(Id, int64) bool { return false },
	}); err != nil {
		t.Fatal(err)
	}
	asked := func() bool {
		syncer.stateLock.Lock()
		defer syncer.stateLock.Unlock()
		ref := syncer.refs[[2]Id{world.repoId, world.refId}]
		asked := !ref.due.IsZero()
		ref.due = time.Time{}
		return asked
	}
	docsField := evsTestLeaseField(world.refId.Bytes(), 1, world.tokens("docs").Bytes())
	want := []string{docsField, evsTestLeaseField(world.refId.Bytes(), 1, world.tokens(".ur-index").Bytes())}
	slices.Sort(want)

	host := &memberSearchHost{running: newSearchTestSidecar(t, nil).sidecar, ctx: t.Context()}
	lease := host.leaseIndex(test.client, syncer, world.repoId, world.refId, false)
	if !asked() {
		t.Fatal("a newly followed index waits for a trigger")
	}
	select {
	case <-lease.settled:
	case <-ctx.Done():
		t.Fatal("the lease never settled")
	}
	if got := leases.fields(); !slices.Equal(got, want) {
		t.Fatalf("leases %q, want %q", got, want)
	}
	if count := len(test.client.subscriber.subscriptions); count != 2 {
		t.Fatalf("%d subscriptions after the app opened again, want 2", count)
	}

	// a push between the lease and its reread, which no hint names
	world.push(&evsTestChange{path: ".ur-index/v1/settings", content: []byte("one")})
	test.clock.advance(test.client.settings.SubscribeRereadDelay)
	test.client.subscriber.runDue(ctx)
	if !asked() {
		t.Fatal("a push that changed the index asks for no round")
	}
	world.push(&evsTestChange{path: "docs/b", content: []byte("b")})
	test.clock.advance(test.client.settings.SubscribeResyncInterval)
	test.client.subscriber.runDue(ctx)
	if asked() {
		t.Fatal("a push of files alone asks for a round")
	}
	world.push(&evsTestChange{path: ".ur-index/v1/settings", content: []byte("two")})
	world.hint(test, 1)
	test.client.subscriber.runDue(ctx)
	if asked() {
		t.Fatal("a push its hint named asks for a second round")
	}

	lease.end()
	test.client.subscriber.runDue(ctx)
	if got := leases.fields(); !slices.Equal(got, []string{docsField}) {
		t.Fatalf("leases %q after the follow ended", got)
	}
}

// A repo this device may no longer read is followed no longer, and its lease ends with it.
func TestMemberSearchEndsTheLeaseOfAWithdrawnRepo(t *testing.T) {
	source, _, _ := newTestMemberRepos(t)
	source.syncer = newTestSyncWorld(t, false).sync
	key := [2]Id{testConfigId("withdrawn repo"), testConfigId("withdrawn ref")}
	ended := false
	source.followed = map[[2]Id]bool{key: false}
	source.leases = map[[2]Id]*memberSearchLease{key: {cancel: func() { ended = true }}}
	if _, err := source.Repos(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, followed := source.followed[key]; followed || !ended || len(source.leases) != 0 {
		t.Fatalf("followed %v, ended %t, leases %v", source.followed, ended, source.leases)
	}
}
