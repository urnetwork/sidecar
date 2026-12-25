package evsservice

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The bodies of a cluster's objects under prefix, by the rest of their keys.
func bodiesUnder(t *testing.T, cluster sidecar.BlobCluster, prefix string) map[string][]byte {
	t.Helper()
	bodies := map[string][]byte{}
	startAfter := ""
	for {
		infos, more, err := cluster.List(t.Context(), prefix, startAfter, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, info := range infos {
			object, err := cluster.Get(t.Context(), info.Key)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(object.Body)
			object.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			bodies[strings.TrimPrefix(info.Key, prefix)] = body
			startAfter = info.Key
		}
		if !more || len(infos) == 0 {
			return bodies
		}
	}
}

// What the hold's folder of a repo's removal keeps, by name in it.
func heldBodies(t *testing.T, blobs sidecar.BlobStore, repoId sidecar.Id, removalId sidecar.Id) map[string][]byte {
	t.Helper()
	segmentCluster, err := blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	return bodiesUnder(t, segmentCluster, heldFolder(repoId, removalId))
}

// The repo's history: every object a removal's step 5 deletes, by the name its copy has in a hold's folder.
func (self *evsFixture) historyBodies(repoId sidecar.Id) map[string][]byte {
	self.t.Helper()
	segmentCluster, err := self.host.Blobs.SegmentCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	bodies := map[string][]byte{}
	take := func(cluster sidecar.BlobCluster, prefixes []string) {
		for _, prefix := range prefixes {
			for rest, body := range bodiesUnder(self.t, cluster, prefix+sidecar.EvsKeyId(repoId)+"/") {
				bodies[prefix+rest] = body
			}
		}
	}
	take(self.rawCluster("meta-1"), append([]string{"drops/"}, evsShredFamilyPrefixes...))
	take(segmentCluster, evsShredSegmentFamilyPrefixes)
	return bodies
}

// A repo with something in every family, each object with a body of its own, one of them past what goes in one PUT, moved
// away under testId("migration"), its removal due.
func (self *evsFixture) movedAway(repoId sidecar.Id, admin sidecar.Id) {
	self.t.Helper()
	self.activeRepo(repoId, admin)
	self.plantRepoObjects(repoId)
	segmentCluster, err := self.host.Blobs.SegmentCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	large := bytes.Repeat([]byte("a segment's ciphertext "), evsHeldPutMaxByteCount/16)
	for key, body := range map[string][]byte{SegmentKey(repoId, [32]byte{2}): large, SegmentKey(repoId, [32]byte{3}): []byte("a small one")} {
		if _, err := segmentCluster.PutIfNoneMatch(self.ctx, key, body, nil); err != nil {
			self.t.Fatal(err)
		}
	}
	cluster := self.rawCluster("meta-1")
	for _, prefix := range evsShredFamilyPrefixes {
		if _, err := cluster.PutIfNoneMatch(self.ctx, prefix+sidecar.EvsKeyId(repoId)+"/own.e", []byte("of "+prefix), nil); err != nil {
			self.t.Fatal(err)
		}
	}
	self.moveOut(repoId, admin, testId("migration"), protocol.EvsStoreMode_EVS_STORE_ISLAND)
	self.clock.Advance(evsShredSettleWait)
}

// A hold on the repo from now, for 90 days: its end.
func (self *evsFixture) placeRepoHold(repoId sidecar.Id) time.Time {
	self.t.Helper()
	expires := self.clock.Now().Add(90 * 24 * time.Hour)
	if err := sidecartest.PlaceHold(self.ctx, self.host.Blobs, &sidecar.HoldRecord{
		NetworkId: sidecar.Id(self.networkId), CaseId: testId("case"), Kind: sidecar.HoldKindPreserve2703f,
		Scope: sidecar.HoldScopeRepos(repoId), PlaceTime: self.clock.Now(), ExpireTime: expires,
	}); err != nil {
		self.t.Fatal(err)
	}
	return expires
}

// The call by which a repo that moved away arrives again.
func (self *evsFixture) placeBack(repoId sidecar.Id, admin sidecar.Id) *httptest.ResponseRecorder {
	return self.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration="+sidecar.EvsKeyId(testId("back up")),
		self.token(admin, repoScope(repoId, "admin")), nil)
}

func requireBodies(t *testing.T, what string, got map[string][]byte, want map[string][]byte) {
	t.Helper()
	for name, body := range want {
		if held, ok := got[name]; !ok || !bytes.Equal(held, body) {
			t.Fatalf("%s: %s has %d bytes, want %d, there %t", what, name, len(held), len(body), ok)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("%s: %d objects, want %d", what, len(got), len(want))
	}
}

// Under a hold the removal of a moved repo copies each object of its history into the hold's folder with its bytes and
// goes to its end: the keys are gone and in no copy, and the repo comes back after the wait of any removal, the hold
// still standing. The folder stays until the hold's end, and then goes, with nothing of the repo that came back.
func TestMoveRemovalUnderAHoldSetsTheHistoryAside(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin, migrationId := testId("repo"), testId("sidecar-a"), testId("migration")
	fixture.movedAway(repoId, admin)
	history := fixture.historyBodies(repoId)
	expires := fixture.placeRepoHold(repoId)
	host := fixture.host.ServiceHost()
	run := func(final bool, want EvsShredOutcome) {
		t.Helper()
		if outcome, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, migrationId, final)); err != nil || outcome != want {
			t.Fatalf("final %t: %v %v, want %v", final, outcome, err, want)
		}
	}
	held := func(when string, want map[string][]byte) {
		t.Helper()
		requireBodies(t, when, heldBodies(t, fixture.host.Blobs, repoId, migrationId), want)
	}
	run(false, EvsShredFirstPassDone)
	held("after the first pass", history)
	if left := fixture.historyBodies(repoId); len(left) != 0 {
		t.Fatalf("%d objects left at their places", len(left))
	}
	fixture.clock.Advance(evsShredStragglerWait)
	run(true, EvsShredFreed)
	held("after the final pass", history)
	// a direct call, so the pass the first one queued still stands beside what this one asked for
	requests := fixture.host.Tasks.AllRequests()
	if last := requests[len(requests)-1]; !bytes.Equal(last.Args, EvsShredArgs(repoId, migrationId, true)) || !last.RunAt.After(fixture.clock.Now()) {
		t.Fatalf("queued for the folder: %v", last)
	}

	requireRefusal(t, fixture.placeBack(repoId, admin), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	fixture.clock.Advance(evsShredSettleWait)
	if recorder := fixture.placeBack(repoId, admin); recorder.Code != http.StatusOK || fixture.repoObject(repoId).GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING {
		t.Fatalf("the return under the hold: %d, repo/ %s", recorder.Code, fixture.repoObject(repoId).GetState())
	}
	fixture.plantRepoObjects(repoId)
	arrived := fixture.historyBodies(repoId)
	run(true, EvsShredStale)
	held("with the repo back", history)

	fixture.clock.AdvanceTo(expires)
	run(true, EvsShredStale)
	held("after the hold", nil)
	requireBodies(t, "the repo that came back", fixture.historyBodies(repoId), arrived)
}

// A hold that comes at any delete of the history, and a removal that dies at any of its deletes under one: each object
// stands at its place or in the hold's folder, with its bytes, and at the end all that the hold found is in the folder.
func TestMoveRemovalUnderAHoldLosesNothingWhereverItStops(t *testing.T) {
	for _, placed := range []bool{true, false} {
		for at := 1; ; at += 1 {
			fixture := newEvsFixture(t)
			repoId, admin, migrationId := testId("repo"), testId("sidecar-a"), testId("migration")
			fixture.movedAway(repoId, admin)
			history := fixture.historyBodies(repoId)
			if placed {
				fixture.placeRepoHold(repoId)
			}
			dying, die := context.WithCancel(fixture.ctx)
			host := fixture.host.ServiceHost()
			blobs := host.Blobs
			deleteCount := 0
			// what a hold that comes at a delete finds, that delete's own object aside, which it may no longer keep
			found := history
			host.Blobs = &deleteHookBlobs{BlobStore: blobs, before: func(key string) {
				if strings.HasPrefix(key, "gkm/") || strings.HasPrefix(key, slotKeyPrefix) {
					return
				}
				deleteCount += 1
				if deleteCount != at {
					return
				}
				if placed {
					die()
					return
				}
				found = fixture.historyBodies(repoId)
				delete(found, heldObjectKey("", repoId, key))
				fixture.placeRepoHold(repoId)
				// past the bound of the read of hold/ the next delete relies on, within this one's own time
				fixture.clock.Advance(6 * time.Second)
			}}
			_, err := RunShred(dying, host, removalDeps(host), EvsShredArgs(repoId, migrationId, false))
			die()
			if (placed && at <= deleteCount) != (err != nil) {
				t.Fatalf("delete %d: %v", at, err)
			}
			if deleteCount < at {
				if at <= len(history) {
					t.Fatalf("%d deletes for %d objects", deleteCount, len(history))
				}
				break
			}
			stands := heldBodies(t, blobs, repoId, migrationId)
			for name, body := range fixture.historyBodies(repoId) {
				stands[name] = body
			}
			for name, body := range found {
				if !bytes.Equal(stands[name], body) {
					t.Fatalf("placed %t, delete %d: %s stands nowhere", placed, at, name)
				}
			}
			host.Blobs = blobs
			for _, final := range []bool{false, true} {
				if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, migrationId, final)); err != nil {
					t.Fatalf("placed %t, delete %d, final %t: %v", placed, at, final, err)
				}
				fixture.clock.Advance(evsShredStragglerWait)
			}
			requireBodies(t, "the folder", heldBodies(t, blobs, repoId, migrationId), found)
			if fixture.repoObject(repoId).GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE {
				t.Fatalf("placed %t, delete %d: the removal did not end", placed, at)
			}
		}
	}
}

// The reconciler's walk finds a folder nobody queued a pass for, as evacuation leaves one, and queues it each day: the
// pass deletes nothing while the hold stands, and the folder at its end. A repo still being shredded is left to its own
// passes, and a key that names no removal stops nothing.
func TestReconcileQueuesTheHoldsFolders(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin, migrationId := testId("repo"), testId("sidecar-a"), testId("migration")
	fixture.movedAway(repoId, admin)
	host := fixture.host.ServiceHost()
	for _, final := range []bool{false, true} {
		if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, migrationId, final)); err != nil {
			t.Fatal(err)
		}
		fixture.clock.Advance(evsShredStragglerWait)
	}
	expires := fixture.placeRepoHold(repoId)
	segmentCluster, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	put := func(key string) {
		t.Helper()
		if err := setAsideBytes(fixture.ctx, fixture.clock, segmentCluster, key, []byte("a record"), nil); err != nil {
			t.Fatal(err)
		}
	}
	reconcile := func(queued int) {
		t.Helper()
		if counts, err := RunReconcile(fixture.ctx, host, nil); err != nil || counts.Failed != 0 || counts.Queued != queued {
			t.Fatalf("reconcile: %+v %v, want %d queued", counts, err, queued)
		}
	}
	reconcile(0)
	put("held/no removal")
	put(heldFolder(repoId, migrationId) + "record/1")
	put(heldFolder(repoId, migrationId) + "record/2")
	reconcile(1)
	run := func(count int) {
		t.Helper()
		if outcome, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, migrationId, true)); err != nil || outcome != EvsShredFreed {
			t.Fatalf("the queued pass: %v %v", outcome, err)
		}
		if held := heldBodies(t, fixture.host.Blobs, repoId, migrationId); len(held) != count {
			t.Fatalf("%d records in the folder, want %d", len(held), count)
		}
	}
	run(2)
	fixture.clock.AdvanceTo(expires)
	run(0)
	reconcile(0)
}

// The longest index key a store may hold still fits, copied into a hold's folder under its second name, in what an object
// store takes. Two bodies for one name both stay.
func TestHeldNamesFitAndKeepEachBody(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId := testId("repo")
	token, err := sidecar.ParseEvsToken(strings.Repeat("a", 26))
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := sidecar.EvsTokenPath{}
	for range sidecar.EvsTokenPathMaxLength {
		tokenPath = append(tokenPath, token)
	}
	folder := heldFolder(repoId, testId("migration"))
	key := IndexEntryKey(repoId, testId("ref"), 1, tokenPath)
	name := heldObjectKey(folder, repoId, key)
	if second := len(name) + len(".0123456789abcdef"); 1024 < second {
		t.Fatalf("%d bytes in a key", second)
	}
	if got, gotRepoId, removalId, ok := parseHeldFolder(name); !ok || got != folder || gotRepoId != repoId || removalId != testId("migration") {
		t.Fatalf("%s reads as %s of %s, %t", name, got, gotRepoId, ok)
	}

	cluster := fixture.rawCluster("meta-1")
	segmentCluster, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]string{"evs-state": "deleted"}
	for _, body := range []string{"first", "second", "second"} {
		if err := cluster.Delete(fixture.ctx, key); err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.PutIfNoneMatch(fixture.ctx, key, []byte(body), &sidecar.BlobPutOptions{Metadata: metadata}); err != nil {
			t.Fatal(err)
		}
		if err := setAsideObject(fixture.ctx, fixture.clock, segmentCluster, folder, repoId, cluster, key); err != nil {
			t.Fatal(err)
		}
	}
	bodies := map[string]bool{}
	for _, body := range heldBodies(t, fixture.host.Blobs, repoId, testId("migration")) {
		bodies[string(body)] = true
	}
	if len(bodies) != 2 || !bodies["first"] || !bodies["second"] {
		t.Fatalf("the folder keeps %v", bodies)
	}
	info, err := segmentCluster.Head(fixture.ctx, name)
	if err != nil || info.Metadata["evs-state"] != "deleted" {
		t.Fatalf("the copy's metadata %v: %v", info, err)
	}
	// an object that is gone leaves nothing to copy
	if err := setAsideObject(fixture.ctx, fixture.clock, segmentCluster, folder, repoId, cluster, "idx/"+sidecar.EvsKeyId(repoId)+"/none"); err != nil {
		t.Fatal(err)
	}
}
