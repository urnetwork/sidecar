package evsservice

// What a seal lease rests on beside the head (push_lease.go's repo and owner rows). A lease is a head write, and it
// holds every other push of its ref back for up to 120 s, so it stands only where the push it is for could commit:
// repo/ active and of a format this instance writes, and an owned ref leased by its owner. The store is read before
// and after each refusal: a refused lease leaves the head as it was, and creates none.

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One POST .../push/<pushId>/lease of a minute on the fixture's ref through engine's handler.
func (self *pushFixture) leaseOn(engine *EvsEngine, token string, pushId sidecar.Id, baseVersion uint64) *httptest.ResponseRecorder {
	self.t.Helper()
	body, err := proto.Marshal(&protocol.EvsLeaseRequest{
		RefId: self.check.refId.Bytes(), BaseVersion: baseVersion, Ms: uint32(time.Minute.Milliseconds()),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return self.requestOn(engine, http.MethodPost, "/push/"+sidecar.EvsKeyId(pushId)+"/lease", token, body)
}

// A repo that takes no push takes no lease either, on a ref with a head and on one with none: the refusal is the one
// 5c gives the push, and the head is as it was, so nothing is written under a shred or beside a move. The lease of a
// push that committed before still answers 200, as the push's own retry does, and writes nothing.
func TestLeaseOnARepoThatTakesNoPushWritesNothing(t *testing.T) {
	cases := []struct {
		state protocol.EvsRepoState
		code  protocol.EvsRefusalCode
	}{
		{state: protocol.EvsRepoState_EVS_REPO_KEYING, code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING},
		{state: protocol.EvsRepoState_EVS_REPO_DELETED, code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED},
		{state: protocol.EvsRepoState_EVS_REPO_SHREDDING, code: protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING},
		{state: protocol.EvsRepoState_EVS_REPO_SHREDDED, code: protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING},
		{state: protocol.EvsRepoState_EVS_REPO_ARRIVING, code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING},
		{state: protocol.EvsRepoState_EVS_REPO_MOVING, code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING},
		{state: protocol.EvsRepoState_EVS_REPO_MOVED, code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED},
	}
	for _, c := range cases {
		fixture := newPushFixture(t, nil)
		token := fixture.token(fixture.check.signerId)

		fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, c.state)
		recorder := fixture.lease(token, testId("lease before a head"), 0, time.Minute)
		if reply := refusalOf(t, recorder); recorder.Code != http.StatusConflict || reply.GetCode() != c.code {
			t.Errorf("%s with no head: %d %s, want 409 %s", c.state, recorder.Code, reply.GetCode(), c.code)
		}
		if head := fixture.head(); !head.Absent() {
			t.Errorf("%s: the lease created a head at fence %d", c.state, head.Head.GetFence())
		}

		fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_ACTIVE)
		first := fixture.plan()
		first.RefMode = protocol.EvsRefMode_EVS_REF_GIT
		fixture.create(first, "first")
		fixture.requireCommitted(fixture.push(first), 1)
		fixture.awaitStepEights()
		etag := fixture.head().Etag

		fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, c.state)
		recorder = fixture.lease(token, testId("lease on a head"), 1, time.Minute)
		reply := refusalOf(t, recorder)
		if recorder.Code != http.StatusConflict || reply.GetCode() != c.code || reply.GetRecorded() {
			t.Errorf("%s: %d %s, recorded %t, want 409 %s", c.state, recorder.Code, reply.GetCode(), reply.GetRecorded(), c.code)
		}
		if recorder := fixture.lease(token, first.PushId, 1, time.Minute); recorder.Code != http.StatusOK {
			t.Errorf("%s: the lease of a push that committed: %d %s", c.state, recorder.Code, refusalOf(t, recorder).GetCode())
		}
		if fixture.head().Etag != etag {
			t.Errorf("%s: a lease wrote the head", c.state)
		}
	}
}

// A lease asked again after its answer was lost, for a push that has committed since: where Redis still holds the head
// from before that commit, repo/'s refusal waits for the cluster's head, which holds the push. Another push's lease is
// refused as before.
func TestLeaseOfACommittedPushBehindAStaleHeadAnswersOk(t *testing.T) {
	fixture := newPushFixture(t, nil)
	push := func(label string, version uint64) *sidecar.EvsPushPlan {
		plan := fixture.plan()
		plan.RefMode = protocol.EvsRefMode_EVS_REF_GIT
		fixture.create(plan, label)
		fixture.requireCommitted(fixture.push(plan), version)
		fixture.awaitStepEights()
		return plan
	}
	push("first", 1)
	stale := fixture.head()
	second := push("second", 2)
	// the second commit's head never reached Redis, as when its process ended before step 8
	if err := fixture.host.Redis.Delete(fixture.ctx, []string{HeadCacheKey(fixture.check.repoId)}); err != nil {
		t.Fatal(err)
	}
	fixture.engine.heads.CacheCommit(fixture.ctx, fixture.check.repoId, fixture.check.refId, stale, 1)
	if cached, ok := fixture.engine.heads.Cache().Read(fixture.ctx, fixture.check.repoId, fixture.check.refId, 1); !ok || cached.Version() != 1 {
		t.Fatal("Redis holds no head from before the second commit")
	}
	fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_DELETED)

	token := fixture.token(fixture.check.signerId)
	if recorder := fixture.lease(token, second.PushId, 1, time.Minute); recorder.Code != http.StatusOK {
		t.Errorf("the lease of a push that committed: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	requireRefusal(t, fixture.lease(token, testId("another push's lease"), 1, time.Minute), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED)
}

// Each process keeps repo/ in its own cache, so a lease right after the creator's activation on another process reads
// repo/ again before it refuses, as a push does: it lands, and the clock has not moved.
func TestLeaseRightAfterActivationOnAnotherProcessLands(t *testing.T) {
	fixture := newPushFixture(t, nil)
	fixture.putRepo(protocol.RepoKind_REPO_KIND_GENERAL, protocol.EvsRepoState_EVS_REPO_KEYING)
	other := fixture.otherEngineWith(func(settings *EvsSettings) { settings.RepoKeyingCacheTtl = settings.RepoCacheTtl })
	token := fixture.token(fixture.check.signerId)
	early := fixture.leaseOn(other, token, testId("early lease"), 0)
	requireRefusal(t, early, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	if refusalOf(t, early).GetRecorded() {
		t.Error("a keying repo's lease was refused for good")
	}
	fixture.activateOn(fixture.engine)
	if state, code := fixture.repoStateOn(other); state != protocol.EvsRepoState_EVS_REPO_KEYING {
		t.Fatalf("the other process holds %s %s, want the keying repo/ it read", state, code)
	}
	if recorder := fixture.leaseOn(other, token, testId("early lease"), 0); recorder.Code != http.StatusOK {
		t.Fatalf("the lease right after the activation: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
}

// The same window where a repo has just arrived from another store: its mover opened it on one process, and another still
// holds the arriving repo/ it read a moment before. A person's save there lands, and so does a lease. While the repo really is
// arriving both are refused as before, after one more read of repo/, and the reads answer from what the process holds.
func TestASaveRightAfterAnArrivalOpenedOnAnotherProcessLands(t *testing.T) {
	for _, state := range []protocol.EvsRepoState{protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING} {
		fixture := newPushFixture(t, nil)
		object := fixture.repoObjectNow()
		object.State, object.MigrationId = state, testId("the move").Bytes()
		fixture.putRepoObjectNow(object)
		other := fixture.otherEngine()
		start, token := fixture.clock.Now(), fixture.token(fixture.check.signerId)
		if _, code := fixture.repoStateOn(other); code != protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING {
			t.Fatalf("%s: a reader's read on the other process: %s", state, code)
		}
		plan := fixture.plan()
		fixture.create(plan, "a")
		body := fixture.body(plan)
		save := func() *httptest.ResponseRecorder { return fixture.postOn(other, token, body) }
		lease := func() *httptest.ResponseRecorder { return fixture.leaseOn(other, token, testId("a lease"), 0) }

		for name, send := range map[string]func() *httptest.ResponseRecorder{"save": save, "lease": lease} {
			requests := fixture.host.Blobs.WatchRequests("meta-1")
			refused := send()
			readCount := 0
			for _, request := range requests() {
				if request == sidecartest.FaultOpGet+" "+RepoKey(fixture.check.repoId) {
					readCount += 1
				}
			}
			requireRefusal(t, refused, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
			if refusalOf(t, refused).GetRecorded() || readCount != 1 {
				t.Errorf("%s: a %s while the repo arrives was refused for good: %t, after %d reads of repo/", state, name, refusalOf(t, refused).GetRecorded(), readCount)
			}
		}

		// the mover's activation, on the fixture's process
		object.State, object.MigrationId = protocol.EvsRepoState_EVS_REPO_ACTIVE, nil
		fixture.putRepoObjectNow(object)
		if _, code := fixture.repoStateOn(other); code != protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING {
			t.Fatalf("%s: the other process no longer holds what it read: %s", state, code)
		}
		if state == protocol.EvsRepoState_EVS_REPO_ARRIVING {
			fixture.requireCommitted(save(), 1)
		} else if leased := lease(); leased.Code != http.StatusOK {
			t.Errorf("%s: the lease right after the repo opened: %d %s", state, leased.Code, refusalOf(t, leased).GetCode())
		}
		if !fixture.clock.Now().Equal(start) {
			t.Error("the clock moved")
		}
	}
}

// A save's segments go before its push, and the parts of a path map before their epoch: right after an arrival was opened,
// or a deletion restored, on one process, another that still holds what it read of repo/ takes them too. While the repo
// really is so, they are refused after one more read of repo/.
func TestWhatGoesBeforeASaveLandsRightAfterAnArrivalOpenedOnAnotherProcess(t *testing.T) {
	for _, state := range []protocol.EvsRepoState{protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_DELETED} {
		fixture := newPushFixture(t, nil)
		fixture.auth.setRepo(fixture.check.repoId, &EvsRepoFacts{Kind: protocol.RepoKind_REPO_KIND_GENERAL, NetworkId: fixture.check.networkId})
		plan := fixture.plan()
		fixture.create(plan, "a")
		fixture.requireCommitted(fixture.push(plan), 1)
		fixture.awaitStepEights()
		token := fixture.token(fixture.check.signerId)
		segment := testSegment(fixture.check.repoId, 4096, 73)
		segmentId := sha256.Sum256(segment)
		part, mapSha256 := fixture.mapPart()
		partBody := mustMarshal(t, &protocol.EvsPathMapRequest{PathMapSha256: mapSha256, Part: part})
		sends := map[string]func(other *EvsEngine) *httptest.ResponseRecorder{
			"segment": func(other *EvsEngine) *httptest.ResponseRecorder {
				path := "/segments/" + hex.EncodeToString(segmentId[:]) + "?push=" + sidecar.EvsKeyId(testId("the save"))
				return fixture.requestOn(other, http.MethodPut, path, token, segment)
			},
			"map part": func(other *EvsEngine) *httptest.ResponseRecorder {
				return fixture.requestOn(other, http.MethodPost, "/path-epoch", token, partBody)
			},
		}
		active, closed := fixture.repoObjectNow(), fixture.repoObjectNow()
		closed.State = state
		code := protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING
		if state == protocol.EvsRepoState_EVS_REPO_ARRIVING {
			closed.MigrationId = testId("the move").Bytes()
		} else {
			code = protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED
			closed.DeletionId, closed.StateSigner, closed.StateMs = testId("deletion").Bytes(), fixture.check.signerId.Bytes(), fixture.clock.Now().UnixMilli()
		}
		for name, send := range sends {
			fixture.putRepoObjectNow(closed)
			// each on a process of its own, since the first one's read of repo/ is the next one's too
			other := fixture.otherEngine()
			if _, read := fixture.repoStateOn(other); read != code {
				t.Fatalf("%s: a reader's read on the other process: %s", state, read)
			}
			requests := fixture.host.Blobs.WatchRequests("meta-1")
			requireRefusal(t, send(other), http.StatusConflict, code)
			readCount := 0
			for _, request := range requests() {
				if request == sidecartest.FaultOpGet+" "+RepoKey(fixture.check.repoId) {
					readCount += 1
				}
			}
			if readCount != 1 {
				t.Errorf("%s: a %s was refused after %d reads of repo/", state, name, readCount)
			}

			fixture.putRepoObjectNow(active)
			if _, read := fixture.repoStateOn(other); read != code {
				t.Fatalf("%s: the other process no longer holds what it read: %s", state, read)
			}
			if sent := send(other); sent.Code != http.StatusOK {
				t.Errorf("%s: a %s right after the repo opened: %d %s", state, name, sent.Code, refusalOf(t, sent).GetCode())
			}
		}
	}
}

// repo/ as the store has it.
func (self *pushFixture) repoObjectNow() *protocol.EvsRepoObject {
	self.t.Helper()
	read, err := self.engine.repos.ReadFresh(self.ctx, self.cluster, self.check.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	return cloneEvsRepoObject(read.Object)
}

// Writes object as repo/, as a transition on the fixture's process does, which then forgets what it read.
func (self *pushFixture) putRepoObjectNow(object *protocol.EvsRepoObject) {
	self.t.Helper()
	objectBytes, err := sidecar.MarshalEvsRepoObject(object)
	if err != nil {
		self.t.Fatal(err)
	}
	info, err := self.cluster.Head(self.ctx, RepoKey(self.check.repoId))
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := self.cluster.PutIfMatch(self.ctx, RepoKey(self.check.repoId), info.Etag, objectBytes, nil); err != nil {
		self.t.Fatal(err)
	}
	self.engine.repos.Forget(self.check.repoId)
}

// An owned ref takes its owner's pushes alone (5c), and so its owner's leases: another sidecar with rw on the repo is
// refused 409 REF_MODE and writes nothing, so the owner's next push commits at once, and the owner leases as before.
func TestLeaseOnAnOwnedRefIsItsOwnersAlone(t *testing.T) {
	fixture := newPushFixture(t, nil)
	ownedPlan := func(label string) *sidecar.EvsPushPlan {
		plan := fixture.plan()
		plan.RefKind = protocol.EvsRefKind_EVS_REF_OWNED
		plan.RefMode = protocol.EvsRefMode_EVS_REF_GIT
		plan.OwnerSidecarId = &fixture.check.signerId
		fixture.create(plan, label)
		return plan
	}
	fixture.requireCommitted(fixture.push(ownedPlan("first")), 1)
	fixture.awaitStepEights()
	etag := fixture.head().Etag

	other := fixture.lease(fixture.token(fixture.check.otherId), testId("another sidecar's lease"), 1, 2*time.Minute)
	requireRefusal(t, other, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE)
	if fixture.head().Etag != etag {
		t.Fatal("another sidecar's lease wrote the owner's head")
	}
	fixture.requireCommitted(fixture.push(ownedPlan("second")), 2)
	fixture.awaitStepEights()
	if recorder := fixture.lease(fixture.token(fixture.check.signerId), testId("the owner's lease"), 2, time.Minute); recorder.Code != http.StatusOK {
		t.Fatalf("the owner's lease: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
}
