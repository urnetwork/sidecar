package evsservice

// What a seal lease rests on beside the head (push_lease.go's repo and owner rows). A lease is a head write, and it
// holds every other push of its ref back for up to 120 s, so it stands only where the push it is for could commit:
// repo/ active and of a format this instance writes, and an owned ref leased by its owner. The store is read before
// and after each refusal: a refused lease leaves the head as it was, and creates none.

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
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
