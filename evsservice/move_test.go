package evsservice

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A message's bytes.
func mustMarshal(t *testing.T, message proto.Message) []byte {
	t.Helper()
	body, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// The repo cut over and completed under migrationId on the evs fixture, to mode.
func (self *evsFixture) moveOut(repoId sidecar.Id, admin sidecar.Id, migrationId sidecar.Id, mode protocol.EvsStoreMode) {
	self.t.Helper()
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/move"
	token := self.token(admin, repoScope(repoId, "admin"))
	for _, to := range []protocol.EvsRepoState{protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsRepoState_EVS_REPO_MOVED} {
		movedTo := protocol.EvsStoreMode_EVS_STORE_MODE_UNSPECIFIED
		if to == protocol.EvsRepoState_EVS_REPO_MOVED {
			movedTo = mode
		}
		body := mustMarshal(self.t, &protocol.EvsMoveRequest{MigrationId: migrationId.Bytes(), To: to, MovedTo: movedTo})
		if recorder := self.serve(http.MethodPost, path, token, body); recorder.Code != http.StatusOK {
			self.t.Fatalf("%s: %d", to, recorder.Code)
		}
	}
}

// One POST .../move under the admin's token.
func (self *migrateFixture) move(migrationId sidecar.Id, to protocol.EvsRepoState, movedTo protocol.EvsStoreMode) *httptest.ResponseRecorder {
	self.t.Helper()
	return self.call(self.token(self.adminId, "admin"), http.MethodPost, "/move", &protocol.EvsMoveRequest{MigrationId: migrationId.Bytes(), To: to, MovedTo: movedTo})
}

// The cut row on the source: the cut-over answers pushes and the path-epoch block 409 MOVING, which refuses nothing
// and records nothing, while reads are served as before; an abort takes the repo back to active, where the same
// statement then commits; the completion answers every route 409 MOVED naming the destination's mode, a stale
// client's push and the path-epoch block included, and queues the frees. Each transition's retry answers 200.
func TestMoveCutOverMovingThenMovedRefusesAStaleClientsPush(t *testing.T) {
	fixture := newMigrateFixture(t)
	first := fixture.plan()
	fixture.create(first, "a")
	fixture.requireCommitted(fixture.push(first), 1)
	before := fixture.head()

	for i := 0; i < 2; i += 1 {
		if recorder := fixture.move(fixture.migrationId, protocol.EvsRepoState_EVS_REPO_MOVING, 0); recorder.Code != http.StatusOK {
			t.Fatalf("cut-over %d: %d (%s)", i, recorder.Code, refusalOf(t, recorder).GetCode())
		}
	}
	queued := fixture.plan()
	fixture.create(queued, "b")
	queuedBody := fixture.body(queued)
	recorder := fixture.post(fixture.token(fixture.check.signerId), queuedBody)
	requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_MOVING)
	if refusalOf(t, recorder).GetRecorded() || fixture.head().Etag != before.Etag {
		t.Fatal("MOVING recorded a refusal or wrote the head")
	}
	block := &protocol.EvsPathEpochBlockRequest{RefId: fixture.check.refId.Bytes(), Ms: 1000}
	requireRefusal(t, fixture.call(fixture.token(fixture.check.signerId), http.MethodPost, "/path-epoch/block", block), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_MOVING)
	if recorder := fixture.call(fixture.token(fixture.check.signerId), http.MethodGet, "/refs", nil); recorder.Code != http.StatusOK {
		t.Fatalf("a moving repo's read: %d", recorder.Code)
	}
	// another migration's cut of a moving repo is refused
	requireRefusal(t, fixture.move(testId("another migration"), protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsStoreMode_EVS_STORE_ISLAND), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)

	// the abort: the write queue's same statement commits at the source again
	if recorder := fixture.move(fixture.migrationId, protocol.EvsRepoState_EVS_REPO_ACTIVE, 0); recorder.Code != http.StatusOK {
		t.Fatalf("abort: %d", recorder.Code)
	}
	if object := fixture.repoObject(); object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || len(object.GetMigrationId()) != 0 {
		t.Fatalf("aborted to %s under %x", object.GetState(), object.GetMigrationId())
	}
	fixture.requireCommitted(fixture.post(fixture.token(fixture.check.signerId), queuedBody), 2)

	// the completion skips no cut-over
	requireRefusal(t, fixture.move(fixture.migrationId, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsStoreMode_EVS_STORE_NETWORK), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	if recorder := fixture.move(fixture.migrationId, protocol.EvsRepoState_EVS_REPO_MOVING, 0); recorder.Code != http.StatusOK {
		t.Fatalf("cut-over again: %d", recorder.Code)
	}
	for i := 0; i < 2; i += 1 {
		if recorder := fixture.move(fixture.migrationId, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsStoreMode_EVS_STORE_NETWORK); recorder.Code != http.StatusOK {
			t.Fatalf("completion %d: %d", i, recorder.Code)
		}
	}
	// a stale client's push to the moved source, and every other route
	stale := fixture.plan()
	fixture.create(stale, "c")
	for _, recorder := range []*httptest.ResponseRecorder{
		fixture.push(stale),
		fixture.call(fixture.token(fixture.check.signerId), http.MethodPost, "/path-epoch/block", block),
		fixture.call(fixture.token(fixture.check.signerId), http.MethodGet, "/refs", nil),
		fixture.call(fixture.token(fixture.adminId, "admin"), http.MethodGet, "", nil),
		fixture.move(fixture.migrationId, protocol.EvsRepoState_EVS_REPO_ACTIVE, 0),
	} {
		requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
		if reply := refusalOf(t, recorder); reply.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_NETWORK || reply.GetRecorded() {
			t.Fatalf("MOVED names %s, recorded %v", reply.GetMovedTo(), reply.GetRecorded())
		}
	}
	if fixture.head().Version() != 2 {
		t.Fatalf("head at %d", fixture.head().Version())
	}
	frees := 0
	for _, request := range fixture.host.Tasks.Pending() {
		if repoId, migrationId, final, err := ParseEvsShredArgs(request.Args); err == nil && request.Name == EvsShredTaskName &&
			repoId == fixture.check.repoId && migrationId == fixture.migrationId && !final {
			frees += 1
		}
	}
	if frees != 1 {
		t.Fatalf("%d frees queued, want 1", frees)
	}
}

// A cut's body held to its row: a migration id, a target of moving, moved or active, and moved_to named for moved
// alone, each else 400.
func TestMoveRefusesABodyOutOfItsRow(t *testing.T) {
	fixture := newMigrateFixture(t)
	for _, body := range []*protocol.EvsMoveRequest{
		{To: protocol.EvsRepoState_EVS_REPO_MOVING},
		{MigrationId: fixture.migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_DELETED},
		{MigrationId: fixture.migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVED},
		{MigrationId: fixture.migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVING, MovedTo: protocol.EvsStoreMode_EVS_STORE_HOSTED},
	} {
		requireRefusal(t, fixture.call(fixture.token(fixture.adminId, "admin"), http.MethodPost, "/move", body), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	if object := fixture.repoObject(); object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("repo/ %s", object.GetState())
	}
	// a writer's token holds no cut
	requireRefusal(t, fixture.call(fixture.token(fixture.check.signerId), http.MethodPost, "/move",
		&protocol.EvsMoveRequest{MigrationId: fixture.migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVING}), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
}

func TestMoveProtectsASecondCutOfTheSameMigrationFromAStaleRelease(t *testing.T) {
	fixture := newMigrateFixture(t)
	token := fixture.token(fixture.adminId, "admin")
	path := "/move/migration"
	request := func(to protocol.EvsRepoState, mode protocol.EvsStoreMode) *protocol.EvsMoveRequest {
		return &protocol.EvsMoveRequest{MigrationId: fixture.migrationId.Bytes(), To: to, MovedTo: mode}
	}
	key := func(cut sidecar.Id) string { return path + "?cut=" + sidecar.EvsKeyId(cut) }
	start := func() sidecar.Id {
		t.Helper()
		reply := fixture.call(token, http.MethodPost, path, request(protocol.EvsRepoState_EVS_REPO_MOVING, 0))
		repo := &protocol.EvsRepoObject{}
		if reply.Code != http.StatusOK || proto.Unmarshal(reply.Body.Bytes(), repo) != nil {
			t.Fatalf("protected source cut: %d", reply.Code)
		}
		cut, err := sidecar.IdFromBytes(repo.GetMigrationSourceCut())
		if err != nil || cut == (sidecar.Id{}) {
			t.Fatalf("holder did not assign a cut identity: %v %v", cut, err)
		}
		return cut
	}
	first := start()
	if retry := start(); retry != first {
		t.Fatal("retry changed the standing cut")
	}
	finish := request(protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsStoreMode_EVS_STORE_ISLAND)
	requireRefusal(t, fixture.call(token, http.MethodPost, "/move", finish), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	if reply := fixture.call(token, http.MethodPost, key(first), request(protocol.EvsRepoState_EVS_REPO_ACTIVE, 0)); reply.Code != http.StatusOK {
		t.Fatalf("abort the first cut: %d", reply.Code)
	}
	second := start()
	if second == first {
		t.Fatal("a second cut reused the old identity")
	}
	requireRefusal(t, fixture.call(token, http.MethodPost, key(first), finish), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	if current := fixture.repoObject(); current.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING ||
		!bytes.Equal(current.GetMigrationSourceCut(), second.Bytes()) {
		t.Fatalf("a stale release changed the second cut: %v", current)
	}
	for range 2 {
		reply := fixture.call(token, http.MethodPost, key(second), finish)
		record := &protocol.EvsRepoObject{}
		if reply.Code != http.StatusOK || proto.Unmarshal(reply.Body.Bytes(), record) != nil ||
			record.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED || !bytes.Equal(record.GetMigrationSourceCut(), second.Bytes()) {
			t.Fatalf("completion did not acknowledge the second cut: %d %v", reply.Code, record)
		}
	}
}

// The moved tombstone freed by the shred's phases 1 to 6 under the migration's id, keys first, never phase 7: repo/
// stays moved naming its mode, place/ kept. A hold stops the frees at step 4 as it stops a shred, the keys gone and
// the ciphertext kept.
func TestMoveFreesTheMovedSourceByTheShredsPhases(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	fixture.plantRepoObjects(repoId)
	migrationId := testId("migration")
	fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
	probe := &shredProbe{}
	host := fixture.host.ServiceHost()
	args := EvsShredArgs(repoId, migrationId, false)
	outcome, err := RunShred(fixture.ctx, host, probe.deps(nil), args)
	if err != nil || outcome != EvsShredWaiting {
		t.Fatalf("before 20 s: %v %v", outcome, err)
	}
	fixture.clock.Advance(evsShredSettleWait)
	if outcome, err = RunShred(fixture.ctx, host, probe.deps(nil), args); err != nil || outcome != EvsShredFirstPassDone {
		t.Fatalf("first pass: %v %v", outcome, err)
	}
	if families := fixture.repoFamilies(repoId); len(families) != 0 || !slices.Equal(probe.groupCalls, []bool{false}) {
		t.Fatalf("after the first pass: %v, gkm %v", families, probe.groupCalls)
	}
	fixture.clock.Advance(evsShredStragglerWait)
	if outcome, err = RunShred(fixture.ctx, host, probe.deps(nil), EvsShredArgs(repoId, migrationId, true)); err != nil || outcome != EvsShredFreed {
		t.Fatalf("final pass: %v %v", outcome, err)
	}
	object := fixture.repoObject(repoId)
	if object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED || object.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_ISLAND {
		t.Fatalf("repo/ %s to %s after the frees", object.GetState(), object.GetMovedTo())
	}
	// a job under another id deletes nothing
	if outcome, _ := RunShred(fixture.ctx, host, probe.deps(nil), EvsShredArgs(repoId, testId("another"), false)); outcome != EvsShredStale {
		t.Fatalf("another id's job: %v", outcome)
	}
}

// A hold stops a moved source's frees at step 4 as it stops a shred: its keys gone, its ciphertext kept, queued again
// at the hold's end, when the frees run on.
func TestMoveFreesStopUnderAHold(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	fixture.plantRepoObjects(repoId)
	expires := fixture.clock.Now().Add(12 * time.Hour)
	if err := sidecartest.PlaceHold(fixture.ctx, fixture.host.Blobs, &sidecar.HoldRecord{
		NetworkId: sidecar.Id(fixture.networkId), CaseId: testId("case"), Kind: sidecar.HoldKindPreserve2703f,
		Scope: sidecar.HoldScopeRepos(repoId), PlaceTime: fixture.clock.Now().Add(-time.Hour), ExpireTime: expires,
	}); err != nil {
		t.Fatal(err)
	}
	migrationId := testId("migration")
	fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_HOSTED)
	fixture.clock.Advance(evsShredSettleWait)
	probe := &shredProbe{}
	host := fixture.host.ServiceHost()
	args := EvsShredArgs(repoId, migrationId, false)
	if outcome, err := RunShred(fixture.ctx, host, probe.deps(nil), args); err != nil || outcome != EvsShredHeld {
		t.Fatalf("held: %v %v", outcome, err)
	}
	families := fixture.repoFamilies(repoId)
	if slices.Contains(families, "slot") || !slices.Contains(families, "idx") || !slices.Contains(families, "seg") {
		t.Fatalf("under the hold: %v", families)
	}
	fixture.clock.AdvanceTo(expires)
	if outcome, err := RunShred(fixture.ctx, host, probe.deps(nil), args); err != nil || outcome != EvsShredFirstPassDone || len(fixture.repoFamilies(repoId)) != 0 {
		t.Fatalf("after the hold: %v %v %v", outcome, err, fixture.repoFamilies(repoId))
	}
	if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("repo/ %s", object.GetState())
	}
}

// A task queue that refuses its first refuseCount requests.
type refusingTasks struct {
	sidecar.Tasks
	refuseCount int
}

func (self *refusingTasks) Schedule(ctx context.Context, request *sidecar.TaskRequest) error {
	if 0 < self.refuseCount {
		self.refuseCount -= 1
		return errors.New("the queue does not answer")
	}
	return self.Tasks.Schedule(ctx, request)
}

// A completion whose frees the queue did not take answers 200 and is never asked again: the reconciler's walk queues
// them, after a kill between the two passes too, until nothing of the repo is left, and then queues nothing more.
func TestMoveFreesTheQueueDidNotTakeAreQueuedByTheReconciler(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	fixture.plantRepoObjects(repoId)
	migrationId := testId("migration")
	queue := fixture.engine.host.Tasks
	fixture.engine.host.Tasks = &refusingTasks{Tasks: queue, refuseCount: 1}
	fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
	fixture.engine.host.Tasks = queue
	if requests := fixture.shredRequests(repoId); len(requests) != 0 {
		t.Fatalf("the refused queue holds %v", requests)
	}

	host := fixture.host.ServiceHost()
	probe := &shredProbe{}
	deps := probe.deps(nil)
	recordGroup := deps.ShredGroup
	deps.ShredGroup = func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error {
		if final {
			// gkm's forms go in the final pass alone
			if err := fixture.rawCluster("meta-1").Delete(ctx, gkmservice.GkmFormKey(repoId, 1)); err != nil {
				return err
			}
		}
		return recordGroup(ctx, cluster, repoId, final)
	}
	reconcile := func(queued int) {
		t.Helper()
		if counts, err := RunReconcile(fixture.ctx, host, nil); err != nil || counts.Failed != 0 || counts.Queued != queued {
			t.Fatalf("reconcile: %+v %v, want %d queued", counts, err, queued)
		}
	}
	shred := func(final bool, want EvsShredOutcome) {
		t.Helper()
		if outcome, err := RunShred(fixture.ctx, host, deps, EvsShredArgs(repoId, migrationId, final)); err != nil || outcome != want {
			t.Fatalf("final %t: %v %v, want %v", final, outcome, err, want)
		}
	}
	reconcile(1)
	requests := fixture.shredRequests(repoId)
	if len(requests) != 1 || !bytes.Equal(requests[0].Args, EvsShredArgs(repoId, migrationId, false)) {
		t.Fatalf("the walk queued %v", requests)
	}
	fixture.clock.Advance(evsShredSettleWait)
	shred(false, EvsShredFirstPassDone)
	// only gkm's form is left, which a final pass lost here would leave for good
	if families := fixture.repoFamilies(repoId); len(families) != 0 {
		t.Fatalf("after the first pass: %v", families)
	}
	reconcile(1)
	fixture.clock.Advance(evsShredStragglerWait)
	shred(true, EvsShredFreed)
	reconcile(0)
	if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("repo/ %s", object.GetState())
	}
}

// Each family the frees delete keeps a moved repo queued by itself, so a family added to the deletes alone shows here.
func TestMoveFreesAreQueuedWhileAnyFamilyIsLeft(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId := testId("repo")
	cluster := fixture.rawCluster("meta-1")
	segmentCluster, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	left := func() bool {
		t.Helper()
		left, err := EvsMovedRepoLeft(fixture.ctx, fixture.host.Blobs, cluster, repoId)
		if err != nil {
			t.Fatal(err)
		}
		return left
	}
	if left() {
		t.Fatal("an empty repo has something left")
	}
	fixture.plantRepoObjects(testId("another repo"))
	if left() {
		t.Fatal("another repo's objects count")
	}
	fixture.plantRepoObjects(repoId)
	for _, cluster := range []sidecar.BlobCluster{cluster, segmentCluster} {
		for key := range fixture.host.Blobs.Dump() {
			clusterId, objectKey, _ := strings.Cut(key, "/")
			if clusterId == cluster.ClusterId() && strings.Contains(objectKey, sidecar.EvsKeyId(repoId)) {
				if err := cluster.Delete(fixture.ctx, objectKey); err != nil {
					t.Fatal(err)
				}
				if left() == (len(fixture.repoFamilies(repoId)) == 0) {
					t.Fatalf("after %s: left %t with %v", objectKey, left(), fixture.repoFamilies(repoId))
				}
			}
		}
	}
	if left() {
		t.Fatal("something is left after the last delete")
	}
}
