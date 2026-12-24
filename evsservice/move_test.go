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
	for _, prefix := range evsShredFamilyPrefixes {
		// the families plantRepoObjects leaves out as well
		if _, err := cluster.PutIfNoneMatch(fixture.ctx, prefix+sidecar.EvsKeyId(repoId)+"/left.e", []byte("ciphertext"), nil); err != nil {
			t.Fatal(err)
		}
	}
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

// A store that runs before ahead of each delete.
type deleteHookBlobs struct {
	sidecar.BlobStore
	before func(key string)
}

func (self *deleteHookBlobs) hooked(cluster sidecar.BlobCluster, err error) (sidecar.BlobCluster, error) {
	if err != nil {
		return nil, err
	}
	return &deleteHookCluster{BlobCluster: cluster, before: self.before}, nil
}

func (self *deleteHookBlobs) Cluster(clusterId string) (sidecar.BlobCluster, error) {
	return self.hooked(self.BlobStore.Cluster(clusterId))
}

func (self *deleteHookBlobs) FirstCluster() (sidecar.BlobCluster, error) {
	return self.hooked(self.BlobStore.FirstCluster())
}

func (self *deleteHookBlobs) SegmentCluster() (sidecar.BlobCluster, error) {
	return self.hooked(self.BlobStore.SegmentCluster())
}

type deleteHookCluster struct {
	sidecar.BlobCluster
	before func(key string)
}

func (self *deleteHookCluster) Delete(ctx context.Context, key string) error {
	self.before(key)
	return self.BlobCluster.Delete(ctx, key)
}

// A removal's deps with gkm's part as gkm does it, on the context evs calls it with: the group's objects, and the forms
// in the final pass alone.
func removalDeps(host *sidecar.ServiceHost) *EvsShredDeps {
	deps := (&shredProbe{}).deps(nil)
	deps.ShredGroup = func(ctx context.Context, cluster sidecar.BlobCluster, repoId sidecar.Id, final bool) error {
		keys := []string{sidecar.GkmGenerationPath(testId("group "+string(repoId[:4])), 1)}
		if final {
			keys = append(keys, gkmservice.GkmFormKey(repoId, 1))
		}
		for _, key := range keys {
			deleteCtx, err := sidecar.EvsRemovalDeleteContext(ctx)
			if err != nil {
				return err
			}
			if err := cluster.Delete(host.Budget.IssueP0(deleteCtx, cluster.ClusterId(), sidecar.WriteP0KindShred, 1), key); err != nil {
				return err
			}
		}
		return nil
	}
	return deps
}

// A person moves the repo back up at each delete of its keys in turn, gkm's among them. The one delete already sent
// lands, or comes too late and is refused; none follows it; the arrival is told to wait until none can land; and what
// stands when it takes the repo stands from then on. At the first delete of the history the return is told to wait, and
// the removal goes to its end.
func TestMoveFreesStopAtTheDeleteTheRepoComesBackAt(t *testing.T) {
	for _, late := range []bool{false, true} {
		at := 1
		for moveBackAtDelete(t, at, late) {
			at += 1
		}
		// the slot's and the group's
		if at != 3 {
			t.Fatalf("the repo came back at %d deletes", at-1)
		}
	}
}

// false where the removal ended without letting the repo back at its delete number at.
func moveBackAtDelete(t *testing.T, at int, late bool) bool {
	t.Helper()
	fixture := newEvsFixture(t)
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	fixture.plantRepoObjects(repoId)
	migrationId := testId("migration")
	fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
	fixture.clock.Advance(evsShredSettleWait)
	place := func() *httptest.ResponseRecorder {
		return fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration="+sidecar.EvsKeyId(testId("back up")),
			fixture.token(admin, repoScope(repoId, "admin")), nil)
	}

	deleteCount := 0
	var atDelete map[string][]byte
	host := fixture.host.ServiceHost()
	host.Blobs = &deleteHookBlobs{BlobStore: host.Blobs, before: func(key string) {
		deleteCount += 1
		if deleteCount != at {
			return
		}
		recorder := place()
		requireRefusal(t, recorder, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
		wait := time.Duration(refusalOf(t, recorder).GetRetryAfterMs()) * time.Millisecond
		if fixture.repoObject(repoId).GetState() == protocol.EvsRepoState_EVS_REPO_MOVED {
			if wait != evsReturnRetryAfter {
				t.Fatalf("delete %d: the return waits %s for the removal", at, wait)
			}
			return
		}
		if wait != evsShredSettleWait {
			t.Fatalf("delete %d: the arrival waits %s", at, wait)
		}
		if late {
			fixture.clock.Advance(evsShredSettleWait)
		}
		atDelete = fixture.host.Blobs.Dump()
	}}
	deps := removalDeps(host)
	run := func(final bool) EvsShredOutcome {
		t.Helper()
		running := atDelete == nil
		outcome, err := RunShred(fixture.ctx, host, deps, EvsShredArgs(repoId, migrationId, final))
		// the store refuses the late delete, and the job ends with that error
		if refused := late && running && atDelete != nil; (err != nil) != refused {
			t.Fatalf("delete %d, final %t: %v %v", at, final, outcome, err)
		}
		return outcome
	}
	run(false)
	if atDelete == nil {
		fixture.clock.Advance(evsShredStragglerWait)
		if outcome := run(true); atDelete == nil {
			if outcome != EvsShredFreed {
				t.Fatalf("a removal nobody stopped: %v", outcome)
			}
			return false
		}
	}
	if deleteCount != at {
		t.Fatalf("%d deletes after the repo came back at number %d", deleteCount-at, at)
	}
	stands := fixture.host.Blobs.Dump()
	if late && len(stands) != len(atDelete) {
		t.Fatalf("delete %d came past its time and took something", at)
	}

	if !late {
		fixture.clock.Advance(evsShredSettleWait)
	}
	if recorder := place(); recorder.Code != http.StatusOK {
		t.Fatalf("delete %d: the arrival after its wait: %d (%s)", at, recorder.Code, refusalOf(t, recorder).GetCode())
	}
	for _, final := range []bool{false, true} {
		if outcome := run(final); outcome != EvsShredStale {
			t.Fatalf("delete %d: a removal after the repo came back: %v", at, outcome)
		}
	}
	after := fixture.host.Blobs.Dump()
	for key := range stands {
		if _, ok := after[key]; !ok {
			t.Fatalf("delete %d: %s went after the arrival took the repo", at, key)
		}
	}
	if deleteCount != at || fixture.repoObject(repoId).GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING {
		t.Fatalf("delete %d: %d deletes, repo/ %s", at, deleteCount, fixture.repoObject(repoId).GetState())
	}
	return true
}

// A removal that dies at any of its deletes: a repo that comes back finds all of its history, or waits until a later run
// has deleted all of it and finds nothing. Never a part, on which the copy would go on where the head stands and the
// index or a log page is gone.
func TestMoveBackUpFindsAllOfTheHistoryOrNone(t *testing.T) {
	for at := 1; ; at += 1 {
		fixture := newEvsFixture(t)
		repoId, admin := testId("repo"), testId("sidecar-a")
		fixture.activeRepo(repoId, admin)
		fixture.plantRepoObjects(repoId)
		history := fixture.repoFamilies(repoId)
		history = slices.DeleteFunc(history, func(family string) bool { return family == "slot" })
		migrationId := testId("migration")
		fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
		fixture.clock.Advance(evsShredSettleWait)
		place := func() *httptest.ResponseRecorder {
			return fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration="+sidecar.EvsKeyId(testId("back up")),
				fixture.token(admin, repoScope(repoId, "admin")), nil)
		}
		// back after the wait the call that turned the tombstone arriving names
		arrive := func() {
			t.Helper()
			requireRefusal(t, place(), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
			fixture.clock.Advance(evsShredSettleWait)
			if recorder := place(); recorder.Code != http.StatusOK || fixture.repoObject(repoId).GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING {
				t.Fatalf("delete %d: the return: %d, repo/ %s", at, recorder.Code, fixture.repoObject(repoId).GetState())
			}
		}

		deleteCount := 0
		dying, die := context.WithCancel(fixture.ctx)
		host := fixture.host.ServiceHost()
		blobs := host.Blobs
		host.Blobs = &deleteHookBlobs{BlobStore: blobs, before: func(key string) {
			deleteCount += 1
			if deleteCount == at {
				die()
			}
		}}
		_, err := RunShred(dying, host, removalDeps(host), EvsShredArgs(repoId, migrationId, false))
		if err == nil {
			fixture.clock.Advance(evsShredStragglerWait)
			_, err = RunShred(dying, host, removalDeps(host), EvsShredArgs(repoId, migrationId, true))
		}
		died := dying.Err() != nil
		die()
		if died != (err != nil) {
			t.Fatalf("delete %d: %v", at, err)
		}
		if !died {
			// 13 objects and gkm's two, and the final pass's own
			if at < 14 {
				t.Fatalf("a whole removal made %d deletes", at-1)
			}
			return
		}

		if fixture.repoObject(repoId).GetMovedFrees() == protocol.EvsMovedFrees_EVS_MOVED_FREES_UNSPECIFIED {
			arrive()
			if families := slices.DeleteFunc(fixture.repoFamilies(repoId), func(family string) bool { return family == "slot" }); !slices.Equal(families, history) {
				t.Fatalf("delete %d: the repo came back to %v of %v", at, families, history)
			}
			continue
		}
		for range 2 {
			recorder := place()
			requireRefusal(t, recorder, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
			if fixture.repoObject(repoId).GetState() != protocol.EvsRepoState_EVS_REPO_MOVED {
				t.Fatalf("delete %d: the repo came back to a part of its history", at)
			}
			fixture.clock.Advance(time.Hour)
		}
		// the reconciler's walk queues what the dead run left, and the runs go to the end
		if counts, err := RunReconcile(fixture.ctx, fixture.host.ServiceHost(), nil); err != nil || counts.Failed != 0 || counts.Queued != 1 {
			t.Fatalf("delete %d: reconcile: %+v %v", at, counts, err)
		}
		host.Blobs = blobs
		for _, final := range []bool{false, true} {
			if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, migrationId, final)); err != nil {
				t.Fatalf("delete %d, final %t: %v", at, final, err)
			}
			if !final {
				requireRefusal(t, place(), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
				fixture.clock.Advance(evsShredStragglerWait)
			}
		}
		if left, err := EvsMovedRepoLeft(fixture.ctx, blobs, fixture.rawCluster("meta-1"), repoId); err != nil || left {
			t.Fatalf("delete %d: %t left, %v", at, left, err)
		}
		arrive()
	}
}

// A hold that comes while the history is being deleted keeps the rest, and the return waits with the answer it gets
// without one, until the hold's end lets the removal go on. One that comes after the first pass had deleted everything
// keeps nothing, and the return waits for the final pass alone.
func TestMoveBackUpUnderAHoldPlacedDuringTheRemoval(t *testing.T) {
	for _, everythingGone := range []bool{false, true} {
		fixture := newEvsFixture(t)
		repoId, admin := testId("repo"), testId("sidecar-a")
		fixture.activeRepo(repoId, admin)
		fixture.plantRepoObjects(repoId)
		migrationId := testId("migration")
		fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
		fixture.clock.Advance(evsShredSettleWait)
		var expires time.Time
		hold := func() {
			expires = fixture.clock.Now().Add(90 * 24 * time.Hour)
			if err := sidecartest.PlaceHold(fixture.ctx, fixture.host.Blobs, &sidecar.HoldRecord{
				NetworkId: sidecar.Id(fixture.networkId), CaseId: testId("case"), Kind: sidecar.HoldKindPreserve2703f,
				Scope: sidecar.HoldScopeRepos(repoId), PlaceTime: fixture.clock.Now(), ExpireTime: expires,
			}); err != nil {
				t.Fatal(err)
			}
			// past the bound of the read the removal's deletes rely on
			fixture.clock.Advance(time.Minute)
		}
		host := fixture.host.ServiceHost()
		blobs := host.Blobs
		host.Blobs = &deleteHookBlobs{BlobStore: blobs, before: func(key string) {
			if !everythingGone && expires.IsZero() && strings.HasPrefix(key, headKeyPrefix) {
				hold()
			}
		}}
		run := func(final bool, want EvsShredOutcome) {
			t.Helper()
			if outcome, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, migrationId, final)); err != nil || outcome != want {
				t.Fatalf("everything gone %t, final %t: %v %v, want %v", everythingGone, final, outcome, err, want)
			}
		}
		place := func() *httptest.ResponseRecorder {
			return fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration="+sidecar.EvsKeyId(testId("back up")),
				fixture.token(admin, repoScope(repoId, "admin")), nil)
		}
		waits := func() {
			t.Helper()
			recorder := place()
			requireRefusal(t, recorder, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
			if wait := refusalOf(t, recorder).GetRetryAfterMs(); int64(wait) != evsReturnRetryAfter.Milliseconds() || fixture.repoObject(repoId).GetState() != protocol.EvsRepoState_EVS_REPO_MOVED {
				t.Fatalf("everything gone %t: the return waits %d ms, repo/ %s", everythingGone, wait, fixture.repoObject(repoId).GetState())
			}
		}
		if everythingGone {
			run(false, EvsShredFirstPassDone)
			waits()
			hold()
			// as the reconciler queues it again where the final pass was lost
			run(false, EvsShredFirstPassDone)
			waits()
		} else {
			run(false, EvsShredHeld)
			if families := fixture.repoFamilies(repoId); !slices.Contains(families, "log") {
				t.Fatalf("the hold kept %v", families)
			}
			waits()
			fixture.clock.AdvanceTo(expires)
			waits()
			run(false, EvsShredFirstPassDone)
		}
		fixture.clock.Advance(evsShredStragglerWait)
		run(true, EvsShredFreed)
		requireRefusal(t, place(), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
		fixture.clock.Advance(evsShredSettleWait)
		if recorder := place(); recorder.Code != http.StatusOK || len(fixture.repoFamilies(repoId)) != 0 {
			t.Fatalf("everything gone %t: the return: %d to %v", everythingGone, recorder.Code, fixture.repoFamilies(repoId))
		}
	}
}

// A copy whose removal has not begun on its history keeps no repo from coming back: the arrival waits the same time and
// no longer.
// And a repo that is new here waits for nothing, whatever its own arrival has copied.
func TestMoveBackUpWaitsNoLongerForAnUnfinishedRemoval(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	fixture.plantRepoObjects(repoId)
	fixture.moveOut(repoId, admin, testId("migration"), protocol.EvsStoreMode_EVS_STORE_ISLAND)
	fixture.clock.Advance(time.Hour)
	place := func(repoId sidecar.Id) *httptest.ResponseRecorder {
		return fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration="+sidecar.EvsKeyId(testId("back up")),
			fixture.token(admin, repoScope(repoId, "admin")), nil)
	}
	for _, passed := range []time.Duration{0, evsShredSettleWait / 2} {
		fixture.clock.Advance(passed)
		recorder := place(repoId)
		requireRefusal(t, recorder, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
		if wait := refusalOf(t, recorder).GetRetryAfterMs(); int64(wait) != (evsShredSettleWait - passed).Milliseconds() {
			t.Fatalf("after %s the arrival waits %d ms more", passed, wait)
		}
	}
	fixture.clock.Advance(evsShredSettleWait / 2)
	if recorder := place(repoId); recorder.Code != http.StatusOK || len(fixture.repoFamilies(repoId)) == 0 {
		t.Fatalf("after the wait: %d, %v left", recorder.Code, fixture.repoFamilies(repoId))
	}

	newId := testId("new here")
	fixture.projectRepo(newId, admin)
	for range 2 {
		if recorder := place(newId); recorder.Code != http.StatusOK {
			t.Fatalf("a repo that is new here: %d (%s)", recorder.Code, refusalOf(t, recorder).GetCode())
		}
		fixture.clock.Advance(time.Second)
		if len(fixture.repoFamilies(newId)) == 0 {
			fixture.plantRepoObjects(newId)
		}
	}
}
