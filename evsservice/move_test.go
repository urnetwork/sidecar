package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
			self.proveMove(repoId, admin, migrationId)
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
	fixture.proveMove()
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

// A repo that a whole move is to bring here says so on every route a device asks, so one that joined meanwhile knows that the
// repo is on its way, while a repo that is still keyed, or arrives from another log, says nothing of the kind.
func TestMoveOfAWholeStoreSaysWhatIsStillToArrive(t *testing.T) {
	for _, state := range []protocol.EvsRepoState{
		protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING,
	} {
		fixture := newMigrateFixture(t)
		plan := fixture.plan()
		fixture.create(plan, "a")
		whole := state == protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING
		object := &protocol.EvsRepoObject{State: state}
		if state != protocol.EvsRepoState_EVS_REPO_KEYING {
			object.MigrationId = fixture.migrationId.Bytes()
		}
		fixture.putRepoObject(object)
		answers := map[string]*httptest.ResponseRecorder{"push": fixture.push(plan)}
		if state != protocol.EvsRepoState_EVS_REPO_KEYING {
			// a keying repo's reads are served
			answers["refs"] = fixture.call(fixture.token(fixture.check.signerId), http.MethodGet, "/refs", nil)
			answers["repo"] = fixture.call(fixture.token(fixture.adminId, "admin"), http.MethodGet, "", nil)
		}
		for route, recorder := range answers {
			requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
			if reply := refusalOf(t, recorder); reply.GetArriving() != whole || whole && reply.GetRecorded() {
				t.Fatalf("%s of a repo that is %s: arriving %t, recorded %t", route, state, reply.GetArriving(), reply.GetRecorded())
			}
		}
	}
}

// The place that a whole move keeps for a repo is given back by that move alone, once the repo stays where it was: the store
// then names the one that keeps the repo, frees what was copied, and takes the repo from a later whole move. A repo that
// arrived is no place to give back.
func TestMoveGivesBackTheRepoItsWholeMoveLeftBehind(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin, migrationId, later := testId("left repo"), testId("left admin"), testId("whole move"), testId("a later move")
	fixture.projectRepo(repoId, admin)
	token := fixture.token(admin, repoScope(repoId, "admin"))
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId)
	place := func(migrationId sidecar.Id) *httptest.ResponseRecorder {
		return fixture.serve(http.MethodPut, path+"?migration=whole-"+sidecar.EvsKeyId(migrationId), fixture.token(admin, repoScope(repoId, "admin")), nil)
	}
	giveBack := func(migrationId sidecar.Id) *httptest.ResponseRecorder {
		return fixture.serve(http.MethodPost, path+"/move", token, mustMarshal(t, &protocol.EvsMoveRequest{
			MigrationId: migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND,
		}))
	}
	if result := place(migrationId); result.Code != http.StatusOK {
		t.Fatalf("the place: %d", result.Code)
	}
	copied := HeadKey(repoId, testId("a ref"))
	cluster := fixture.rawCluster("meta-1")
	if _, err := cluster.PutIfNoneMatch(t.Context(), copied, []byte("a copied head"), nil); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, giveBack(later), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	for range 2 {
		if result := giveBack(migrationId); result.Code != http.StatusOK {
			t.Fatalf("the give-back: %d %s", result.Code, refusalOf(t, result).GetCode())
		}
	}
	refusal := fixture.serve(http.MethodGet, path, token, nil)
	requireRefusal(t, refusal, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	if reply := refusalOf(t, refusal); reply.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_ISLAND || reply.GetArriving() {
		t.Fatalf("a repo left behind: moved to %s, arriving %t", reply.GetMovedTo(), reply.GetArriving())
	}
	frees := 0
	for _, request := range fixture.host.Tasks.Pending() {
		if freedId, underId, final, err := ParseEvsShredArgs(request.Args); err == nil && request.Name == EvsShredTaskName &&
			freedId == repoId && underId == migrationId && !final {
			frees += 1
		}
	}
	if frees != 1 {
		t.Fatalf("%d frees queued, want 1", frees)
	}
	requireRefusal(t, place(later), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	// the later move waits for the end of the frees, which its first call then asks a short wait more for
	host := fixture.host.ServiceHost()
	for _, final := range []bool{false, true} {
		fixture.clock.Advance(evsShredStragglerWait)
		if _, err := RunShred(t.Context(), host, removalDeps(host), EvsShredArgs(repoId, migrationId, final)); err != nil {
			t.Fatalf("the frees, final %t: %v", final, err)
		}
	}
	if _, err := cluster.Head(t.Context(), copied); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the copied head after the frees: %v", err)
	}
	if result := place(later); result.Code == http.StatusTooManyRequests {
		fixture.clock.Advance(evsShredSettleWait)
	}
	if result := place(later); result.Code != http.StatusOK {
		t.Fatalf("a later move's place: %d %s", result.Code, refusalOf(t, result).GetCode())
	}
	if repo := fixture.repoObject(repoId); repo.GetState() != protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING || !bytes.Equal(repo.GetMigrationId(), later.Bytes()) {
		t.Fatalf("the later move's place is %v", repo)
	}

	arrived := testId("arrived repo")
	fixture.activeRepo(arrived, admin)
	recorder := fixture.serve(http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(arrived)+"/move", fixture.token(admin, repoScope(arrived, "admin")),
		mustMarshal(t, &protocol.EvsMoveRequest{
			MigrationId: migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND,
		}))
	requireRefusal(t, recorder, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
}

// A mover that ended while a head's witness was being registered leaves the arrival with that still to write. Its place is
// given back all the same: what the registration would write goes with the copy.
func TestMoveGivesBackAnArrivalWithARegistrationCutOff(t *testing.T) {
	fixture := newMigrateFixture(t)
	fixture.putRepoObject(&protocol.EvsRepoObject{
		State: protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, MigrationId: fixture.migrationId.Bytes(), MigrationWitnessRevision: 1,
		MigrationGroupForms:    make([]byte, sidecar.GkmWholeFormsInventoryByteCount),
		MigrationWitnessUpdate: make([]byte, sidecar.EvsWholeWitnessUpdateByteCount),
	})
	result := fixture.call(fixture.token(fixture.adminId, "admin"), http.MethodPost, "/move", &protocol.EvsMoveRequest{
		MigrationId: fixture.migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND,
	})
	if result.Code != http.StatusOK {
		t.Fatalf("the give-back: %d %s", result.Code, refusalOf(t, result).GetCode())
	}
	repo := fixture.repoObject()
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED || repo.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_ISLAND ||
		len(repo.GetMigrationWitnessUpdate()) != 0 || len(repo.GetMigrationGroupForms()) != 0 || repo.GetMigrationWitnessRevision() != 0 {
		t.Fatalf("the repo left behind: %v", repo)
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
// stays moved naming its mode, place/ kept.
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

// The hosted evs has no queue, so the reconciler's walk queues a moved source's frees, again each day until neither an
// object nor a key form of the repo is left, and nothing for the tombstone after that.
func TestReconcilerQueuesAMovedSourcesFrees(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin, migrationId := testId("repo"), testId("sidecar-a"), testId("migration")
	fixture.activeRepo(repoId, admin)
	fixture.plantRepoObjects(repoId)
	cluster, formKey := fixture.rawCluster("meta-1"), evsGkmFormPrefix(repoId)+keyNumber(9)
	if _, err := cluster.PutIfNoneMatch(fixture.ctx, formKey, []byte("form"), nil); err != nil {
		t.Fatal(err)
	}
	fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)

	host := fixture.host.ServiceHost()
	tasks := sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
	host.Tasks = tasks
	walk := func(when string, queued int) {
		t.Helper()
		if counts, err := RunReconcile(fixture.ctx, host, nil); err != nil || counts.Repos != 1 || counts.Queued != queued || counts.Failed != 0 {
			t.Fatalf("the walk %s: %+v %v, want %d queued", when, counts, err, queued)
		}
	}
	walk("after the move", 1)
	requests := tasks.Pending()
	if len(requests) != 1 || requests[0].Name != EvsShredTaskName {
		t.Fatalf("the walk queued %v", requests)
	}
	gotRepoId, gotMigrationId, final, err := ParseEvsShredArgs(requests[0].Args)
	if err != nil || gotRepoId != repoId || gotMigrationId != migrationId || final {
		t.Fatalf("the walk queued the frees of %s under %s, final %t: %v", gotRepoId, gotMigrationId, final, err)
	}
	probe := &shredProbe{}
	fixture.clock.Advance(evsShredSettleWait)
	if outcome, err := RunShred(fixture.ctx, host, probe.deps(nil), requests[0].Args); err != nil || outcome != EvsShredFirstPassDone {
		t.Fatalf("first pass: %v %v", outcome, err)
	}
	if families := fixture.repoFamilies(repoId); len(families) != 0 {
		t.Fatalf("the first pass left %v", families)
	}
	walk("with the last pass to come", 1)
	fixture.clock.Advance(evsShredStragglerWait)
	if outcome, err := RunShred(fixture.ctx, host, probe.deps(nil), EvsShredArgs(repoId, migrationId, true)); err != nil || outcome != EvsShredFreed {
		t.Fatalf("final pass: %v %v", outcome, err)
	}
	// gkm's part, which the probe stands for
	forms, _, err := cluster.List(fixture.ctx, evsGkmFormPrefix(repoId), "", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range forms {
		if err := cluster.Delete(fixture.ctx, form.Key); err != nil {
			t.Fatal(err)
		}
	}
	walk("once all is freed", 0)
	if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("repo/ %s after the frees", object.GetState())
	}
}

// A projection that cannot be read.
type unreadRepoDeletions struct{}

func (unreadRepoDeletions) RepoDeletion(context.Context, sidecar.Id, sidecar.Id) (*EvsRepoDeletionFacts, error) {
	return nil, errors.New("the network's authorization state is not loaded")
}

// A device's store walks its repos as it opens, before its projection has loaded: a moved repo's frees, which a lost
// queue dropped, are queued all the same, and a repo the projection may change is left for a later walk.
func TestReconcilerQueuesAMovedSourcesFreesWithNoProjection(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, activeId, admin := testId("repo"), testId("stays here"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	fixture.activeRepo(activeId, admin)
	fixture.plantRepoObjects(repoId)
	fixture.moveOut(repoId, admin, testId("migration"), protocol.EvsStoreMode_EVS_STORE_HOSTED)
	host := fixture.host.ServiceHost()
	tasks := sidecartest.NewFakeTasks(fixture.clock, sidecartest.NewFaultQueue(), nil)
	host.Tasks = tasks
	counts, err := RunReconcile(fixture.ctx, host, &EvsReconcileDeps{Deletions: unreadRepoDeletions{}})
	if err != nil || counts.Repos != 2 || counts.Queued != 1 || counts.Failed != 1 {
		t.Fatalf("the walk with no projection: %+v, %v", counts, err)
	}
	if requests := tasks.Pending(); len(requests) != 1 || requests[0].Name != EvsShredTaskName {
		t.Fatalf("the walk queued %v", requests)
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
	for _, prefix := range evsShredMetadataFamilies {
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
		keys := []string{sidecar.GkmGenerationPath(testId("group "+string(repoId[:10])), 1)}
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

// A repo that one of a person's devices made here, and that moved home with the storage, comes back up with the device that
// moves the storage, which is another one (§11.12's same-id rule, §11.13.1's restore row). That device takes neither the
// repo while it stands here, nor its place without a move or for a store that merges.
func TestMoveBackUpTakesARepoThatAnotherDeviceMade(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, maker, mover, away := testId("repo"), testId("the laptop"), testId("the nas"), testId("the move home")
	fixture.activeRepo(repoId, maker)
	fixture.auth.grant(mover, repoId, sidecar.AclEvsAdmin)
	requireRefusal(t, fixture.placeBack(repoId, mover), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	if state := fixture.repoObject(repoId).GetState(); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("a repo that stands here is %s after a move asked for its place", state)
	}
	fixture.moveOut(repoId, mover, away, protocol.EvsStoreMode_EVS_STORE_NETWORK)
	host := fixture.host.ServiceHost()
	fixture.clock.Advance(evsShredSettleWait)
	for _, final := range []bool{false, true} {
		if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, away, final)); err != nil {
			t.Fatalf("the frees, final %t: %v", final, err)
		}
		fixture.clock.Advance(evsShredStragglerWait)
	}
	requireRefusal(t, fixture.putRepoAnswer(repoId, mover), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	genesis := sha256.Sum256([]byte("another log"))
	fixture.engine.deps.GateViews = &mergeCopyTestGateViews{
		hostedStorageTestGateViews: hostedStorageTestGateViews{networkId: testId("network-a"), sidecarIds: []sidecar.Id{mover}}}
	requireRefusal(t, fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration=merge-"+sidecar.EvsKeyId(testId("a merge"))+
		"&source_genesis="+hex.EncodeToString(genesis[:]), fixture.token(mover, repoScope(repoId, "admin")), nil),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	if state := fixture.repoObject(repoId).GetState(); state != protocol.EvsRepoState_EVS_REPO_MOVED {
		t.Fatalf("the repo that moved home is %s", state)
	}
	recorder := fixture.placeBack(repoId, mover)
	if recorder.Code == http.StatusTooManyRequests {
		// the first call after a removal names a wait, which the next one is past
		fixture.clock.Advance(evsShredSettleWait)
		recorder = fixture.placeBack(repoId, mover)
	}
	object := fixture.repoObject(repoId)
	if recorder.Code != http.StatusOK || object.GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING ||
		!bytes.Equal(object.GetMigrationId(), testId("back up").Bytes()) {
		t.Fatalf("the return: %d %s, repo/ %s", recorder.Code, refusalOf(t, recorder).GetCode(), object.GetState())
	}
}

// A hidden copy that never opened is given up under its own migration alone, and as often as it is asked. Its place takes
// the repo again, as either kind, once nothing of it is left. One whose repo the log deletes is given up by the reconciler.
func TestMoveGivesUpAHiddenCopy(t *testing.T) {
	for _, whole := range []bool{false, true} {
		fixture := newEvsFixture(t)
		repoId, admin := testId("repo"), testId("sidecar-a")
		fixture.activeRepo(repoId, admin)
		first := testId("first")
		// the store holds the repo's tombstone, with nothing left of it
		fixture.moveOut(repoId, admin, first, protocol.EvsStoreMode_EVS_STORE_ISLAND)
		host := fixture.host.ServiceHost()
		free := func(migrationId sidecar.Id) {
			t.Helper()
			fixture.clock.Advance(evsShredSettleWait)
			for _, final := range []bool{false, true} {
				if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, migrationId, final)); err != nil {
					t.Fatalf("whole %t: final %t: %v", whole, final, err)
				}
				fixture.clock.Advance(evsShredStragglerWait)
			}
		}
		free(first)
		place := func(migrationId sidecar.Id) *httptest.ResponseRecorder {
			kind := ""
			if whole {
				kind = "whole-"
			}
			return fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration="+kind+sidecar.EvsKeyId(migrationId),
				fixture.token(admin, repoScope(repoId, "admin")), nil)
		}
		// the first call after a removal names a wait, which the next one is past
		arrive := func(migrationId sidecar.Id) {
			t.Helper()
			recorder := place(migrationId)
			if recorder.Code == http.StatusTooManyRequests {
				fixture.clock.Advance(evsShredSettleWait)
				recorder = place(migrationId)
			}
			if state := fixture.repoObject(repoId).GetState(); recorder.Code != http.StatusOK || !evsRepoArrives(state, whole) {
				t.Fatalf("whole %t: %d, repo/ %s", whole, recorder.Code, state)
			}
		}
		giveUp := func(migrationId sidecar.Id) *httptest.ResponseRecorder {
			return fixture.serve(http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/move", fixture.token(admin, repoScope(repoId, "admin")),
				mustMarshal(t, &protocol.EvsMoveRequest{MigrationId: migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND}))
		}

		second := testId("second")
		arrive(second)
		if recorder := giveUp(first); recorder.Code == http.StatusOK || !evsRepoArrives(fixture.repoObject(repoId).GetState(), whole) {
			t.Fatalf("whole %t: another migration gave the copy up: %d", whole, recorder.Code)
		}
		for range 2 {
			if recorder := giveUp(second); recorder.Code != http.StatusOK {
				t.Fatalf("whole %t: %d", whole, recorder.Code)
			}
			if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED || object.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN {
				t.Fatalf("whole %t: repo/ %v", whole, object)
			}
		}
		third := testId("third")
		requireRefusal(t, place(third), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
		free(second)
		arrive(third)

		deletion := &EvsRepoDeletionFacts{DeletionId: testId("deletion"), SignerSidecarId: admin, Time: fixture.clock.Now()}
		fixture.projectDeletion(repoId, deletion)
		if counts, err := RunReconcile(fixture.ctx, host, &EvsReconcileDeps{Deletions: &fixtureDeletions{auth: fixture.auth}}); err != nil || counts.Failed != 0 || counts.Applied != 1 {
			t.Fatalf("whole %t: reconcile: %+v %v", whole, counts, err)
		}
		if state := fixture.repoObject(repoId).GetState(); state != protocol.EvsRepoState_EVS_REPO_MOVED {
			t.Fatalf("whole %t: a deleted repo's hidden copy is %s", whole, state)
		}
	}
}

// A repo whose removal here ended a while ago comes back at the first call, of a storage that comes back whole, of one
// repo and of a merge's copy alike: a storage brings its repos one after another, and a wait at each would add to its move.
// Right after the removal's end a delete may still land, so there the arrival waits for it, also where its driver lost the
// answer that said so.
func TestMoveBackUpWaitsForNoRemovalThatEndedAWhileAgo(t *testing.T) {
	const alone, whole, merged = 0, 1, 2
	for kind := range 3 {
		for _, passed := range []time.Duration{evsShredSettleWait - time.Second, evsShredSettleWait, 30 * 24 * time.Hour} {
			fixture := newEvsFixture(t)
			repoId, admin, migrationId := testId("repo"), testId("sidecar-a"), testId("migration")
			genesis := sha256.Sum256([]byte("the store that is merged"))
			back := map[int]string{
				alone:  sidecar.EvsKeyId(testId("back up")),
				whole:  "whole-" + sidecar.EvsKeyId(testId("back up")),
				merged: "merge-" + sidecar.EvsKeyId(sidecar.NextHostedMergeArrivalId(migrationId)) + "&source_genesis=" + hex.EncodeToString(genesis[:]),
			}[kind]
			place := func(migration string) *httptest.ResponseRecorder {
				return fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration="+migration,
					fixture.token(admin, repoScope(repoId, "admin")), nil)
			}
			if kind == merged {
				fixture.projectRepo(repoId, admin)
				fixture.engine.deps.GateViews = &mergeCopyTestGateViews{
					hostedStorageTestGateViews: hostedStorageTestGateViews{networkId: testId("network-a"), sidecarIds: []sidecar.Id{admin}}}
				if recorder := place("merge-" + sidecar.EvsKeyId(migrationId) + "&source_genesis=" + hex.EncodeToString(genesis[:])); recorder.Code != http.StatusOK {
					t.Fatalf("the first copy of a merge: %d", recorder.Code)
				}
				if recorder := fixture.serve(http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/move", fixture.token(admin, repoScope(repoId, "admin")),
					mustMarshal(t, &protocol.EvsMoveRequest{MigrationId: migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND})); recorder.Code != http.StatusOK {
					t.Fatalf("the first copy of a merge was not given up: %d", recorder.Code)
				}
			} else {
				fixture.activeRepo(repoId, admin)
				fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
			}
			fixture.plantRepoObjects(repoId)
			host := fixture.host.ServiceHost()
			for _, wait := range []time.Duration{evsShredSettleWait, evsShredStragglerWait} {
				fixture.clock.Advance(wait)
				if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, migrationId, wait == evsShredStragglerWait)); err != nil {
					t.Fatalf("kind %d: the removal: %v", kind, err)
				}
			}

			fixture.clock.Advance(passed)
			recorder := place(back)
			if passed < evsShredSettleWait {
				requireRefusal(t, recorder, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
				if wait := refusalOf(t, recorder).GetRetryAfterMs(); int64(wait) != evsShredSettleWait.Milliseconds() {
					t.Fatalf("kind %d, %s after the removal's end the arrival waits %d ms", kind, passed, wait)
				}
				// a driver that never got that answer asks again at once, and hears the same
				if again := place(back); again.Code != http.StatusTooManyRequests {
					t.Fatalf("kind %d: the first answer was lost, and the second lets the arrival in while a delete may land: %d", kind, again.Code)
				}
				fixture.clock.Advance(evsShredSettleWait)
				if recorder := place(back); recorder.Code != http.StatusOK || !evsRepoHiddenCopy(fixture.repoObject(repoId).GetState()) {
					t.Fatalf("kind %d: the arrival after its wait: %d", kind, recorder.Code)
				}
				continue
			}
			if recorder.Code != http.StatusOK || !evsRepoHiddenCopy(fixture.repoObject(repoId).GetState()) {
				t.Errorf("kind %d, %s after the removal's end the return is answered %d, wait %d ms", kind, passed, recorder.Code,
					refusalOf(t, recorder).GetRetryAfterMs())
			}
		}
	}
}

// The removal's end was written by a clock that ran ahead and was set right since, as a device's own may be: the return does
// not wait until that time has come. It arrives at the first call, which waits once for a delete that may still land.
func TestMoveBackUpIsNotHeldByAClockThatWasSetBack(t *testing.T) {
	now := sidecartest.DefaultClockStart()
	for _, ahead := range []time.Duration{time.Second, evsShredSettleWait - time.Second, evsShredSettleWait, 24 * time.Hour} {
		tombstone := &EvsRepoRead{WrittenAt: now.Add(ahead), Object: &protocol.EvsRepoObject{
			State: protocol.EvsRepoState_EVS_REPO_MOVED, MigrationId: testId("the move away").Bytes(), StateMs: now.Add(ahead - time.Minute).UnixMilli(),
			MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND, MovedFrees: protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE,
		}}
		for _, whole := range []bool{false, true} {
			arrived, err := decideArriveAgain(testId("back up"), whole, now)(tombstone)
			if ahead < evsShredSettleWait {
				// the store's own clock, which may be a little ahead of this one
				if refusal := (*EvsRepoRefusal)(nil); arrived != nil || !errors.As(err, &refusal) || refusal.RetryAfter != evsShredSettleWait {
					t.Errorf("%s ahead, whole %t: %v, %v", ahead, whole, arrived, err)
				}
				continue
			}
			if err != nil || !evsRepoArrives(arrived.GetState(), whole) {
				t.Errorf("%s ahead, whole %t: the return is held: %v", ahead, whole, err)
			}
		}
		if !evsRemovalMayLand(tombstone, now) {
			t.Errorf("%s ahead: the arrival waits for no delete", ahead)
		}
	}
}

// A removal that runs once more, since something of the repo was left after its end, says so before its first delete: a
// repo that comes back meanwhile is told to wait, and finds all or nothing. One that finds the end written by another run
// deletes nothing more.
func TestMoveFreesThatRunAgainKeepTheRepoAwayFromTheirFirstDelete(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin, migrationId := testId("repo"), testId("sidecar-a"), testId("migration")
	fixture.activeRepo(repoId, admin)
	fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
	host := fixture.host.ServiceHost()
	blobs := host.Blobs
	run := func(final bool) {
		t.Helper()
		if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, migrationId, final)); err != nil {
			t.Fatalf("the removal, final %t: %v", final, err)
		}
	}
	place := func() *httptest.ResponseRecorder {
		return fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration="+sidecar.EvsKeyId(testId("back up")),
			fixture.token(admin, repoScope(repoId, "admin")), nil)
	}
	fixture.clock.Advance(evsShredSettleWait)
	run(false)
	fixture.clock.Advance(evsShredStragglerWait)
	run(true)
	fixture.plantRepoObjects(repoId)
	fixture.clock.Advance(time.Hour)

	deleteCount := 0
	host.Blobs = &deleteHookBlobs{BlobStore: blobs, before: func(key string) {
		deleteCount += 1
		recorder := place()
		requireRefusal(t, recorder, http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
		if state := fixture.repoObject(repoId).GetState(); state != protocol.EvsRepoState_EVS_REPO_MOVED {
			t.Fatalf("at delete %d, of %s, the repo came back: %s", deleteCount, key, state)
		}
	}}
	run(false)
	if deleteCount == 0 {
		t.Fatal("a removal of what was left deleted nothing")
	}
	fixture.clock.Advance(evsShredStragglerWait)
	run(true)

	// the end written by another run between this one's deletes
	fixture.plantRepoObjects(repoId)
	deleteCount = 0
	host.Blobs = &deleteHookBlobs{BlobStore: blobs, before: func(key string) {
		deleteCount += 1
		if deleteCount == 1 {
			if _, err := transitionRepo(fixture.ctx, fixture.rawCluster("meta-1"), fixture.engine.repos, repoId, 0,
				func(ctx context.Context, objectByteCount int) context.Context {
					return host.Budget.IssueP0(ctx, "meta-1", sidecar.WriteP0KindShred, 1)
				}, decideMovedFrees(migrationId, protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE)); err != nil {
				t.Fatalf("the other run's end: %v", err)
			}
		}
	}}
	run(false)
	if deleteCount != 1 {
		t.Fatalf("%d deletes after another run wrote the end", deleteCount-1)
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

// A gate view of the network's log, whose designated device gives its store over by entry, nil until it does.
type mergeCopyTestGateViews struct {
	hostedStorageTestGateViews
	entry *sidecar.ConfigHostedMerge
}

type mergeCopyTestView struct {
	hostedStorageTestView
	entry *sidecar.ConfigHostedMerge
}

func (self *mergeCopyTestGateViews) View(networkId sidecar.Id) (sidecar.GkmAuthView, EvsAuthAnswer) {
	if networkId != self.networkId {
		return nil, EvsAuthUnknown
	}
	return &mergeCopyTestView{hostedStorageTestView: hostedStorageTestView{sidecarIds: self.sidecarIds}, entry: self.entry}, EvsAuthAllowed
}

func (self *mergeCopyTestView) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (sidecar.ConfigHostedMerge, bool) {
	if self.entry == nil || self.entry.SourceGenesisSha256 != sourceGenesisSha256 {
		return sidecar.ConfigHostedMerge{}, false
	}
	return *self.entry, true
}

// A merge's hidden copy is given up by its own move until the log says that its store was given over, and by nobody once it
// does or while the log can't be read. The next copy arrives once the last one is gone, under the id that follows, and
// never where a repo of this network's own moved away.
func TestMoveGivesUpAMergedCopyUntilItsStoreIsGivenOver(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin, moveId := testId("merged repo"), testId("sidecar-a"), testId("the move")
	fixture.projectRepo(repoId, admin)
	views := &mergeCopyTestGateViews{hostedStorageTestGateViews: hostedStorageTestGateViews{networkId: testId("network-a"), sidecarIds: []sidecar.Id{admin}}}
	fixture.engine.deps.GateViews = views
	host := fixture.host.ServiceHost()
	genesis := sha256.Sum256([]byte("the store that is merged"))
	placeAt := func(repoId sidecar.Id, arrivalId sidecar.Id) *httptest.ResponseRecorder {
		return fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"?migration=merge-"+sidecar.EvsKeyId(arrivalId)+
			"&source_genesis="+hex.EncodeToString(genesis[:]), fixture.token(admin, repoScope(repoId, "admin")), nil)
	}
	place := func(arrivalId sidecar.Id) *httptest.ResponseRecorder { return placeAt(repoId, arrivalId) }
	giveUp := func(arrivalId sidecar.Id) *httptest.ResponseRecorder {
		return fixture.serve(http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/move", fixture.token(admin, repoScope(repoId, "admin")),
			mustMarshal(t, &protocol.EvsMoveRequest{MigrationId: arrivalId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND}))
	}
	requireArriving := func(recorder *httptest.ResponseRecorder, arrivalId sidecar.Id) {
		t.Helper()
		object := fixture.repoObject(repoId)
		if recorder.Code != http.StatusOK || object.GetState() != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING ||
			!bytes.Equal(object.GetMigrationId(), arrivalId.Bytes()) || !bytes.Equal(object.GetMigrationSourceGenesis(), genesis[:]) {
			t.Fatalf("%d, repo/ %v", recorder.Code, object)
		}
	}
	requireArriving(place(moveId), moveId)
	nextId := sidecar.NextHostedMergeArrivalId(moveId)
	if recorder := giveUp(nextId); recorder.Code == http.StatusOK {
		t.Fatal("another copy's id gave the copy up")
	}
	requireArriving(place(moveId), moveId)

	fixture.engine.deps.GateViews = nil
	requireRefusal(t, giveUp(moveId), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	fixture.engine.deps.GateViews = views
	for range 2 {
		if recorder := giveUp(moveId); recorder.Code != http.StatusOK {
			t.Fatalf("the copy was not given up: %d", recorder.Code)
		}
		if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED ||
			object.GetMovedFrees() != protocol.EvsMovedFrees_EVS_MOVED_FREES_BEGUN || len(object.GetMigrationSourceGenesis()) != 0 {
			t.Fatalf("a copy given up is %v", object)
		}
	}
	requireRefusal(t, place(nextId), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	fixture.clock.Advance(evsShredSettleWait)
	for _, final := range []bool{false, true} {
		if _, err := RunShred(fixture.ctx, host, removalDeps(host), EvsShredArgs(repoId, moveId, final)); err != nil {
			t.Fatalf("final %t: %v", final, err)
		}
		fixture.clock.Advance(evsShredStragglerWait)
	}
	for _, foreignId := range []sidecar.Id{moveId, testId("another move"), sidecar.NextHostedMergeArrivalId(nextId)} {
		requireRefusal(t, place(foreignId), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	}
	// the first call after a removal names a wait, which the next one is past
	recorder := place(nextId)
	if recorder.Code == http.StatusTooManyRequests {
		fixture.clock.Advance(evsShredSettleWait)
		recorder = place(nextId)
	}
	requireArriving(recorder, nextId)

	// from the entry on the copy is the only one that opens again, ended or not
	entry := sidecar.ConfigHostedMerge{SourceGenesisSha256: genesis, SidecarId: admin, MigrationId: moveId, At: 1}
	ended := entry
	ended.EndedAt = 2
	for _, given := range []sidecar.ConfigHostedMerge{entry, ended} {
		views.entry = &given
		requireRefusal(t, giveUp(nextId), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
		requireArriving(place(nextId), nextId)
	}
	// deleting the repo doesn't take it away either for as long as that can be undone
	deletion := EvsRepoDeletionFacts{DeletionId: testId("deletion"), SignerSidecarId: admin, Time: fixture.clock.Now()}
	for _, c := range []struct {
		passed   time.Duration
		restored bool
		state    protocol.EvsRepoState
	}{
		{passed: 0, state: protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING},
		{passed: evsShredStartAfter - time.Minute, state: protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING},
		{passed: time.Minute, restored: true, state: protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING},
		{passed: 0, state: protocol.EvsRepoState_EVS_REPO_MOVED},
	} {
		fixture.clock.Advance(c.passed)
		projected := deletion
		projected.Restored = c.restored
		fixture.projectDeletion(repoId, &projected)
		counts, err := RunReconcile(fixture.ctx, host, &EvsReconcileDeps{Deletions: &fixtureDeletions{auth: fixture.auth}})
		if err != nil || counts.Failed != 0 {
			t.Fatalf("reconcile: %+v %v", counts, err)
		}
		if state := fixture.repoObject(repoId).GetState(); state != c.state {
			t.Fatalf("%s after the deletion, undone %t: the copy is %s", fixture.clock.Now().Sub(deletion.Time), c.restored, state)
		}
	}

	// a repo of this network's own that moved away takes nothing of another log
	views.entry = nil
	ownId, awayId := testId("own repo"), testId("moved away")
	fixture.activeRepo(ownId, admin)
	fixture.moveOut(ownId, admin, awayId, protocol.EvsStoreMode_EVS_STORE_ISLAND)
	requireRefusal(t, placeAt(ownId, moveId), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
}
