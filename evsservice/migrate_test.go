package evsservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A push fixture as a migration's two stores see it: the fixture's other sidecar the repo's admin, which copies what
// the writer signed, and sidecar.yml's reseed gate shut, since a migration never opens it.
type migrateFixture struct {
	*reseedFixture
	migrationId sidecar.Id
}

func newMigrateFixture(t *testing.T) *migrateFixture {
	reseed := newReseedFixture(t)
	reseed.gate(false)
	return &migrateFixture{reseedFixture: reseed, migrationId: testId("migration")}
}

// repo/ as given, replacing what is there.
func (self *migrateFixture) putRepoObject(object *protocol.EvsRepoObject) {
	self.t.Helper()
	object.RepoId = self.check.repoId.Bytes()
	object.Kind = protocol.RepoKind_REPO_KIND_GENERAL
	object.Format = 1
	object.NetworkId = self.check.networkId.Bytes()
	repoBytes, err := proto.Marshal(object)
	if err != nil {
		self.t.Fatal(err)
	}
	info, err := self.cluster.Head(self.ctx, RepoKey(self.check.repoId))
	if err == nil {
		_, err = self.cluster.PutIfMatch(self.ctx, RepoKey(self.check.repoId), info.Etag, repoBytes, nil)
	} else {
		_, err = self.cluster.PutIfNoneMatch(self.ctx, RepoKey(self.check.repoId), repoBytes, nil)
	}
	if err != nil {
		self.t.Fatal(err)
	}
	self.engine.repos.Forget(self.check.repoId)
}

// The repo arriving under the fixture's migration, as the destination's place row leaves it.
func (self *migrateFixture) arriving() {
	self.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ARRIVING, MigrationId: self.migrationId.Bytes()})
}

// A whole move's reserved destination before its frozen source is bound.
func (self *migrateFixture) wholeArriving() {
	self.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, MigrationId: self.migrationId.Bytes()})
}

// One POST .../migrate of body under the admin's token.
func (self *migrateFixture) migrate(body *protocol.EvsReseedRequest) *httptest.ResponseRecorder {
	self.t.Helper()
	return self.call(self.token(self.adminId, "admin"), http.MethodPost, "/migrate", &protocol.EvsMigrateRequest{
		Statement: body.GetStatement(), Payload: body.GetPayload(), Parts: body.GetParts(), SlotId: body.GetSlotId(),
		Slot: body.GetSlot(), PartNumber: body.GetPartNumber(), PartPlaces: body.GetPartPlaces(),
	})
}

// repo/ as the cluster holds it.
func (self *migrateFixture) repoObject() *protocol.EvsRepoObject {
	self.t.Helper()
	object, _, err := sidecar.ReadEvsRepoObject(self.ctx, self.cluster, self.check.repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	return object
}

// The take row: an arriving repo takes the source's kept history one push a call, never re-signed and outside its time
// window, a retry answering the version it committed at, with the reseed gate shut; the writer's own push to the
// arriving repo is refused as keying's are (every route but the migration's), and nothing it sent is recorded.
func TestMigrateTakesAnArrivingReposHistoryWithTheReseedGateShut(t *testing.T) {
	fixture := newMigrateFixture(t)
	fixture.arriving()
	plan := fixture.kept()
	fixture.create(plan, "a")
	body := fixture.reseedBody(plan)
	fixture.requireCommitted(fixture.migrate(body), 1)
	fixture.requireCommitted(fixture.migrate(body), 1)
	record := fixture.recordAt(fixture.check.refId, 1)
	if record.Type != protocol.EvsBatchRecordType_EVS_BATCH_RESEED || record.PushId != plan.PushId {
		t.Fatalf("version 1's record is %s of %s", record.Type, record.PushId)
	}
	// the writer's push at the push route: arriving refuses it, final and never recorded
	next := fixture.plan()
	fixture.create(next, "b")
	recorder := fixture.push(next)
	requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	if refusalOf(t, recorder).GetRecorded() {
		t.Fatal("an arriving repo's refusal was recorded")
	}
	// reads too: every route but the migration's
	requireRefusal(t, fixture.call(fixture.token(fixture.check.signerId), http.MethodGet, "/refs", nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	requireRefusal(t, fixture.call(fixture.token(fixture.adminId, "admin"), http.MethodGet, "", nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	if fixture.head().Version() != 1 {
		t.Fatalf("head at %d", fixture.head().Version())
	}
}

// A repo written at format 2 moves whole: its versionless content's uploads and its history are taken in order, and once
// it rests there, a new versionless push is taken as the history's were.
func TestMigrateTakesFormat2History(t *testing.T) {
	history, firstId, secondId := reseedFormat2Overwrite(t)
	pushIdOf := func(statementBytes []byte) sidecar.Id {
		statement, err := sidecar.ParseEvsStatementFormat2(statementBytes)
		if err != nil {
			t.Fatal(err)
		}
		return sidecar.Id(statement.Push.GetPushId())
	}
	fixture := newMigrateFixture(t)
	fixture.engine.deps.Format2Rules = nil
	fixture.arriving()
	admin := fixture.token(fixture.adminId, "admin")
	upload := func(segment []byte, pushId sidecar.Id) {
		t.Helper()
		segmentId := sha256.Sum256(segment)
		path := "/segments/" + hex.EncodeToString(segmentId[:]) + "?push=" + sidecar.EvsKeyId(pushId)
		if uploaded := fixture.requestOn(fixture.engine, http.MethodPut, path, admin, segment); uploaded.Code != http.StatusOK {
			t.Fatalf("a versionless version's content: %d", uploaded.Code)
		}
	}
	for index, segmentId := range [][32]byte{firstId, secondId} {
		body := &protocol.EvsReseedRequest{Statement: history.statements[index], Payload: reseedFormat2Payload(t, history.records[index])}
		upload(history.segments[segmentId], pushIdOf(history.statements[index]))
		fixture.requireCommitted(fixture.migrate(body), uint64(index+1))
	}
	fixture.awaitStepEights()
	if fixture.repoObject().GetFormat() != sidecar.EvsRepoFormat2 {
		t.Fatal("the repo's format did not come with its history")
	}
	// the repo at rest takes what is new
	fixture.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
	next := fixture.plan()
	next.PushId = testId("a push after the move")
	newId, receipt := history.upload(fixture.pushFixture, next, checkTestPath("new"), 0, 3, "new")
	upload(history.segments[newId], next.PushId)
	body := fixture.bodyFormat2(next)
	body.Receipts = append(body.Receipts, receipt)
	fixture.requireCommitted(fixture.post(fixture.token(fixture.check.signerId), body), 3)
}

// A mover that comes back days later with nothing of its first try sends every segment again as its source has it, and evs
// answers what it holds as it answers a new one, though past the age at which a writer seals anew: in the arriving repo
// alone, which orphan GC leaves be, and never in one at rest.
func TestMigrateTakesASegmentAgainDaysLater(t *testing.T) {
	fixture := newMigrateFixture(t)
	segment := testSegment(fixture.check.repoId, 4096, 73)
	segmentId := sha256.Sum256(segment)
	path := "/segments/" + hex.EncodeToString(segmentId[:]) + "?push=" + sidecar.EvsKeyId(testId("a push of the source's"))
	upload := func() *httptest.ResponseRecorder {
		return fixture.requestOn(fixture.engine, http.MethodPut, path, fixture.token(fixture.adminId, "admin"), segment)
	}
	fixture.arriving()
	for range 2 {
		if uploaded := upload(); uploaded.Code != http.StatusOK {
			t.Fatalf("the mover's upload: %d %s", uploaded.Code, refusalOf(t, uploaded).GetCode())
		}
		fixture.clock.Advance(25 * time.Hour)
	}
	fixture.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
	requireRefusal(t, upload(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_STALE)
}

// Each process keeps repo/ in its own cache. A repo that comes back turns arriving on one of them while another, which a
// device asked for it a moment before, knew it as gone: the mover's first file is taken there all the same.
func TestMigrateTakesAFileOnAProcessThatKnewTheRepoAsGone(t *testing.T) {
	fixture := newMigrateFixture(t)
	other, err := NewEvsEngine(fixture.ctx, fixture.host.ServiceHost(), DefaultEvsSettings(), fixture.engine.deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)
	admin := fixture.token(fixture.adminId, "admin")
	fixture.putRepoObject(&protocol.EvsRepoObject{
		State: protocol.EvsRepoState_EVS_REPO_MOVED, MigrationId: testId("the move away").Bytes(),
		MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND, MovedFrees: protocol.EvsMovedFrees_EVS_MOVED_FREES_DONE,
	})
	requireRefusal(t, fixture.requestOn(other, http.MethodGet, "", admin, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)

	fixture.arriving()
	segment := testSegment(fixture.check.repoId, 4096, 73)
	segmentId := sha256.Sum256(segment)
	path := "/segments/" + hex.EncodeToString(segmentId[:]) + "?push=" + sidecar.EvsKeyId(testId("a push of the source's"))
	if uploaded := fixture.requestOn(other, http.MethodPut, path, admin, segment); uploaded.Code != http.StatusOK {
		t.Fatalf("the mover's first file on the process that knew the repo as gone: %d %s", uploaded.Code, refusalOf(t, uploaded).GetCode())
	}
}

// The take row keeps the quota gate (owner decision 816): at the storage limit a migration's push that adds payload is
// refused as the push route refuses it, refusing nothing, while a recovery's re-seed of the same statement passes at
// the limit (QD-084).
func TestMigrateKeepsTheQuotaGate(t *testing.T) {
	fixture := newMigrateFixture(t)
	fixture.arriving()
	plan := fixture.kept()
	fixture.create(plan, "a")
	body := fixture.reseedBody(plan)
	fixture.check.quota.atLimit(connect.Id(fixture.check.networkId))
	recorder := fixture.migrate(body)
	if recorder.Code == http.StatusOK {
		t.Fatal("a migration at the limit committed")
	}
	if reply := refusalOf(t, recorder); reply.GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT || reply.GetQuota().GetLimitKey() != "storage" || reply.GetRecorded() {
		t.Fatalf("a migration at the limit answered %d %s %v recorded %v", recorder.Code, reply.GetCode(), reply.GetQuota(), reply.GetRecorded())
	}

	recovery := newReseedFixture(t)
	recovery.check.quota.atLimit(connect.Id(recovery.check.networkId))
	kept := recovery.kept()
	recovery.create(kept, "a")
	recovery.requireCommitted(recovery.reseed(recovery.reseedBody(kept)), 1)
}

// The same-id rule's server half (FS-132, FS-133): a destination takes a migration's history only into an arrival of
// the repo. One that holds the repo active refuses the take 404 NOT_FOUND and leaves its history as it was; one that
// never placed it answers 404 from the guard; a moved tombstone answers 409 MOVED naming its mode, to the take and to
// a recovery's re-seed alike.
func TestMigrateRefusesARepoTheDestinationDoesNotHoldArriving(t *testing.T) {
	fixture := newMigrateFixture(t)
	written := fixture.plan()
	fixture.create(written, "held")
	fixture.requireCommitted(fixture.push(written), 1)
	plan := fixture.kept()
	fixture.create(plan, "a")
	body := fixture.reseedBody(plan)
	requireRefusal(t, fixture.migrate(body), http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	if fixture.head().Version() != 1 {
		t.Fatalf("head at %d", fixture.head().Version())
	}
	fixture.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_MOVED, MigrationId: fixture.migrationId.Bytes(), MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND})
	recorder := fixture.migrate(body)
	requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	if refusalOf(t, recorder).GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_ISLAND {
		t.Fatalf("MOVED names %s", refusalOf(t, recorder).GetMovedTo())
	}
	// a recovery's re-seed of the tombstone, with sidecar.yml's reseed on, answers the same and takes nothing
	fixture.gate(true)
	recorder = fixture.reseed(body)
	requireRefusal(t, recorder, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	if refusalOf(t, recorder).GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_ISLAND || fixture.head().Version() != 1 {
		t.Fatalf("a re-seed of a moved repo: MOVED names %s, head at %d", refusalOf(t, recorder).GetMovedTo(), fixture.head().Version())
	}

	unplaced := newEvsFixture(t)
	repoId, admin := testId("unplaced"), testId("sidecar-a")
	unplaced.projectRepo(repoId, admin)
	recorder = unplaced.serve(http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/migrate", unplaced.token(admin, repoScope(repoId, "admin")), nil)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("an unplaced repo: %d", recorder.Code)
	}
}

// 5c's recheck of a migration's take: the attempt goes on only while repo/ is still the open arrival that admitted
// it, under the same valid migration id. A replacement arrival, an arrival with no valid migration id on either side,
// and an arrival activated or completed under the attempt are refused 503 UNAVAILABLE, recording nothing, and the
// retry meets the route's own answer (404 for an active repo, 409 MOVED naming the mode for a moved one). A recovery's
// re-seed of an active repo is unaffected.
func TestMigrationReseedRepoRecheckRequiresTheSameArrival(t *testing.T) {
	arrival := &protocol.EvsRepoObject{
		Format:      sidecar.EvsRepoFormat1,
		State:       protocol.EvsRepoState_EVS_REPO_ARRIVING,
		MigrationId: testId("first migration").Bytes(),
	}
	attempt := &pushAttempt{reseed: &reseedAttempt{arrival: arrival}}
	view := &PushView{Repo: cloneEvsRepoObject(arrival), InstanceFormat: sidecar.EvsRepoFormat1}
	if refusal := attempt.checkReseedRepo(view); refusal != nil {
		t.Fatalf("the admitted arrival was refused: %v", refusal)
	}
	requireRefusedUnrecorded := func(refusal *EvsCheckRefusal, what string) {
		t.Helper()
		if refusal == nil || refusal.Code != protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE || refusal.Fate != EvsRefusalNothing {
			t.Fatalf("%s must be refused 503 without a recorded outcome: %v", what, refusal)
		}
	}
	for _, invalidId := range [][]byte{nil, {1}, make([]byte, len(sidecar.Id{}))} {
		invalid := cloneEvsRepoObject(arrival)
		invalid.MigrationId = invalidId
		for _, pair := range [][2]*protocol.EvsRepoObject{{arrival, invalid}, {invalid, arrival}, {invalid, invalid}} {
			check := &pushAttempt{reseed: &reseedAttempt{arrival: pair[0]}}
			refusal := check.checkReseedRepo(&PushView{Repo: pair[1], InstanceFormat: sidecar.EvsRepoFormat1})
			requireRefusedUnrecorded(refusal, fmt.Sprintf("an arrival with migration id bytes of length %d", len(invalidId)))
		}
	}

	view.Repo.MigrationId = testId("next migration").Bytes()
	requireRefusedUnrecorded(attempt.checkReseedRepo(view), "a replacement arrival")

	view.Repo.State = protocol.EvsRepoState_EVS_REPO_ACTIVE
	view.Repo.MigrationId = nil
	requireRefusedUnrecorded(attempt.checkReseedRepo(view), "an arrival activated under the attempt")
	recovery := &pushAttempt{reseed: &reseedAttempt{}}
	if refusal := recovery.checkReseedRepo(view); refusal != nil {
		t.Fatalf("an ordinary recovery of the active repo was refused: %v", refusal)
	}

	view.Repo.State = protocol.EvsRepoState_EVS_REPO_MOVED
	view.Repo.MigrationId = arrival.GetMigrationId()
	view.Repo.MovedTo = protocol.EvsStoreMode_EVS_STORE_ISLAND
	requireRefusedUnrecorded(attempt.checkReseedRepo(view), "an arrival completed under the attempt")
}

// The take row's gate refuses an arrival whose repo/ names no valid migration id, which the place row never writes:
// a store's fault, 503 UNAVAILABLE before the call's body is judged, nothing recorded and nothing committed, a
// well-formed push included.
func TestMigrateRefusesAnArrivalWithNoValidMigrationId(t *testing.T) {
	fixture := newMigrateFixture(t)
	plan := fixture.kept()
	fixture.create(plan, "a")
	body := fixture.reseedBody(plan)
	for _, invalidId := range [][]byte{nil, make([]byte, len(sidecar.Id{}))} {
		fixture.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ARRIVING, MigrationId: invalidId})
		for _, call := range []*protocol.EvsReseedRequest{{}, body} {
			recorder := fixture.migrate(call)
			requireRefusal(t, recorder, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
			if refusalOf(t, recorder).GetRecorded() {
				t.Fatalf("an arrival with migration id bytes of length %d was recorded", len(invalidId))
			}
		}
	}
	if head := fixture.head(); !head.Absent() {
		t.Fatalf("an arrival with no valid migration id took version %d", head.Version())
	}
	// the same push commits once the arrival names its migration
	fixture.arriving()
	fixture.requireCommitted(fixture.migrate(body), 1)
}

func TestMigrateFilesAndServesTheSignedBoundary(t *testing.T) {
	fixture := newMigrateFixture(t)
	fixture.arriving()
	check := fixture.check
	plan := fixture.kept()
	fixture.create(plan, "a")
	fixture.requireCommitted(fixture.migrate(fixture.reseedBody(plan)), 1)
	head := fixture.head()
	genesis := sha256.Sum256([]byte("source Genesis"))
	args := sidecar.EvsMovedArgs{
		RepoId: check.repoId, RefId: check.refId, Version: head.Version(), Chain: [sha256.Size]byte(head.Head.GetChain()),
		MigrationId: fixture.migrationId, SourceGenesisSha256: genesis[:],
	}
	sign := func(args *sidecar.EvsMovedArgs) []byte {
		signed, err := sidecar.SignEvsMoved(sidecar.EvsMovedSign(checkTestSign(check.otherKey, check.otherId)), args)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	post := func(body *protocol.EvsMigrateRequest) *httptest.ResponseRecorder {
		return fixture.call(fixture.token(fixture.adminId, "admin"), http.MethodPost, "/migrate", body)
	}
	invalid := protocol.EvsRefusalCode_EVS_REFUSAL_INVALID
	boundary := sign(&args)
	requireRefusal(t, post(&protocol.EvsMigrateRequest{Moved: []byte("invalid")}), http.StatusBadRequest, invalid)
	requireRefusal(t, post(&protocol.EvsMigrateRequest{Moved: boundary}), http.StatusBadRequest, invalid)
	fixture.appendState(check.signingKey, []sidecar.Id{check.signerId, check.otherId}, check.otherId)
	requireRefusal(t, post(&protocol.EvsMigrateRequest{Moved: boundary, Slot: []byte("slot")}), http.StatusBadRequest, invalid)
	wrongMigration := args
	wrongMigration.MigrationId = testId("another migration")
	requireRefusal(t, post(&protocol.EvsMigrateRequest{Moved: sign(&wrongMigration)}), http.StatusBadRequest, invalid)
	wrongHead := args
	wrongHead.Version++
	stale := protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE
	requireRefusal(t, post(&protocol.EvsMigrateRequest{Moved: sign(&wrongHead)}), http.StatusConflict, stale)
	if stored := fixture.engine.readReseedStatement(fixture.ctx, fixture.cluster, check.repoId, check.refId); len(stored) != 0 {
		t.Fatal("a refused boundary was stored")
	}

	// An equivalent signed body can arrive in different envelope bytes. Keep the original envelope in the store.
	retry := protowire.AppendTag(bytes.Clone(boundary), 100, protowire.VarintType)
	retry = protowire.AppendVarint(retry, 1)
	for _, signed := range [][]byte{boundary, boundary, retry} {
		fixture.requireCommitted(post(&protocol.EvsMigrateRequest{Moved: signed}), head.Version())
	}
	otherGenesis := sha256.Sum256([]byte("another source Genesis"))
	otherBoundary := args
	otherBoundary.SourceGenesisSha256 = otherGenesis[:]
	requireRefusal(t, post(&protocol.EvsMigrateRequest{Moved: sign(&otherBoundary)}), http.StatusConflict, stale)

	fixture.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
	for _, pin := range []uint64{0, head.Version()} {
		request := &protocol.EvsReadRequest{RefId: check.refId.Bytes(), PinVersion: pin, Fresh: true}
		reply := fixture.read(fixture.token(check.signerId), request)
		if len(reply.objects) != 1 || reply.objects[0].GetKind() != protocol.EvsReadObjectKind_EVS_READ_OBJECT_RESEED ||
			!bytes.Equal(reply.objects[0].GetBody(), boundary) {
			t.Fatalf("pin %d: the read did not carry the signed boundary", pin)
		}
	}
}

// The place row: PUT ?migration= places the repo arriving under the migration, its retry answering 200; a second
// migration's place of an arriving repo is refused 409 REPO_PLACED; activation turns the arrival active once its group
// stands, clearing the migration; a move back up turns a moved tombstone arriving again under a new migration
// (QD-1559), never under the one that moved it; and a ?migration= that is no id is 400.
func TestMigratePlacesTheRepoArrivingAndActivatesIt(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.projectRepo(repoId, admin)
	migrationId := testId("migration")
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId)
	token := fixture.token(admin, repoScope(repoId, "admin"))
	requireRefusal(t, fixture.serve(http.MethodPut, path+"?migration=nothex", token, nil), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	for i := 0; i < 2; i += 1 {
		if recorder := fixture.serve(http.MethodPut, path+"?migration="+sidecar.EvsKeyId(migrationId), token, nil); recorder.Code != http.StatusOK {
			t.Fatalf("place %d: %d (%s)", i, recorder.Code, refusalOf(t, recorder).GetCode())
		}
	}
	object := fixture.repoObject(repoId)
	if object.GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING || sidecar.Id(object.GetMigrationId()) != migrationId {
		t.Fatalf("placed %s under %x", object.GetState(), object.GetMigrationId())
	}
	requireRefusal(t, fixture.serve(http.MethodPut, path+"?migration="+sidecar.EvsKeyId(testId("another")), token, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	requireRefusal(t, fixture.serve(http.MethodGet, path, token, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)

	fixture.formGroup(repoId, testId("group"), true)
	if status := fixture.lifecycle(http.MethodPost, repoId, "/activate", admin); status != http.StatusOK {
		t.Fatalf("activate: %d", status)
	}
	if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || len(object.GetMigrationId()) != 0 {
		t.Fatalf("activated %s under %x", object.GetState(), object.GetMigrationId())
	}
	// an active repo is no arrival: the same-id rule moves into it only by the write queue
	requireRefusal(t, fixture.serve(http.MethodPut, path+"?migration="+sidecar.EvsKeyId(migrationId), token, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)

	// moved out, then back up
	move := func(to protocol.EvsRepoState, movedTo protocol.EvsStoreMode) int {
		body, _ := proto.Marshal(&protocol.EvsMoveRequest{MigrationId: migrationId.Bytes(), To: to, MovedTo: movedTo})
		return fixture.serve(http.MethodPost, path+"/move", token, body).Code
	}
	if status := move(protocol.EvsRepoState_EVS_REPO_MOVING, 0); status != http.StatusOK {
		t.Fatalf("moving: %d", status)
	}
	fixture.proveMove(repoId, admin, migrationId)
	if status := move(protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsStoreMode_EVS_STORE_NETWORK); status != http.StatusOK {
		t.Fatalf("moved: %d", status)
	}
	requireRefusal(t, fixture.serve(http.MethodPut, path+"?migration="+sidecar.EvsKeyId(migrationId), token, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	backUp := testId("back up")
	if recorder := fixture.serve(http.MethodPut, path+"?migration="+sidecar.EvsKeyId(backUp), token, nil); recorder.Code != http.StatusOK {
		t.Fatalf("back up: %d (%s)", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	if object := fixture.repoObject(repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING || sidecar.Id(object.GetMigrationId()) != backUp || object.GetMovedTo() != 0 {
		t.Fatalf("back up left %s under %x to %s", object.GetState(), object.GetMigrationId(), object.GetMovedTo())
	}
}
