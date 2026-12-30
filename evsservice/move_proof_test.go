package evsservice

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A row that a mover proves: a ref at its version, or an object and its size.
type moveProofRow struct {
	key   string
	count uint64
	refId sidecar.Id
	chain [32]byte
}

// The rows of a repo in their keys' order, from what its store's own routes list.
func moveProofRows(t *testing.T, refs []*protocol.EvsHeadSummary, objects []*protocol.EvsListedObject) []moveProofRow {
	t.Helper()
	rows := []moveProofRow{}
	for _, ref := range refs {
		refId, err := sidecar.IdFromBytes(ref.GetRefId())
		if err != nil {
			t.Fatal(err)
		}
		if 0 < ref.GetVersion() {
			rows = append(rows, moveProofRow{key: sidecar.EvsMoveProofRefKey(refId), count: ref.GetVersion(), refId: refId, chain: [32]byte(ref.GetChain())})
		}
	}
	for _, object := range objects {
		if sidecar.EvsMoveProofHasRow(object.GetKey()) {
			rows = append(rows, moveProofRow{key: object.GetKey(), count: object.GetByteCount()})
		}
	}
	slices.SortFunc(rows, func(a moveProofRow, b moveProofRow) int { return strings.Compare(a.key, b.key) })
	return rows
}

// The request of a run over rows, after after, to through.
func moveProofRequest(repoId sidecar.Id, migrationId sidecar.Id, after string, through string, rows []moveProofRow, unnamed ...string) *protocol.EvsMoveProofRequest {
	fold := sidecar.NewEvsMoveProofFold(repoId, migrationId, after)
	for _, row := range rows {
		if strings.HasPrefix(row.key, sidecar.EvsMoveProofHeadPrefix) {
			fold.AddRef(row.refId, row.count, row.chain)
		} else {
			fold.AddObject(row.key, row.count)
		}
	}
	digest := fold.Digest()
	return &protocol.EvsMoveProofRequest{
		MigrationId: migrationId.Bytes(), After: after, Through: through, ObjectCount: fold.Count(), Sha256: digest[:], Unnamed: unnamed,
	}
}

func moveProofReply(t *testing.T, recorder *httptest.ResponseRecorder) *protocol.EvsMoveProofReply {
	t.Helper()
	if recorder.Code != http.StatusOK {
		t.Fatalf("a proof: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	reply := &protocol.EvsMoveProofReply{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

// Proves a moving repo whole, as its mover does before the completion.
func (self *evsFixture) proveMove(repoId sidecar.Id, admin sidecar.Id, migrationId sidecar.Id) {
	self.t.Helper()
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId)
	token := self.token(admin, repoScope(repoId, "admin"))
	recorder := self.serve(http.MethodGet, path+"/refs", token, nil)
	refs := &protocol.EvsRefsReply{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), refs); err != nil || recorder.Code != http.StatusOK {
		self.t.Fatalf("the refs: %d %v", recorder.Code, err)
	}
	rows := moveProofRows(self.t, refs.GetRefs(), self.listObjects(repoId, admin, 1000))
	reply := moveProofReply(self.t, self.serve(http.MethodPost, path+"/move/proof", token, mustMarshal(self.t, moveProofRequest(repoId, migrationId, "", "", rows))))
	if !reply.GetWhole() || reply.GetDiffers() {
		self.t.Fatalf("the whole proof answered %v", reply)
	}
}

// The rows of the fixture's repo now.
func (self *migrateFixture) proofRows() []moveProofRow {
	self.t.Helper()
	recorder := self.call(self.token(self.check.signerId), http.MethodGet, "/refs", nil)
	refs := &protocol.EvsRefsReply{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), refs); err != nil || recorder.Code != http.StatusOK {
		self.t.Fatalf("the refs: %d %v", recorder.Code, err)
	}
	return moveProofRows(self.t, refs.GetRefs(), self.listObjects(self.token(self.adminId, "admin"), 1000))
}

func (self *migrateFixture) prove(request *protocol.EvsMoveProofRequest) *httptest.ResponseRecorder {
	self.t.Helper()
	return self.call(self.token(self.adminId, "admin"), http.MethodPost, "/move/proof", request)
}

// Proves the fixture's moving repo whole.
func (self *migrateFixture) proveMove() {
	self.t.Helper()
	if reply := moveProofReply(self.t, self.prove(moveProofRequest(self.check.repoId, self.migrationId, "", "", self.proofRows()))); !reply.GetWhole() {
		self.t.Fatalf("the whole proof answered %v", reply)
	}
}

// The frees that are queued for the fixture's repo.
func (self *migrateFixture) freesQueued() int {
	count := 0
	for _, request := range self.host.Tasks.Pending() {
		if freedId, _, _, err := ParseEvsShredArgs(request.Args); err == nil && request.Name == EvsShredTaskName && freedId == self.check.repoId {
			count += 1
		}
	}
	return count
}

// A repo leaves the hosted store for one of the network's own only once its mover has proven every row of it. Whatever is
// wrong in the proof, one row missing, one too many, a size or a chain, leaves the repo moving with nothing freed; so does
// a completion that calls the other store hosted. A proof in runs goes on from where it stood, and only its end is whole.
func TestMoveIsCompleteOnlyOnceItsMoverHasProvenEveryRow(t *testing.T) {
	fixture := newMigrateFixture(t)
	first := fixture.plan()
	fixture.create(first, "a")
	fixture.requireCommitted(fixture.push(first), 1)
	repoId, migrationId := fixture.check.repoId, fixture.migrationId
	segmentCluster, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	for key, cluster := range map[string]sidecar.BlobCluster{SlotKey(repoId, testId("a slot")): fixture.cluster, SegmentKey(repoId, [32]byte{1}): segmentCluster} {
		if _, err := cluster.PutIfNoneMatch(fixture.ctx, key, []byte("ciphertext"), nil); err != nil {
			t.Fatal(err)
		}
	}
	rows := fixture.proofRows()
	if len(rows) != 3 || !strings.HasPrefix(rows[0].key, sidecar.EvsMoveProofHeadPrefix) {
		t.Fatalf("the repo has the rows %v", rows)
	}
	// nothing is proven of a repo in use
	requireRefusal(t, fixture.prove(moveProofRequest(repoId, migrationId, "", "", rows)), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	if recorder := fixture.move(migrationId, protocol.EvsRepoState_EVS_REPO_MOVING, 0); recorder.Code != http.StatusOK {
		t.Fatalf("the cut-over: %d", recorder.Code)
	}
	unproven := func(after string) {
		t.Helper()
		for _, movedTo := range []protocol.EvsStoreMode{
			protocol.EvsStoreMode_EVS_STORE_NETWORK, protocol.EvsStoreMode_EVS_STORE_ISLAND, protocol.EvsStoreMode_EVS_STORE_HOSTED,
		} {
			requireRefusal(t, fixture.move(migrationId, protocol.EvsRepoState_EVS_REPO_MOVED, movedTo), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
		}
		if object := fixture.repoObject(); object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING || object.GetMoveProof().GetWhole() ||
			object.GetMoveProof().GetThrough() != after {
			t.Fatalf("an unproven repo is %s, proven %v", object.GetState(), object.GetMoveProof())
		}
		if frees := fixture.freesQueued(); frees != 0 {
			t.Fatalf("%d frees queued for a repo that nothing proves", frees)
		}
	}
	unproven("")
	last := len(rows) - 1
	changed := func(i int, change func(row *moveProofRow)) []moveProofRow {
		wrong := slices.Clone(rows)
		change(&wrong[i])
		return wrong
	}
	for name, wrong := range map[string][]moveProofRow{
		"no row":         {},
		"no ref":         rows[1:],
		"no last object": rows[:last],
		"one too many":   append(slices.Clone(rows), moveProofRow{key: "slot/" + sidecar.EvsKeyId(testId("no such slot")), count: 1}),
		"another size":   changed(last, func(row *moveProofRow) { row.count += 1 }),
		"an older ref":   changed(0, func(row *moveProofRow) { row.count += 1 }),
		"another chain":  changed(0, func(row *moveProofRow) { row.chain[31] ^= 1 }),
	} {
		if reply := moveProofReply(t, fixture.prove(moveProofRequest(repoId, migrationId, "", "", wrong))); !reply.GetDiffers() || reply.GetWhole() {
			t.Fatalf("%s: a wrong proof answered %v", name, reply)
		}
		unproven("")
	}
	// the right rows under another move's id prove nothing of this one
	requireRefusal(t, fixture.prove(moveProofRequest(repoId, testId("another migration"), "", "", rows)), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	// a ref is never a row that may be left out
	requireRefusal(t, fixture.prove(moveProofRequest(repoId, migrationId, "", "", rows[1:], rows[0].key)), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	unproven("")

	// in two runs, the first sent twice as after a lost answer
	through := rows[0].key
	for range 2 {
		if reply := moveProofReply(t, fixture.prove(moveProofRequest(repoId, migrationId, "", through, rows[:1]))); reply.GetThrough() != through || reply.GetWhole() || reply.GetDiffers() {
			t.Fatalf("the first run answered %v", reply)
		}
		unproven(through)
	}
	if reply := moveProofReply(t, fixture.prove(moveProofRequest(repoId, migrationId, through, "", rows[1:]))); !reply.GetWhole() {
		t.Fatalf("the last run answered %v", reply)
	}
	if recorder := fixture.move(migrationId, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsStoreMode_EVS_STORE_NETWORK); recorder.Code != http.StatusOK {
		t.Fatalf("the completion of a proven repo: %d", recorder.Code)
	}
	if object := fixture.repoObject(); object.GetState() != protocol.EvsRepoState_EVS_REPO_MOVED || fixture.freesQueued() == 0 {
		t.Fatalf("a proven repo is %s with %d frees", object.GetState(), fixture.freesQueued())
	}
}

// The purge goes on in a stopped repo (§11.13), so a slot or segment that no version names any more goes at a time that the
// mover can't know. It names such keys beside the run, and the proof is the same whether this store still has them or not.
func TestAProofPassesOverWhatThePurgeTakesMeanwhile(t *testing.T) {
	for _, purged := range []bool{false, true} {
		fixture := newMigrateFixture(t)
		fixture.commitWithSlot("a", 1, "a")
		slotId := fixture.commitWithSlot("b", 1, "b")
		repoId, migrationId := fixture.check.repoId, fixture.migrationId
		if recorder := fixture.move(migrationId, protocol.EvsRepoState_EVS_REPO_MOVING, 0); recorder.Code != http.StatusOK {
			t.Fatalf("the cut-over: %d", recorder.Code)
		}
		rows, key := fixture.proofRows(), "slot/"+sidecar.EvsKeyId(slotId)
		without := slices.DeleteFunc(slices.Clone(rows), func(row moveProofRow) bool { return row.key == key })
		if len(without) != len(rows)-1 {
			t.Fatalf("the repo has the rows %v", rows)
		}
		if purged {
			if err := fixture.cluster.Delete(fixture.ctx, SlotKey(repoId, slotId)); err != nil {
				t.Fatal(err)
			}
		} else if reply := moveProofReply(t, fixture.prove(moveProofRequest(repoId, migrationId, "", "", without))); !reply.GetDiffers() {
			t.Fatalf("a slot that the mover says nothing of: %v", reply)
		}
		if reply := moveProofReply(t, fixture.prove(moveProofRequest(repoId, migrationId, "", "", without, key))); !reply.GetWhole() || reply.GetDiffers() {
			t.Fatalf("purged %t: %v", purged, reply)
		}
	}
}

// A move that is taken back leaves no proof behind: what is written afterwards has to be proven too, also under the same
// move's id.
func TestMoveTakenBackHasProvenNothing(t *testing.T) {
	fixture := newMigrateFixture(t)
	first := fixture.plan()
	fixture.create(first, "a")
	fixture.requireCommitted(fixture.push(first), 1)
	move := func(to protocol.EvsRepoState) {
		t.Helper()
		if recorder := fixture.move(fixture.migrationId, to, 0); recorder.Code != http.StatusOK {
			t.Fatalf("%s: %d", to, recorder.Code)
		}
	}
	move(protocol.EvsRepoState_EVS_REPO_MOVING)
	old := fixture.proofRows()
	fixture.proveMove()
	move(protocol.EvsRepoState_EVS_REPO_ACTIVE)
	if proof := fixture.repoObject().GetMoveProof(); proof != nil {
		t.Fatalf("a repo in use again keeps the proof %v", proof)
	}
	second := fixture.plan()
	fixture.create(second, "b")
	fixture.requireCommitted(fixture.push(second), 2)
	move(protocol.EvsRepoState_EVS_REPO_MOVING)
	complete := func() *httptest.ResponseRecorder {
		return fixture.move(fixture.migrationId, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsStoreMode_EVS_STORE_NETWORK)
	}
	requireRefusal(t, complete(), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	if reply := moveProofReply(t, fixture.prove(moveProofRequest(fixture.check.repoId, fixture.migrationId, "", "", old))); !reply.GetDiffers() {
		t.Fatalf("the rows from before the last write answered %v", reply)
	}
	requireRefusal(t, complete(), http.StatusTooManyRequests, protocol.EvsRefusalCode_EVS_REFUSAL_BUSY)
	fixture.proveMove()
	if recorder := complete(); recorder.Code != http.StatusOK {
		t.Fatalf("the completion of a proven repo: %d", recorder.Code)
	}
}

// A request that read its rows before the repo was opened and cut again proves nothing of the new cut, also under the same
// move's id.
func TestAProofIsOfTheCutThatItsRowsWereReadIn(t *testing.T) {
	migrationId := testId("migration")
	next := &protocol.EvsMoveProof{MigrationId: migrationId.Bytes(), Whole: true}
	for cutMs, proves := range map[int64]bool{1000: true, 2000: false} {
		read := &EvsRepoRead{Object: &protocol.EvsRepoObject{
			State: protocol.EvsRepoState_EVS_REPO_MOVING, MigrationId: migrationId.Bytes(), StateMs: cutMs,
		}}
		object, err := decideMoveProof(migrationId, 1000, "", next)(read)
		if proves != (err == nil) || proves != object.GetMoveProof().GetWhole() {
			t.Fatalf("a proof of the cut at 1000 on the one at %d: %v, %v", cutMs, object, err)
		}
	}
}
