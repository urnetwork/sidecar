package evsservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

type mergeArrivalFixture struct {
	*migrateFixture
	genesis [sha256.Size]byte
	token   string
	groupId sidecar.Id
	// the merge entry of the arrival's log in the network's own, nil for none
	entry *sidecar.ConfigHostedMerge
	// the devices whose hosted designation stands, and the Owners' ones
	designated []sidecar.Id
	owners     []sidecar.Id
	// the devices that may have kept a store of their own
	storing []sidecar.Id
}

// The fixture's newest state with its merge entry.
type mergeArrivalTestView struct {
	*sidecartest.FakeGkmAuthView
	world *mergeArrivalFixture
}

func (self *mergeArrivalTestView) HostedStorageSources() []sidecar.ConfigIndexer {
	return (&hostedStorageTestView{sidecarIds: self.world.designated}).HostedStorageSources()
}

func (self *mergeArrivalTestView) OwnersOwnDevice(sidecarId sidecar.Id, at time.Time) bool {
	return slices.Contains(self.world.owners, sidecarId)
}

func (self *mergeArrivalTestView) BringsOwnStore(sidecarId sidecar.Id, at time.Time) bool {
	return slices.Contains(self.world.storing, sidecarId)
}

func (self *mergeArrivalFixture) View(networkId sidecar.Id) (sidecar.GkmAuthView, EvsAuthAnswer) {
	if networkId != self.check.networkId {
		return nil, EvsAuthUnknown
	}
	return &mergeArrivalTestView{FakeGkmAuthView: self.check.auth, world: self}, EvsAuthAllowed
}

// The entry names the copy as it stands, unless the test names repos itself.
func (self *mergeArrivalTestView) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (sidecar.ConfigHostedMerge, bool) {
	if self.world.entry == nil || self.world.entry.SourceGenesisSha256 != sourceGenesisSha256 {
		return sidecar.ConfigHostedMerge{}, false
	}
	entry := *self.world.entry
	if entry.Repos == nil {
		entry.Repos = []sidecar.ConfigHostedMergeRepo{self.world.brought()}
	}
	return entry, true
}

func newMergeArrivalFixture(t *testing.T) *mergeArrivalFixture {
	fixture := newMigrateFixture(t)
	check := fixture.check
	world := &mergeArrivalFixture{
		migrateFixture: fixture,
		genesis:        sha256.Sum256([]byte("other signed Genesis")),
		token:          fixture.pushFixture.token(fixture.adminId, "admin"),
		groupId:        testId("group held by the destination"),
	}
	world.entry = &sidecar.ConfigHostedMerge{
		SourceGenesisSha256: world.genesis, SidecarId: fixture.adminId, MigrationId: fixture.migrationId, At: 1,
	}
	world.designated, world.owners = []sidecar.Id{fixture.adminId}, []sidecar.Id{fixture.adminId}
	fixture.engine.deps.GateViews = world
	// its own device placed the copy
	place := &sidecar.EvsRepoPlace{ClusterId: "meta-1", CreatorSidecarId: fixture.adminId}
	placeBytes, err := place.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	info, err := fixture.cluster.Head(fixture.ctx, sidecar.EvsPlaceKey(check.repoId))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.cluster.PutIfMatch(fixture.ctx, sidecar.EvsPlaceKey(check.repoId), info.Etag, placeBytes, nil); err != nil {
		t.Fatal(err)
	}
	fixture.engine.places.Remember(check.repoId, place)
	fixture.putRepoObject(&protocol.EvsRepoObject{
		State: protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, MigrationId: fixture.migrationId.Bytes(),
		MigrationSourceGenesis: world.genesis[:],
	})
	fixture.appendState(check.signingKey, []sidecar.Id{check.signerId, check.otherId}, check.otherId)
	object, err := fixture.cluster.Get(fixture.ctx, sidecar.GkmGenerationPath(check.groupId, 1))
	if err != nil {
		t.Fatal(err)
	}
	gen, err := readAllLimited(object, fixture.settings.GenerationRecordMaxByteCount)
	object.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	ladder := sidecar.NewGkmMovedLadderFold(check.repoId)
	if err := ladder.Add(gen); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.cluster.PutIfNoneMatch(fixture.ctx, sidecar.GkmGenerationPath(world.groupId, 1), gen, nil); err != nil {
		t.Fatal(err)
	}
	world.putGroupForm(ladder.Digest())
	return world
}

// Sets the signed GKM fixture's authorization pin independently of the ref witness under test.
func (self *mergeArrivalFixture) putGroupForm(digest [sha256.Size]byte) {
	t := self.t
	t.Helper()
	check := self.check
	move := &sidecar.GkmMovedLadder{
		MigrationId: self.migrationId, SourceGenesis: self.genesis, Digest: digest, Cause: sidecar.GkmCauseRemove,
	}
	form, err := proto.Marshal(&protocol.GroupForm{
		RepoId: check.repoId.Bytes(), GroupId: self.groupId.Bytes(), PreviousGroupId: check.groupId.Bytes(),
		Generation: 1, Auth: check.auth.Pin(), Moved: move.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	witness, err := checkTestSign(check.otherKey, self.adminId)("group-form", bridge.SignedType_SIGNED_GROUP_FORM, form, nil)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(witness)
	if err != nil {
		t.Fatal(err)
	}
	key := evsGkmFormPrefix(check.repoId) + keyNumber(1)
	info, err := self.cluster.Head(self.ctx, key)
	if errors.Is(err, sidecar.ErrBlobNotFound) {
		_, err = self.cluster.PutIfNoneMatch(self.ctx, key, signed, nil)
	} else if err == nil {
		_, err = self.cluster.PutIfMatch(self.ctx, key, info.Etag, signed, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// Renews only the GKM fixture's authorization so the test can isolate pruning of the independently signed ref.
func (self *mergeArrivalFixture) retainGroupForm() {
	self.t.Helper()
	object, err := self.cluster.Get(self.ctx, sidecar.GkmGenerationPath(self.groupId, 1))
	if err != nil {
		self.t.Fatal(err)
	}
	raw, err := readAllLimited(object, self.settings.GenerationRecordMaxByteCount)
	object.Body.Close()
	if err != nil {
		self.t.Fatal(err)
	}
	ladder := sidecar.NewGkmMovedLadderFold(self.check.repoId)
	if err := ladder.Add(raw); err != nil {
		self.t.Fatal(err)
	}
	self.putGroupForm(ladder.Digest())
}

func (self *mergeArrivalFixture) sourceOnlyPush(refId sidecar.Id, baseVersion uint64, baseChain [sha256.Size]byte) *protocol.EvsMigrateRequest {
	plan := self.kept()
	plan.RefId = refId
	plan.BaseVersion, plan.BaseChain = baseVersion, baseChain
	plan.Auth = &bridge.AuthPin{Version: 123, Chain: bytes.Repeat([]byte{7}, sha256.Size)}
	plan.SignerSidecarId = testId("device only the source log admits")
	self.create(plan, fmt.Sprintf("path-%d", baseVersion))
	body := self.signedBody(plan, self.check.signingKey, plan.SignerSidecarId)
	return &protocol.EvsMigrateRequest{Statement: body.GetStatement(), Payload: body.GetPayload()}
}

func (self *mergeArrivalFixture) take(body *protocol.EvsMigrateRequest) *httptest.ResponseRecorder {
	return self.call(self.token, http.MethodPost, "/migrate?migration="+sidecar.EvsKeyId(self.migrationId), body)
}

// The copy's own device files what it expects, and opens it.
func (self *mergeArrivalFixture) activate() *httptest.ResponseRecorder {
	path := self.activationPath(self.activationDigest())
	if filed := self.call(self.token, http.MethodPut, path, nil); filed.Code != http.StatusOK {
		return filed
	}
	return self.call(self.token, http.MethodPost, path, nil)
}

// A device opens the copy of the merge by what evs holds.
func (self *mergeArrivalFixture) openHeld(token string, moveId sidecar.Id) *httptest.ResponseRecorder {
	return self.call(token, http.MethodPost, "/activate/migration?migration="+sidecar.EvsKeyId(moveId)+"&expect="+sidecar.EvsMergeActivationHeld, nil)
}

// Whole arrivals use the whole-continuation activation policy.
func (self *mergeArrivalFixture) activateWhole() *httptest.ResponseRecorder {
	return self.call(self.token, http.MethodPost, "/activate", nil)
}

// The test's expected cut-over covers the known committed ref and the signed fixture form.
func (self *mergeArrivalFixture) activationDigest() [sha256.Size]byte {
	self.t.Helper()
	brought := self.brought()
	return sidecar.EvsMergeActivationDigest(brought.RepoId, self.migrationId, self.genesis, brought.RefsSha256, brought.GroupFormSha256)
}

// The copy as its own device would file it: the known committed ref and the signed fixture form.
func (self *mergeArrivalFixture) brought() sidecar.ConfigHostedMergeRepo {
	self.t.Helper()
	repoId := self.check.repoId
	_, form, err := evsNewestGroupForm(self.ctx, self.cluster, repoId,
		self.settings.ShredListPageCount, self.settings.GenerationRecordMaxByteCount)
	if err != nil {
		self.t.Fatal(err)
	}
	return sidecar.ConfigHostedMergeRepo{RepoId: repoId, RefsSha256: self.movedRefs().Digest(), GroupFormSha256: sha256.Sum256(form)}
}

func (self *mergeArrivalFixture) movedRefs() *sidecar.EvsMovedRefs {
	refs := sidecar.NewEvsMovedRefs(self.check.repoId)
	if head := self.head(); head.Version() != 0 {
		refs.Add(self.check.refId, head.Version(), [sha256.Size]byte(head.Head.GetChain()))
	}
	return refs
}

// The exact migration activation or receipt check.
func (self *mergeArrivalFixture) activationPath(digest [sha256.Size]byte) string {
	return "/activate/migration?migration=" + sidecar.EvsKeyId(self.migrationId) + "&expect=" + hex.EncodeToString(digest[:])
}

func (self *mergeArrivalFixture) fileBoundary(sourceGenesis []byte) []byte {
	self.t.Helper()
	proof, _ := self.movedRefs().Proof(self.check.refId)
	return self.boundaryProvenBy(sourceGenesis, proof)
}

// The boundary of the known committed ref with a proof of the test's choice.
func (self *mergeArrivalFixture) boundaryProvenBy(sourceGenesis []byte, proof *protocol.EvsMerkleProof) []byte {
	self.t.Helper()
	head := self.head()
	signed, err := sidecar.SignEvsMoved(sidecar.EvsMovedSign(checkTestSign(self.check.otherKey, self.adminId)), &sidecar.EvsMovedArgs{
		RepoId: self.check.repoId, RefId: self.check.refId, Version: head.Version(), Chain: [sha256.Size]byte(head.Head.GetChain()),
		MigrationId: self.migrationId, SourceGenesisSha256: sourceGenesis, Auth: self.check.auth.Pin(), RefsProof: proof,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return signed
}

func TestMigrateMergeTakesSourceOnlyHistoryAndRequiresItsBoundary(t *testing.T) {
	world := newMergeArrivalFixture(t)
	body := world.sourceOnlyPush(world.check.refId, 0, sidecar.EvsChainStart(world.check.repoId, world.check.refId))
	requireRefusal(t, world.call(world.token, http.MethodPost, "/migrate", body), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	world.requireCommitted(world.take(body), 1)
	if head := world.head(); head.Head.GetAuth() != nil {
		t.Fatal("the destination inherited the source's authorization fence")
	}
	requireRefusal(t, world.call(world.token, http.MethodGet, "/refs", nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	requireRefusal(t, world.call(world.token, http.MethodPost, "/activate", nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		t.Fatalf("incomplete activation stopped replay from %s", state)
	}
	wrongGenesis := sha256.Sum256([]byte("another source"))
	requireRefusal(t, world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(wrongGenesis[:])}), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	boundary := world.fileBoundary(world.genesis[:])
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: boundary}), 1)
	world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId, world.check.otherId}, world.adminId)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	for range 2 {
		if recorder := world.activate(); recorder.Code != http.StatusOK {
			t.Fatalf("activate: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
		}
	}
	repo := world.repoObject()
	if repo.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || len(repo.GetMigrationSourceGenesis()) != 0 || repo.GetMovedGkmFloor() != 1 {
		t.Fatalf("activation left %v", repo)
	}
	read := world.read(world.token, &protocol.EvsReadRequest{RefId: world.check.refId.Bytes(), Fresh: true})
	if len(read.objects) != 1 || !bytes.Equal(read.objects[0].GetBody(), boundary) {
		t.Fatal("the active ref did not serve the signed boundary")
	}
	world.clock.Advance(2 * world.settings.PushFenceMargin)
	next := world.plan()
	world.create(next, "another")
	requireRefusal(t, world.push(next), http.StatusPreconditionFailed, protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED)
}

// A hidden copy from another log opens only while the entry stands that gives that very store over in this very move. One
// that is open already answers its mover again, whatever became of the entry.
func TestMigrateMergeOpensOnlyUnderItsEntry(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	standing := *world.entry
	otherMove, otherStore, ended := standing, standing, standing
	otherMove.MigrationId = testId("another move")
	otherStore.SourceGenesisSha256 = sha256.Sum256([]byte("another store"))
	ended.EndedAt = 2
	for name, entry := range map[string]*sidecar.ConfigHostedMerge{
		"no entry": nil, "another move's": &otherMove, "another store's": &otherStore, "an ended one": &ended,
	} {
		world.entry = entry
		requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
		if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
			t.Fatalf("%s moved the arrival to %s", name, state)
		}
	}
	world.entry = &standing
	if recorder := world.activate(); recorder.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	world.entry = &ended
	if recorder := world.activate(); recorder.Code != http.StatusOK {
		t.Fatalf("a retry after the end: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
}

// A copy opens as what the entry names it to be, and one whose repo the entry doesn't name stays closed: readers go by the
// entry for as long as the network lives (decision 1439).
func TestMigrateMergeOpensOnlyWhatItsEntryNames(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	otherRepo, otherRefs, otherForm := world.brought(), world.brought(), world.brought()
	otherRepo.RepoId = testId("another repo")
	otherRefs.RefsSha256[0] ^= 1
	otherForm.GroupFormSha256[0] ^= 1
	for name, repos := range map[string][]sidecar.ConfigHostedMergeRepo{
		"no repo": {}, "another repo": {otherRepo}, "other refs": {otherRefs}, "another form": {otherForm},
	} {
		world.entry.Repos = repos
		// the entry stands and never changes: STATEMENT_MISSING would have whoever opens it wait for ever
		requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
			t.Fatalf("an entry of %s moved the arrival to %s", name, state)
		}
	}
	world.entry.Repos = []sidecar.ConfigHostedMergeRepo{world.brought()}
	// the pins of the move may be gone by then: the entry has the exact copy
	current := world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId, world.check.otherId}, world.adminId)
	world.check.authLog.Retain(current.Pin().GetVersion())
	if recorder := world.activate(); recorder.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
}

// A ref's boundary proves the ref among all that move. Where another ref came since, its device files it again at the same
// head, and that one is kept; until then the copy stays closed, for its files would be unreadable once the device is gone.
func TestMigrateMergeKeepsTheProofThatCountsNow(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	earlier := world.movedRefs()
	earlier.Add(testId("a ref that went since"), 1, sha256.Sum256([]byte("its history")))
	stale, _ := earlier.Proof(refId)
	for name, proof := range map[string]*protocol.EvsMerkleProof{"no proof": nil, "a proof among other refs": stale} {
		world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.boundaryProvenBy(world.genesis[:], proof)}), 1)
		requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
		if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
			t.Fatalf("%s moved the arrival to %s", name, state)
		}
	}
	whole := world.fileBoundary(world.genesis[:])
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: whole}), 1)
	if recorder := world.activate(); recorder.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	read := world.read(world.token, &protocol.EvsReadRequest{RefId: refId.Bytes(), Fresh: true})
	if len(read.objects) != 1 || !bytes.Equal(read.objects[0].GetBody(), whole) {
		t.Fatal("the ref doesn't serve the proof that counts")
	}
}

// What a hidden copy opens as is filed before the merge entry, by its own device alone, and anew after each change-over
// that was cut. Another Owner's device opens exactly that, and only under the entry. A copy that got more since, or that
// nobody vouched for, stays closed.
func TestMigrateMergeOpensAsItsOwnDeviceFiledIt(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId, otherId := world.check.repoId, world.check.refId, world.check.signerId
	world.pushFixture.auth.grant(otherId, repoId, sidecar.AclEvsAdmin)
	other := world.pushFixture.token(otherId, "admin")
	entry := world.entry
	world.entry, world.owners = nil, []sidecar.Id{otherId}
	const stale, scope, missing = protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING

	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	requireRefusal(t, world.openHeld(other, world.migrationId), http.StatusConflict, stale)
	first := world.activationPath(world.activationDigest())
	requireRefusal(t, world.call(other, http.MethodPut, first, nil), http.StatusForbidden, scope)
	world.designated = []sidecar.Id{otherId}
	requireRefusal(t, world.call(world.token, http.MethodPut, first, nil), http.StatusForbidden, scope)
	requireRefusal(t, world.call(other, http.MethodPut, first, nil), http.StatusForbidden, scope)
	world.designated = []sidecar.Id{world.adminId}
	if response := world.call(world.token, http.MethodPut, first, nil); response.Code != http.StatusOK {
		t.Fatalf("filed before the entry: %d", response.Code)
	}
	requireRefusal(t, world.openHeld(other, world.migrationId), http.StatusConflict, missing)
	filed := world.brought()

	// the change-over was cut, and the store at home took another write
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 1, [sha256.Size]byte(world.head().Head.GetChain()))), 2)
	world.entry = entry
	// whether the entry names what was filed or what stands now
	for _, repos := range [][]sidecar.ConfigHostedMergeRepo{{filed}, nil} {
		world.entry.Repos = repos
		requireRefusal(t, world.openHeld(other, world.migrationId), http.StatusConflict, stale)
	}
	world.designated = nil
	requireRefusal(t, world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), http.StatusConflict, stale)
	world.designated = []sidecar.Id{world.adminId}
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 2)
	requireRefusal(t, world.openHeld(other, world.migrationId), http.StatusConflict, stale)
	requireRefusal(t, world.call(other, http.MethodPost, world.activationPath(world.activationDigest()), nil), http.StatusConflict, stale)
	digest := world.activationDigest()
	if response := world.call(world.token, http.MethodPut, world.activationPath(digest), nil); response.Code != http.StatusOK {
		t.Fatalf("filed anew: %d", response.Code)
	}
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		t.Fatalf("the copy was moved to %s", state)
	}

	world.owners = nil
	requireRefusal(t, world.openHeld(other, world.migrationId), http.StatusForbidden, scope)
	world.owners = []sidecar.Id{otherId}
	requireRefusal(t, world.openHeld(other, testId("another move")), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	for range 2 {
		response := world.openHeld(other, world.migrationId)
		opened := &protocol.EvsRepoObject{}
		if response.Code != http.StatusOK || proto.Unmarshal(response.Body.Bytes(), opened) != nil {
			t.Fatalf("another Owner's device: %d", response.Code)
		}
		if arrivalId, expected, ok := sidecar.EvsMergeExpectationOf(opened); !ok || arrivalId != world.migrationId || !bytes.Equal(expected, digest[:]) {
			t.Fatalf("it opened %s as %x", arrivalId, expected)
		}
	}
	// the copy's own device goes on from its record
	if response := world.call(world.token, http.MethodPost, world.activationPath(digest), nil); response.Code != http.StatusOK {
		t.Fatalf("its own device afterwards: %d", response.Code)
	}
}

func TestMigrateActivationDoesNotAcknowledgeASmallerCopyOfTheSameArrival(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	fullPath := world.activationPath(world.activationDigest())
	// the entry names the whole copy, and goes on naming it whatever becomes of the copy
	world.entry.Repos = []sidecar.ConfigHostedMergeRepo{world.brought()}
	requireRefusal(t, world.call(world.token, http.MethodPost, fullPath, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	if response := world.call(world.token, http.MethodPut, fullPath, nil); response.Code != http.StatusOK {
		t.Fatalf("filing the expectation: %d", response.Code)
	}
	if err := world.cluster.Delete(world.ctx, HeadKey(repoId, refId)); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, world.call(world.token, http.MethodPost, fullPath, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		t.Fatalf("a missing ref moved the arrival to %s", state)
	}
	if err := world.cluster.Delete(world.ctx, ReseedKey(repoId, refId)); err != nil {
		t.Fatal(err)
	}
	emptyPath := world.activationPath(world.activationDigest())
	if response := world.call(world.token, http.MethodPut, emptyPath, nil); response.Code != http.StatusOK {
		t.Fatalf("filing the empty inventory: %d", response.Code)
	}
	// its own device may file less, but nothing opens as less than the entry names
	requireRefusal(t, world.call(world.token, http.MethodPost, emptyPath, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	world.entry.Repos = []sidecar.ConfigHostedMergeRepo{world.brought()}
	if response := world.call(world.token, http.MethodPost, emptyPath, nil); response.Code != http.StatusOK {
		t.Fatalf("activation of an explicitly empty inventory: %d", response.Code)
	}
	requireRefusal(t, world.call(world.token, http.MethodPost, fullPath, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	requireRefusal(t, world.call(world.token, http.MethodGet, fullPath, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	if response := world.call(world.token, http.MethodGet, emptyPath, nil); response.Code != http.StatusOK {
		t.Fatalf("the active receipt for the exact empty move: %d", response.Code)
	}
	reader := world.pushFixture.token(world.adminId, "r")
	requireRefusal(t, world.call(reader, http.MethodGet, emptyPath, nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	wrongMove := strings.Replace(emptyPath, sidecar.EvsKeyId(world.migrationId), sidecar.EvsKeyId(testId("another move")), 1)
	requireRefusal(t, world.call(world.token, http.MethodGet, wrongMove, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
}

func TestMigrateActivationRechecksTheProofWhileTheDestinationIsActive(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	path := world.activationPath(world.activationDigest())
	if response := world.activate(); response.Code != http.StatusOK {
		t.Fatalf("activate the correct copy: %d %s", response.Code, refusalOf(t, response).GetCode())
	}
	receipt := world.repoObject().GetMigrationActivationReceipt()
	reader := world.pushFixture.token(world.adminId, "r")
	response := world.call(reader, http.MethodGet, "", nil)
	info := &protocol.EvsRepoObject{}
	if response.Code != http.StatusOK || proto.Unmarshal(response.Body.Bytes(), info) != nil || len(info.GetMigrationActivationReceipt()) != 0 {
		t.Fatalf("the ordinary repo read exposed the receipt: %d %v", response.Code, info)
	}
	missing := []struct {
		name string
		key  string
	}{
		{name: "head", key: HeadKey(repoId, refId)},
		{name: "witness", key: ReseedKey(repoId, refId)},
		{name: "form", key: evsGkmFormPrefix(repoId) + keyNumber(1)},
		{name: "ladder", key: sidecar.GkmGenerationPath(world.groupId, 1)},
	}
	for _, item := range missing {
		func(t *testing.T) {
			object, err := world.cluster.Get(world.ctx, item.key)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := readAllLimited(object, max(EvsHeadMaxByteCount, world.settings.GenerationRecordMaxByteCount))
			object.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if err := world.cluster.Delete(world.ctx, item.key); err != nil {
				t.Fatal(err)
			}
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				requireRefusal(t, world.call(world.token, method, path, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
			}
			if repo := world.repoObject(); repo.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE || !bytes.Equal(repo.GetMigrationActivationReceipt(), receipt) {
				t.Fatalf("receipt failure changed the active repo: %v", repo)
			}
			if _, err := world.cluster.PutIfNoneMatch(world.ctx, item.key, raw, &sidecar.BlobPutOptions{Metadata: object.Metadata}); err != nil {
				t.Fatal(err)
			}
			if reply := world.call(world.token, http.MethodGet, path, nil); reply.Code != http.StatusOK {
				t.Fatalf("checking the restored proof: %d %s", reply.Code, refusalOf(t, reply).GetCode())
			}
		}(t)
	}
}

// A merge that followed a key turn activates over its second form, and a holder re-forms the group again after it: the
// receipt is held to the form it was proved over, wherever that stands, and to none once that is gone.
func TestMigrateActivationKeepsTheFormItWasProvedOver(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	forms, limit := evsGkmFormPrefix(repoId), world.settings.GenerationRecordMaxByteCount
	_, activated, err := evsReadGroupForm(world.ctx, world.cluster, repoId, forms+keyNumber(1), limit)
	if err != nil {
		t.Fatal(err)
	}
	world.putGroupForm(sha256.Sum256([]byte("the ladder before the turn")))
	_, first, err := evsReadGroupForm(world.ctx, world.cluster, repoId, forms+keyNumber(1), limit)
	if err != nil || bytes.Equal(first, activated) {
		t.Fatalf("the move's first form is its second: %v", err)
	}
	put := func(seq uint64, signed []byte) {
		if _, err := world.cluster.PutIfNoneMatch(world.ctx, forms+keyNumber(seq), signed, nil); err != nil {
			t.Fatal(err)
		}
	}
	put(2, activated)
	path := world.activationPath(world.activationDigest())
	// the copy opens as what its own device filed of it before the merge's entry (decision 1439)
	for _, method := range []string{http.MethodPut, http.MethodPost, http.MethodPost, http.MethodGet} {
		if response := world.call(world.token, method, path, nil); response.Code != http.StatusOK {
			t.Fatalf("%s of an activation over the second form: %d %s", method, response.Code, refusalOf(t, response).GetCode())
		}
	}
	put(3, first)
	if response := world.call(world.token, http.MethodGet, path, nil); response.Code != http.StatusOK {
		t.Fatalf("the receipt after a later re-form: %d %s", response.Code, refusalOf(t, response).GetCode())
	}
	if err := world.cluster.Delete(world.ctx, forms+keyNumber(2)); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, world.call(world.token, http.MethodGet, path, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
}

func TestMigrateMergeRejectsACarriedLadderWithDifferentBytes(t *testing.T) {
	world := newMergeArrivalFixture(t)
	key := sidecar.GkmGenerationPath(world.groupId, 1)
	info, err := world.cluster.Head(world.ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.cluster.PutIfMatch(world.ctx, key, info.Etag, []byte("different GenRotate"), nil); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
	if world.repoObject().GetState() != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		t.Fatal("the mismatched ladder reached activation")
	}
}

// A boundary goes on to count once the log no longer keeps its pin, as long as its device may still sign one, and isn't
// changed for a later one of the same content. One of a device that may not any more counts by the merge entry alone, and
// before that entry not at all.
func TestMigrateMergeTakesAPrunedWitnessOfAStandingDevice(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	original := world.fileBoundary(world.genesis[:])
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: original}), 1)
	entry := world.entry
	world.entry = nil
	prune := func(adminId sidecar.Id) {
		t.Helper()
		current := world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId, world.check.otherId}, adminId)
		world.retainGroupForm()
		world.check.authLog.Retain(current.Pin().GetVersion())
	}
	prune(world.check.signerId)
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE)
	requireRefusal(t, world.take(&protocol.EvsMigrateRequest{Moved: original}), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	prune(world.adminId)
	for _, signed := range [][]byte{original, world.fileBoundary(world.genesis[:])} {
		world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: signed}), 1)
	}
	world.entry = entry
	if recorder := world.activate(); recorder.Code != http.StatusOK {
		t.Fatalf("activate: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	world.appendState(world.check.signingKey, []sidecar.Id{world.check.signerId, world.check.otherId}, world.adminId)
	requireRefusal(t, world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}),
		http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	read := world.read(world.token, &protocol.EvsReadRequest{RefId: refId.Bytes(), Fresh: true})
	if len(read.objects) != 1 || !bytes.Equal(read.objects[0].GetBody(), original) {
		t.Fatal("the active ref doesn't serve the witness that was filed first")
	}
}

func TestMigrateMergePlacementBindsTheSourceGenesis(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("cross-log repo"), testId("cross-log admin")
	fixture.projectRepo(repoId, admin)
	fixture.engine.deps.GateViews = &hostedStorageTestGateViews{networkId: sidecar.Id(fixture.networkId), sidecarIds: []sidecar.Id{admin}}
	migrationId := testId("cross-log move")
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "?migration=merge-" + sidecar.EvsKeyId(migrationId)
	token := fixture.token(admin, repoScope(repoId, "admin"))
	requireRefusal(t, fixture.serve(http.MethodPut, path, token, nil), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	genesis := sha256.Sum256([]byte("cross-log source"))
	for range 2 {
		if recorder := fixture.serve(http.MethodPut, path+"&source_genesis="+hex.EncodeToString(genesis[:]), token, nil); recorder.Code != http.StatusOK {
			t.Fatalf("place: %d %s", recorder.Code, refusalOf(t, recorder).GetCode())
		}
	}
	obj := fixture.repoObject(repoId)
	if obj.GetState() != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING || !bytes.Equal(obj.GetMigrationSourceGenesis(), genesis[:]) {
		t.Fatalf("placed %v", obj)
	}
	genesis[0] += 1
	requireRefusal(t, fixture.serve(http.MethodPut, path+"&source_genesis="+hex.EncodeToString(genesis[:]), token, nil),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED)
	requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId), token, nil),
		http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
}

// A gate's view of a network in which the hosted designations of sidecarIds stand.
type hostedStorageTestGateViews struct {
	networkId  sidecar.Id
	sidecarIds []sidecar.Id
}

type hostedStorageTestView struct {
	sidecar.GkmAuthView
	sidecarIds []sidecar.Id
}

func (self *hostedStorageTestGateViews) View(networkId sidecar.Id) (sidecar.GkmAuthView, EvsAuthAnswer) {
	if networkId != self.networkId {
		return nil, EvsAuthUnknown
	}
	return &hostedStorageTestView{sidecarIds: self.sidecarIds}, EvsAuthAllowed
}

func (self *hostedStorageTestView) HostedStorageSources() []sidecar.ConfigIndexer {
	sources := []sidecar.ConfigIndexer{}
	for i, sidecarId := range self.sidecarIds {
		sources = append(sources, sidecar.ConfigIndexer{SidecarId: sidecarId, At: uint64(i + 1)})
	}
	return sources
}

// A repo of another log comes only from a device whose storage moves here by the network's own log; its admin alone
// brings none, and nothing of a refused one is placed.
func TestMigrateMergeArrivalNeedsADesignation(t *testing.T) {
	repoId, admin, other := testId("undesignated repo"), testId("undesignated admin"), testId("designated other device")
	genesis := sha256.Sum256([]byte("another log"))
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "?migration=merge-" + sidecar.EvsKeyId(testId("undesignated move")) +
		"&source_genesis=" + hex.EncodeToString(genesis[:])
	for _, step := range []struct {
		name       string
		networkId  sidecar.Id
		sidecarIds []sidecar.Id
		status     int
		code       protocol.EvsRefusalCode
	}{
		{name: "no designation", networkId: testId("network-a"), status: http.StatusConflict, code: protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING},
		{name: "another device's", networkId: testId("network-a"), sidecarIds: []sidecar.Id{other}, status: http.StatusConflict, code: protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING},
		{name: "a log that is not loaded", networkId: testId("network-b"), sidecarIds: []sidecar.Id{admin}, status: http.StatusServiceUnavailable, code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE},
		{name: "its own", networkId: testId("network-a"), sidecarIds: []sidecar.Id{other, admin}, status: http.StatusOK},
	} {
		fixture := newEvsFixture(t)
		fixture.projectRepo(repoId, admin)
		fixture.engine.deps.GateViews = &hostedStorageTestGateViews{networkId: step.networkId, sidecarIds: step.sidecarIds}
		recorder := fixture.serve(http.MethodPut, path, fixture.token(admin, repoScope(repoId, "admin")), nil)
		if recorder.Code != step.status {
			t.Errorf("%s: %d, want %d", step.name, recorder.Code, step.status)
			continue
		}
		if step.status == http.StatusOK {
			if state := fixture.repoObject(repoId).GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
				t.Errorf("%s: placed %v", step.name, state)
			}
			continue
		}
		if code := refusalOf(t, recorder).GetCode(); code != step.code {
			t.Errorf("%s: refused with %v", step.name, code)
		}
		if _, err := sidecar.ReadEvsRepoPlace(t.Context(), fixture.rawCluster("meta-1"), repoId); !errors.Is(err, sidecar.ErrEvsRepoNotPlaced) {
			t.Errorf("%s: a refused arrival is placed: %v", step.name, err)
		}
	}
}

// What a store's own log says of the devices that kept one of their own, and of the store that was once given over.
type ownStoreTestView struct {
	hostedStorageTestView
	storing []sidecar.Id
	entered bool
}

func (self *ownStoreTestView) BringsOwnStore(sidecarId sidecar.Id, at time.Time) bool {
	return slices.Contains(self.storing, sidecarId)
}

func (self *ownStoreTestView) HostedStoreMergeOf(sourceGenesisSha256 [sha256.Size]byte) (sidecar.ConfigHostedMerge, bool) {
	return sidecar.ConfigHostedMerge{SourceGenesisSha256: sourceGenesisSha256, EndedAt: 1}, self.entered
}

type ownStoreTestGateViews struct {
	view *ownStoreTestView
}

func (self *ownStoreTestGateViews) View(networkId sidecar.Id) (sidecar.GkmAuthView, EvsAuthAnswer) {
	return self.view, EvsAuthAllowed
}

// A store that a device holds has no designation for what comes into it, an island that joins or an export that comes back,
// and takes a repo from each device of the network's own that administers it. Ours takes none without a designation, whatever
// the device kept.
func TestMigrateMergeArrivalAtHomeNeedsNoDesignation(t *testing.T) {
	repoId, admin := testId("repo of a second device"), testId("second device")
	genesis := sha256.Sum256([]byte("the second device's log"))
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "?migration=merge-" + sidecar.EvsKeyId(testId("its move")) +
		"&source_genesis=" + hex.EncodeToString(genesis[:])
	for _, step := range []struct {
		name   string
		atHome bool
		view   *ownStoreTestView
		status int
	}{
		{name: "at home", atHome: true, view: &ownStoreTestView{storing: []sidecar.Id{admin}}, status: http.StatusOK},
		{name: "with us", view: &ownStoreTestView{storing: []sidecar.Id{admin}}, status: http.StatusConflict},
		{name: "a device that keeps none", atHome: true, view: &ownStoreTestView{}, status: http.StatusConflict},
		{name: "a store that was given over to us once", atHome: true, view: &ownStoreTestView{storing: []sidecar.Id{admin}, entered: true}, status: http.StatusConflict},
	} {
		fixture := newEvsFixture(t)
		fixture.projectRepo(repoId, admin)
		fixture.engine.deps.HeldByDevice, fixture.engine.deps.GateViews = step.atHome, &ownStoreTestGateViews{view: step.view}
		recorder := fixture.serve(http.MethodPut, path, fixture.token(admin, repoScope(repoId, "admin")), nil)
		if recorder.Code != step.status {
			t.Errorf("%s: %d, want %d", step.name, recorder.Code, step.status)
			continue
		}
		if step.status != http.StatusOK {
			if code := refusalOf(t, recorder).GetCode(); code != protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING {
				t.Errorf("%s: refused with %v", step.name, code)
			}
			continue
		}
		if state := fixture.repoObject(repoId).GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
			t.Errorf("%s: placed %v", step.name, state)
		}
	}
}

// Such a copy opens without an entry, as its own device filed it and for that device alone.
func TestMigrateMergeOpensAtHomeForItsOwnDevice(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId, otherId := world.check.repoId, world.check.refId, world.check.signerId
	world.pushFixture.auth.grant(otherId, repoId, sidecar.AclEvsAdmin)
	other := world.pushFixture.token(otherId, "admin")
	world.entry, world.designated, world.owners = nil, nil, []sidecar.Id{world.adminId, otherId}
	world.storing, world.engine.deps.HeldByDevice = []sidecar.Id{world.adminId, otherId}, true
	const stale, missing = protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING

	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: world.fileBoundary(world.genesis[:])}), 1)
	opens := world.activationPath(world.activationDigest())
	requireRefusal(t, world.call(world.token, http.MethodPost, opens, nil), http.StatusConflict, stale)
	requireRefusal(t, world.call(other, http.MethodPut, opens, nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	if response := world.call(world.token, http.MethodPut, opens, nil); response.Code != http.StatusOK {
		t.Fatalf("filed: %d", response.Code)
	}
	requireRefusal(t, world.call(other, http.MethodPost, opens, nil), http.StatusConflict, missing)
	// what evs holds opens for another device by an entry alone
	requireRefusal(t, world.openHeld(other, world.migrationId), http.StatusConflict, missing)
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING {
		t.Fatalf("another device moved the copy to %s", state)
	}
	world.engine.deps.HeldByDevice = false
	requireRefusal(t, world.call(world.token, http.MethodPost, opens, nil), http.StatusConflict, missing)
	world.engine.deps.HeldByDevice = true
	if response := world.call(world.token, http.MethodPost, opens, nil); response.Code != http.StatusOK {
		t.Fatalf("opened: %d %s", response.Code, refusalOf(t, response).GetCode())
	}
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("the copy is %s", state)
	}
}
