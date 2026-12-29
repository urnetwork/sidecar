package gkmservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Runs a whole sweep pass, page by page.
func (self *gkmReconcilerWorld) sweep() {
	self.t.Helper()
	cursor := &GkmSweepCursor{}
	for i := 0; ; i += 1 {
		next, done, err := self.reconciler.SweepPage(self.fixture.ctx, cursor)
		if err != nil {
			self.t.Fatal(err)
		}
		if done {
			return
		}
		if 10000 < i {
			self.t.Fatal("a sweep pass that never ends")
		}
		cursor = next
	}
}

// Writes a stand-in at gen/<generation> of the group: an object a shred finds by the group's prefix alone, whatever it
// holds.
func (self *gkmReconcilerWorld) putGroupObject(generation uint64) {
	self.t.Helper()
	self.fixture.put("meta-2", GkmGenerationKey(self.groupId, generation), []byte("a generation"))
}

// Whether that stand-in stands.
func (self *gkmReconcilerWorld) groupObjectStands(generation uint64) bool {
	return self.fixture.object("meta-2", GkmGenerationKey(self.groupId, generation)) != nil
}

// D-KEYS-20: a device returning long after every retention time finds what it follows and rotates by: every generation
// of its group, the newest one's deliveries, and its claim of the next one taken.
func TestGkmRetentionKeepsWhatAReturningDeviceNeeds(t *testing.T) {
	world := newGkmActiveWorld(t)
	fixture := world.fixture
	key2, _ := world.putGeneration(world.admin, world.key1)
	key3, _ := world.putGeneration(world.admin, key2)
	state := newFakeGkmReconcilerState()
	reconciler, err := NewGkmReconciler(fixture.ctx, fixture.host.ServiceHost(), DefaultGkmReconcilerSettings(), &GkmReconcilerDeps{State: state})
	if err != nil {
		t.Fatal(err)
	}
	defer reconciler.Close()
	sweeper := &gkmReconcilerWorld{t: t, fixture: fixture, reconciler: reconciler, groupId: world.groupId}
	reader := testId("sc-returning")
	passedWrapKey := sweeper.wrapKey(2, gkmTestC8(key2), reader, 1)
	newestWrapKey := sweeper.wrapKey(3, gkmTestC8(key3), reader, 1)
	for _, key := range []string{passedWrapKey, newestWrapKey} {
		fixture.put("meta-2", key, []byte("a delivery"))
	}
	fixture.clock.Advance(500 * 24 * time.Hour)
	sweeper.sweep()
	if fixture.object("meta-2", passedWrapKey) != nil {
		t.Fatal("the sweep judged nothing: generation 2's delivery outlived gen/3")
	}
	if fixture.object("meta-2", newestWrapKey) == nil {
		t.Error("the newest generation's delivery went")
	}
	for generation := uint64(1); generation <= 3; generation += 1 {
		if !sweeper.groupObjectStands(generation) {
			t.Errorf("gen/%d went", generation)
		}
	}
	world.adminToken = fixture.token(world.admin.sidecarId, repoScope(world.repoId, "admin"))
	_, claim4 := world.nextGeneration(world.admin, key3, nil)
	if recorder := world.postClaim(world.adminToken, 4, claim4); recorder.Code != http.StatusCreated {
		t.Errorf("the returning device's claim onto the newest generation: %d", recorder.Code)
	}
}

// A delivery key of the group under generation, c8 and recipient, k8 from fill.
func (self *gkmReconcilerWorld) wrapKey(generation uint64, c8 string, recipient sidecar.Id, fill byte) string {
	return GkmWrapRecipientPrefix(self.groupId, generation, c8, "s:"+sidecar.EvsKeyId(recipient)) + hex.EncodeToString(bytes.Repeat([]byte{fill}, 8))
}

// §2.8's TTLs on a fake clock: a lost claim's staged deliveries and recovery wraps at 24 h, a generation's deliveries
// once the next generation exists, a delivery to an older key 30 days after one to a newer key, and a ReaderKey 400
// days past its not_after and a revoked sidecar's at it.
func TestGkmSweepHonorsEachTtl(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	closed, revoked, recipient := testId("sc-closed"), testId("sc-revoked"), testId("sc-recipient")
	for _, sidecarId := range []sidecar.Id{closed, revoked, recipient} {
		world.state.sidecarNetworks[sidecarId] = world.networkId
	}
	world.state.revokedIds[revoked] = true
	world.key1 = world.putGeneration(nil, fakeGkmPin(1))
	key2 := world.putGeneration(world.key1, fakeGkmPin(1))
	c8 := gkmTestC8(key2)
	start := fixture.clock.Now()

	// deliveries
	g1WrapKey := world.wrapKey(1, gkmTestC8(world.key1), recipient, 1)
	staleWrapKey := world.wrapKey(2, "00000000000000ff", recipient, 1)
	oldKeyWrap := world.wrapKey(2, c8, recipient, 1)
	staleRecovery := GkmRecoveryWrapKey(world.memberId, world.groupId, 2, "00000000000000ff", "00000000000000b1")
	for _, key := range []string{g1WrapKey, staleWrapKey, oldKeyWrap} {
		fixture.put("meta-2", key, []byte("a delivery"))
	}
	fixture.put("meta-2", staleRecovery, gkmTestRecoveryCiphertext(1))
	// ReaderKeys lapsing in 7 days
	readerKeyKey, revokedReaderKeyKey := GkmReaderKeyKey(closed), GkmReaderKeyKey(revoked)
	for sidecarId, key := range map[sidecar.Id]string{closed: readerKeyKey, revoked: revokedReaderKeyKey} {
		readerKeyBody := fixture.marshal(&protocol.ReaderKey{SidecarId: sidecarId.Bytes(), XwingPublicKey: bytes.Repeat([]byte{1}, 1216), NotAfter: start.Add(7 * 24 * time.Hour).UnixMilli()})
		fixture.put("meta-1", key, fixture.marshal(&bridge.Signed{Body: readerKeyBody, Type: uint32(bridge.SignedType_SIGNED_READER_KEY)}))
	}

	fixture.clock.Advance(23 * time.Hour)
	newKeyWrap := world.wrapKey(2, c8, recipient, 2)
	fixture.put("meta-2", newKeyWrap, []byte("a delivery to a newer key"))
	world.sweep()
	stands := func(clusterId string, key string) bool {
		return fixture.object(clusterId, key) != nil
	}
	if stands("meta-2", g1WrapKey) {
		t.Errorf("generation 1's delivery outlived gen/2")
	}
	if !stands("meta-2", staleWrapKey) || !stands("meta-2", staleRecovery) {
		t.Errorf("a lost claim's staged objects went before 24 h")
	}
	if !stands("meta-1", revokedReaderKeyKey) {
		t.Errorf("a revoked sidecar's ReaderKey went before its not_after")
	}

	fixture.clock.Advance(time.Hour)
	world.sweep()
	if stands("meta-2", staleWrapKey) || stands("meta-2", staleRecovery) {
		t.Errorf("a lost claim's staged objects stayed past 24 h")
	}
	if !stands("meta-2", oldKeyWrap) || !stands("meta-2", newKeyWrap) {
		t.Errorf("a current generation's deliveries went early")
	}

	fixture.clock.Advance(7 * 24 * time.Hour)
	world.sweep()
	if stands("meta-1", revokedReaderKeyKey) || !stands("meta-1", readerKeyKey) {
		t.Errorf("past not_after the revoked sidecar's ReaderKey stands %t, the closed one's %t", stands("meta-1", revokedReaderKeyKey), stands("meta-1", readerKeyKey))
	}

	fixture.clock.Advance(30 * 24 * time.Hour)
	world.sweep()
	if stands("meta-2", oldKeyWrap) || !stands("meta-2", newKeyWrap) {
		t.Errorf("a delivery to an older key 30 days after one to a newer key")
	}

	fixture.clock.Advance(start.Add((7+400)*24*time.Hour - time.Hour).Sub(fixture.clock.Now()))
	world.sweep()
	if !stands("meta-1", readerKeyKey) {
		t.Errorf("a ReaderKey went before 400 days past its not_after")
	}
	fixture.clock.Advance(time.Hour)
	world.sweep()
	if stands("meta-1", readerKeyKey) {
		t.Errorf("a ReaderKey stayed 400 days past its not_after")
	}
}

// A preservation hold pauses every sweep in its scope, and no hold pauses ShredGroup (owner decision 133).
func TestGkmHoldPausesEverySweepButNotShredGroup(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	revoked := testId("sc-revoked")
	world.state.sidecarNetworks[revoked] = world.networkId
	world.state.revokedIds[revoked] = true
	world.key1 = world.putGeneration(nil, fakeGkmPin(1))
	c8 := gkmTestC8(world.key1)
	// what each unit's sweep would delete: a lost claim's delivery and recovery wrap, a delivery to an older key 30 days
	// after one to a newer key, and a revoked sidecar's ReaderKey past its not_after
	staleWrapKey := world.wrapKey(1, "00000000000000ff", revoked, 1)
	oldKeyWrap, newKeyWrap := world.wrapKey(1, c8, revoked, 1), world.wrapKey(1, c8, revoked, 2)
	staleRecoveryKey := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "00000000000000ff", "00000000000000b1")
	recoveryKey := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, c8, "00000000000000b1")
	readerKeyKey := GkmReaderKeyKey(revoked)
	fixture.put("meta-2", staleWrapKey, []byte("a lost claim's delivery"))
	fixture.put("meta-2", oldKeyWrap, []byte("a delivery to an older key"))
	fixture.put("meta-2", staleRecoveryKey, gkmTestRecoveryCiphertext(1))
	fixture.put("meta-1", recoveryKey, gkmTestRecoveryCiphertext(1))
	readerKeyBody := fixture.marshal(&protocol.ReaderKey{SidecarId: revoked.Bytes(), XwingPublicKey: bytes.Repeat([]byte{1}, 1216), NotAfter: fixture.clock.Now().Add(7 * 24 * time.Hour).UnixMilli()})
	fixture.put("meta-1", readerKeyKey, fixture.marshal(&bridge.Signed{Body: readerKeyBody, Type: uint32(bridge.SignedType_SIGNED_READER_KEY)}))
	fixture.clock.Advance(time.Hour)
	fixture.put("meta-2", newKeyWrap, []byte("a delivery to a newer key"))
	held := map[string]string{
		staleWrapKey: "meta-2", oldKeyWrap: "meta-2", newKeyWrap: "meta-2", staleRecoveryKey: "meta-2", recoveryKey: "meta-1", readerKeyKey: "meta-1",
		GkmGenerationKey(world.groupId, 1): "meta-2",
	}
	caseId := testId("case-1")
	holdBytes, err := sidecar.EncodeHoldRecord(&sidecar.HoldRecord{
		NetworkId:  world.networkId,
		CaseId:     caseId,
		Kind:       sidecar.HoldKindPreserve2703f,
		Scope:      sidecar.HoldScopeNetwork(),
		PlaceTime:  fixture.clock.Now(),
		ExpireTime: fixture.clock.Now().Add(365 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.put("meta-1", sidecar.HoldObjectKey(world.networkId, caseId), holdBytes)
	fixture.clock.Advance(91 * 24 * time.Hour)
	world.sweep()
	for key, clusterId := range held {
		if fixture.object(clusterId, key) == nil {
			t.Fatalf("a sweep deleted %s under a hold", key)
		}
	}
	if err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, true, fixture.settings); err != nil {
		t.Fatal(err)
	}
	if keys := fixture.groupKeys(world.groupId); len(keys) != 0 || fixture.object("meta-1", recoveryKey) != nil || fixture.object("meta-2", staleRecoveryKey) != nil {
		t.Errorf("ShredGroup kept the group's objects under a hold: %v", keys)
	}
}

// ShredGroup deletes the group's objects, whatever their keys under its prefix, and its recovery wraps on every
// cluster; a straggler a write in flight lands after it is deleted by the repeat, which then deletes the forms, and a
// third run is harmless.
func TestGkmShredGroupDeletesTheGroupAndIsSafeToRepeat(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	world.key1 = world.putGeneration(nil, fakeGkmPin(1))
	fixture.put("meta-2", world.wrapKey(1, gkmTestC8(world.key1), testId("sc-reader"), 1), []byte("a delivery"))
	fixture.put("meta-2", world.wrapKey(1, "00000000000000ff", testId("sc-reader"), 1), []byte("a lost claim's delivery"))
	fixture.put("meta-2", GkmGroupClosedKey(world.groupId), []byte{})
	fixture.put("meta-2", GkmGroupClosingKey(world.groupId, sha256Of([]byte("a re-form"))), []byte{})
	fixture.put("meta-2", GkmGroupPrefix(world.groupId)+"snapshot", []byte("an object of no family gkm knows"))
	recoveryKeys := []string{
		GkmRecoveryWrapKey(world.memberId, world.groupId, 1, gkmTestC8(world.key1), "00000000000000b1"),
		GkmRecoveryWrapKey(testId("member-b"), world.groupId, 1, gkmTestC8(world.key1), "00000000000000b2"),
	}
	otherGroupRecovery := GkmRecoveryWrapKey(world.memberId, testId("group-other"), 1, gkmTestC8(world.key1), "00000000000000b1")
	fixture.put("meta-1", recoveryKeys[0], gkmTestRecoveryCiphertext(1))
	fixture.put("meta-2", recoveryKeys[1], gkmTestRecoveryCiphertext(2))
	fixture.put("meta-1", otherGroupRecovery, gkmTestRecoveryCiphertext(3))
	shred := func(final bool) {
		if err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, final, fixture.settings); err != nil {
			t.Fatal(err)
		}
	}
	shred(false)
	if keys := fixture.groupKeys(world.groupId); !slices.Equal(keys, []string{"meta-2/" + GkmGroupOwnerKey(world.groupId)}) ||
		fixture.object("meta-1", recoveryKeys[0]) != nil || fixture.object("meta-2", recoveryKeys[1]) != nil {
		t.Errorf("step 3 left the group's objects: %v", keys)
	}
	if fixture.object("meta-1", otherGroupRecovery) == nil {
		t.Errorf("step 3 deleted another group's recovery wrap")
	}
	if fixture.object("meta-2", GkmFormKey(world.repoId, 1)) == nil || fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) == nil {
		t.Fatalf("step 3 deleted the binding the repeat reads")
	}
	// a claim in flight at step 3 lands after it
	world.putGeneration(world.key1, fakeGkmPin(1))
	fixture.clock.Advance(10 * time.Minute)
	shred(true)
	if keys := fixture.groupKeys(world.groupId); len(keys) != 0 || fixture.object("meta-2", GkmFormKey(world.repoId, 1)) != nil {
		t.Errorf("step 6 left a straggler, an owner or the forms: %v", keys)
	}
	shred(true)
}

// Each delete asks the check on the caller's context first, and the first one it refuses ends the shred with everything
// after it kept: a moved repo can come back while the shred runs.
func TestGkmShredGroupAsksTheCallersCheckAtEachDelete(t *testing.T) {
	returned := errors.New("the repo came back")
	for allowed := 0; ; allowed += 1 {
		world := newGkmReconcilerWorld(t)
		fixture := world.fixture
		world.key1 = world.putGeneration(nil, fakeGkmPin(1))
		for fill := byte(1); fill <= 2; fill += 1 {
			fixture.put("meta-2", world.wrapKey(1, gkmTestC8(world.key1), testId("sc-reader"), fill), []byte("a delivery"))
		}
		fixture.put("meta-1", GkmRecoveryWrapKey(world.memberId, world.groupId, 1, gkmTestC8(world.key1), "00000000000000b1"), gkmTestRecoveryCiphertext(1))
		before := len(fixture.host.Blobs.Dump())
		asked := 0
		ctx := sidecar.WithEvsRemovalCheck(fixture.ctx, func(context.Context) (time.Time, error) {
			asked += 1
			if allowed < asked {
				return time.Time{}, returned
			}
			return fixture.clock.Now().Add(time.Minute), nil
		})
		err := ShredGroup(ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, true, fixture.settings)
		removed := before - len(fixture.host.Blobs.Dump())
		if err == nil {
			// a generation, two deliveries, a recovery wrap, the owner marker and the form
			if asked != allowed || removed != allowed || allowed != 6 || fixture.object("meta-2", GkmFormKey(world.repoId, 1)) != nil {
				t.Fatalf("a whole shred asked %d times for %d objects", asked, removed)
			}
			return
		}
		if !errors.Is(err, returned) || asked != allowed+1 || removed != allowed {
			t.Fatalf("%d deletes allowed: %d asked, %d objects gone: %v", allowed, asked, removed, err)
		}
	}
}

// An arriving repo can have a form before it acquires the marker. It cannot select another
// repo's group by filing that form, even after valid forms and across a page boundary.
func TestGkmShredGroupChecksEveryOwnerBeforeDeleting(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	cluster := fixture.cluster("meta-2")
	settings := *fixture.settings
	settings.ListPageCount = 1
	world.putGroupObject(1)
	wrap := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "00000000000000a1", "00000000000000b1")
	fixture.put("meta-1", wrap, gkmTestRecoveryCiphertext(1))
	otherRepo := testId("other repo")
	otherGroup := testId("other group")
	fixture.placeRepo(otherRepo, "meta-2", protocol.EvsRepoState_EVS_REPO_ARRIVING)
	fixture.fileForm(otherRepo, "meta-2", 1, otherGroup)
	body := fixture.marshal(&protocol.GroupForm{RepoId: otherRepo.Bytes(), GroupId: world.groupId.Bytes(), Generation: 1})
	fixture.put("meta-2", GkmFormKey(otherRepo, 2), fixture.marshal(&bridge.Signed{
		Body: body, Type: uint32(bridge.SignedType_SIGNED_GROUP_FORM),
	}))
	for _, final := range []bool{false, true} {
		err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, otherRepo, final, &settings)
		if !errors.Is(err, errGkmStoreFault) {
			t.Fatalf("a form naming another repo's group, final=%v: %v", final, err)
		}
	}
	if fixture.object("meta-2", GkmGroupOwnerKey(otherGroup)) == nil ||
		fixture.object("meta-2", GkmFormKey(otherRepo, 1)) == nil ||
		fixture.object("meta-2", GkmFormKey(otherRepo, 2)) == nil ||
		fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) == nil ||
		!world.groupObjectStands(1) || fixture.object("meta-1", wrap) == nil {
		t.Fatal("the refused shred changed an object")
	}
}

// A recovery wrap names its group by id alone and may lie on any metadata cluster. A second repo with the same group id
// on a different cluster makes deletion ambiguous.
func TestGkmShredGroupRefusesConflictingClusterOwners(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	fixture.fileForm(testId("other repo"), "meta-1", 1, world.groupId)
	wrap := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "00000000000000a1", "00000000000000b1")
	fixture.put("meta-1", wrap, gkmTestRecoveryCiphertext(1))
	err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, true, fixture.settings)
	if !errors.Is(err, errGkmStoreFault) || fixture.object("meta-1", wrap) == nil || fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) == nil {
		t.Fatalf("conflicting markers did not stop the shred: %v", err)
	}
}

// Interrupt the dependent deletes and the final two deletes, including an owner deletion whose
// answer never arrived. Each restart has only the remaining objects as evidence of progress.
func TestGkmShredGroupRestartsAcrossTheFinalDeletes(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	cluster := fixture.cluster("meta-2")
	settings := *fixture.settings
	settings.ListPageCount = 1
	world.putGroupObject(1)
	world.putGroupObject(2)
	owner := GkmGroupOwnerKey(world.groupId)
	form := GkmFormKey(world.repoId, 1)
	wrap := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "00000000000000a1", "00000000000000b1")
	fixture.put("meta-1", wrap, gkmTestRecoveryCiphertext(1))
	shred := func() error {
		return ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, true, &settings)
	}
	for _, failure := range []struct {
		key    string
		result sidecartest.FaultResult
	}{
		{key: GkmGenerationKey(world.groupId, 2), result: sidecartest.FailBeforeApply},
		{key: wrap, result: sidecartest.FailBeforeApply},
		{key: owner, result: sidecartest.ApplyThenDrop},
		{key: form, result: sidecartest.FailBeforeApply},
	} {
		if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{
			Op: sidecartest.FaultOpDelete, KeyPrefix: failure.key, Result: failure.result,
		}); err != nil {
			t.Fatal(err)
		}
		var unknown *sidecar.BlobUnknownError
		if err := shred(); !errors.As(err, &unknown) {
			t.Fatalf("interrupting %s: %v", failure.key, err)
		}
		wantOwner := failure.key != owner && failure.key != form
		if got := fixture.object("meta-2", owner) != nil; got != wantOwner || fixture.object("meta-2", form) == nil {
			t.Fatalf("interrupted at %s with owner=%v, want %v and a form", failure.key, got, wantOwner)
		}
		if !wantOwner && (fixture.object("meta-1", wrap) != nil || len(fixture.groupKeys(world.groupId)) != 0) {
			t.Fatal("the marker was deleted before the group was empty")
		}
	}
	if err := shred(); err != nil || fixture.object("meta-2", form) != nil {
		t.Fatalf("final retry: %v", err)
	}
}

// A form left by itself can be retired. It cannot authorize cleanup of a group whose owner
// is missing while its generations, deliveries or recovery wraps still stand.
func TestGkmShredGroupMissingOwnerCannotSelectData(t *testing.T) {
	for _, kind := range []string{"generation", "delivery", "recovery wrap"} {
		world := newGkmReconcilerWorld(t)
		fixture := world.fixture
		cluster := fixture.cluster("meta-2")
		if err := cluster.Delete(fixture.ctx, GkmGroupOwnerKey(world.groupId)); err != nil {
			t.Fatal(err)
		}
		clusterId, key := "meta-2", GkmGenerationKey(world.groupId, 1)
		switch kind {
		case "delivery":
			key = world.wrapKey(1, "00000000000000a1", testId("sc-reader"), 1)
		case "recovery wrap":
			clusterId, key = "meta-1", GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "00000000000000a1", "00000000000000b1")
		}
		fixture.put(clusterId, key, gkmTestRecoveryCiphertext(1))
		for _, final := range []bool{false, true} {
			err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, final, fixture.settings)
			if !errors.Is(err, errGkmStoreFault) || fixture.object("meta-2", GkmFormKey(world.repoId, 1)) == nil {
				t.Fatalf("marker missing with %s remaining, final=%v: %v", kind, final, err)
			}
		}
		if fixture.object(clusterId, key) == nil {
			t.Fatalf("the unowned %s was lost", kind)
		}
	}
}

// A matching repository id alone cannot authorize cleanup under a marker from another network.
func TestGkmShredGroupRequiresTheRepositoryNetworkOnEveryMarker(t *testing.T) {
	for _, network := range [][]byte{nil, {1}, sidecar.Id{}.Bytes(), testId("another network").Bytes()} {
		world := newGkmReconcilerWorld(t)
		fixture := world.fixture
		cluster := fixture.cluster("meta-2")
		world.putGroupObject(1)
		other := testId("another group")
		fixture.fileForm(world.repoId, "meta-2", 2, other)
		ownerKey := GkmGroupOwnerKey(other)
		if err := cluster.Delete(fixture.ctx, ownerKey); err != nil {
			t.Fatal(err)
		}
		fixture.put("meta-2", ownerKey, fixture.marshal(&protocol.GkmGroupOwner{RepoId: world.repoId.Bytes(), NetworkId: network}))
		for _, final := range []bool{false, true} {
			if groups, err := readGkmRepoGroups(fixture.ctx, cluster, world.repoId, fixture.settings, final); !errors.Is(err, errGkmStoreFault) || groups != nil {
				t.Fatalf("unexpected network authorized an inventory: %v, %v", groups, err)
			}
			err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, final, fixture.settings)
			if !errors.Is(err, errGkmStoreFault) || !world.groupObjectStands(1) || fixture.object("meta-2", ownerKey) == nil {
				t.Fatalf("unexpected owner network %x, final=%v: %v", network, final, err)
			}
		}
	}
}

// The first group still has its marker. A later form has lost its marker, but its surviving
// objects prove that this is not a retry after all dependent deletes succeeded.
func TestGkmShredGroupPreflightsMixedHistoriesBeforeAnyDeletion(t *testing.T) {
	for _, kind := range []string{"generation", "delivery", "recovery wrap", "nested recovery wrap"} {
		world := newGkmReconcilerWorld(t)
		fixture := world.fixture
		cluster := fixture.cluster("meta-2")
		settings := *fixture.settings
		settings.ListPageCount = 1
		world.putGroupObject(1)
		firstWrap := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "00000000000000a1", "00000000000000b1")
		fixture.put("meta-1", firstWrap, gkmTestRecoveryCiphertext(1))
		other := testId("unbound group")
		fixture.fileForm(world.repoId, "meta-2", 2, other)
		if err := cluster.Delete(fixture.ctx, GkmGroupOwnerKey(other)); err != nil {
			t.Fatal(err)
		}
		clusterId, key := "meta-2", GkmGenerationKey(other, 1)
		switch kind {
		case "delivery":
			key = GkmWrapRecipientPrefix(other, 1, "00000000000000a2", "s:"+sidecar.EvsKeyId(testId("sc-reader"))) + "00000000000000b2"
		case "recovery wrap":
			clusterId, key = "meta-1", GkmRecoveryWrapKey(world.memberId, other, 1, "00000000000000a2", "00000000000000b2")
		case "nested recovery wrap":
			clusterId, key = "meta-1", GkmRecoveryWrapKey(world.memberId, other, 1, "00000000000000a2", "00000000000000b2")+"/extra"
		}
		fixture.put(clusterId, key, gkmTestRecoveryCiphertext(2))
		err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, true, &settings)
		if !errors.Is(err, errGkmStoreFault) || !world.groupObjectStands(1) || fixture.object("meta-1", firstWrap) == nil ||
			fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) == nil || fixture.object("meta-2", GkmFormKey(world.repoId, 1)) == nil ||
			fixture.object("meta-2", GkmFormKey(world.repoId, 2)) == nil {
			t.Fatalf("mixed history with %s did not stop before deletion: %v", kind, err)
		}
		if fixture.object(clusterId, key) == nil {
			t.Fatalf("lost a markerless %s", kind)
		}
	}
}

// A migration's copy admits opaque suffixes below a member and group.
func TestGkmShredGroupCoversNestedRecoveryKeys(t *testing.T) {
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ARRIVING)
	fixture := world.fixture
	fixture.fileForm(world.repoId, "meta-2", 1, world.groupId)
	key := GkmRecoveryWrapKey(testId("member"), world.groupId, 1, "0123456789abcdef", "fedcba9876543210") + "/extra"
	if status := world.migrate(key, []byte("a nested recovery wrap")); status != http.StatusOK || fixture.object("meta-2", key) == nil {
		t.Fatalf("a nested recovery wrap's migration: %d", status)
	}
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_MOVED, testId("migration"))
	err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, true, fixture.settings)
	if err != nil || fixture.object("meta-2", key) != nil {
		t.Fatalf("a nested recovery wrap survived: %v", err)
	}
}

// A missing repository cannot prove that the final pass is safe.
func TestGkmShredGroupRequiresTheRepository(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	cluster := fixture.cluster("meta-2")
	world.putGroupObject(1)
	if err := cluster.Delete(fixture.ctx, GkmEvsRepoKey(world.repoId)); err != nil {
		t.Fatal(err)
	}
	for _, final := range []bool{false, true} {
		err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, final, fixture.settings)
		if !errors.Is(err, errGkmRepoNotFound) || !world.groupObjectStands(1) {
			t.Fatalf("missing repository did not stop the shred, final=%v: %v", final, err)
		}
	}
}

type gkmShredBrokenPage struct {
	sidecar.BlobCluster
	groupId   sidecar.Id
	malformed string
}

func (self *gkmShredBrokenPage) List(ctx context.Context, prefix string, after string, count int) ([]*sidecar.BlobInfo, bool, error) {
	if prefix == GkmGroupPrefix(self.groupId) && after == GkmGenerationKey(self.groupId, 1) {
		switch self.malformed {
		case "outside prefix":
			return []*sidecar.BlobInfo{{Key: GkmGroupOwnerKey(testId("z-other"))}}, false, nil
		case "nested path":
			return []*sidecar.BlobInfo{{Key: prefix + "extra/../owner"}}, false, nil
		case "lost owner":
			return nil, false, nil
		}
	}
	return self.BlobCluster.List(ctx, prefix, after, count)
}

// The first page has an owned generation and the second page is invalid. Even the valid first page must survive.
func TestGkmShredGroupPreflightsEveryOwnedPage(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	world.putGroupObject(1)
	settings := *fixture.settings
	settings.ListPageCount = 1
	for _, malformed := range []string{"outside prefix", "nested path", "lost owner"} {
		cluster := &gkmShredBrokenPage{BlobCluster: fixture.cluster("meta-2"), groupId: world.groupId, malformed: malformed}
		for _, final := range []bool{false, true} {
			err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, final, &settings)
			if !errors.Is(err, errGkmStoreFault) || !world.groupObjectStands(1) ||
				fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) == nil ||
				fixture.object("meta-2", GkmFormKey(world.repoId, 1)) == nil {
				t.Fatalf("%s, final=%v did not stop before the first delete: %v", malformed, final, err)
			}
		}
	}
}

func TestGkmShredGroupRefusesMalformedRecoveryInASelectedGroup(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	world.putGroupObject(1)
	key := gkmRecoveryKeyPrefix + "invalid-member/" + sidecar.EvsKeyId(world.groupId) + "/wrap"
	fixture.put("meta-1", key, []byte("synthetic recovery"))
	err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, true, fixture.settings)
	if !errors.Is(err, errGkmStoreFault) || !world.groupObjectStands(1) || fixture.object("meta-1", key) == nil {
		t.Fatalf("invalid recovery key in a selected group did not stop cleanup: %v", err)
	}
}

// Deliveries and recovery wraps that came in raw, dated by the copying in the order of their keys, with a generation left out:
// none goes by its date, nor as a lost claim's. What is delivered since goes as ever, and takes the older keys' with it.
func TestGkmSweepJudgesNothingThatCameInRawByItsDate(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	recipient := testId("sc-recipient")
	world.state.sidecarNetworks[recipient] = world.networkId
	world.key1 = world.putGeneration(nil, fakeGkmPin(1))
	c8 := gkmTestC8(world.key1)
	const leftOut, lost = "00000000000000ff", "00000000000000ee"
	raw := []string{
		// whichever of the two is the one in use, its key sorts by chance
		world.wrapKey(1, c8, recipient, 1), world.wrapKey(1, c8, recipient, 2),
		// gen/2 was left out
		world.wrapKey(2, leftOut, recipient, 1), GkmRecoveryWrapKey(world.memberId, world.groupId, 2, leftOut, "00000000000000b1"),
	}
	for _, key := range raw {
		fixture.clock.Advance(time.Hour)
		body := []byte("a delivery")
		if key == raw[3] {
			body = gkmTestRecoveryCiphertext(1)
		}
		fixture.put("meta-2", key, body)
	}
	fixture.host.Blobs.SetRawUntil(fixture.clock.Now())
	stands := func(when string, keys []string, want bool) {
		t.Helper()
		for _, key := range keys {
			if stands := fixture.object("meta-2", key) != nil; stands != want {
				t.Errorf("%s: %s stands %t", when, key, stands)
			}
		}
	}
	fixture.clock.Advance(40 * 24 * time.Hour)
	world.sweep()
	stands("40 days on", raw, true)

	newest, staged := world.wrapKey(1, c8, recipient, 3), world.wrapKey(2, lost, recipient, 1)
	fixture.put("meta-2", newest, []byte("a delivery to a newer key"))
	fixture.put("meta-2", staged, []byte("a delivery"))
	fixture.clock.Advance(25 * time.Hour)
	world.sweep()
	stands("a day after a newer delivery", append(slices.Clone(raw), newest), true)
	stands("a day after a lost claim", []string{staged}, false)
	fixture.clock.Advance(30 * 24 * time.Hour)
	world.sweep()
	stands("30 days after a newer delivery", raw[:2], false)
	stands("30 days after a newer delivery", append(slices.Clone(raw[2:]), newest), true)
}
