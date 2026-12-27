package gkmservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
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

// Writes epoch/<n> of the group, carrying a sealed GroupInfo, as a commit would have.
func (self *gkmReconcilerWorld) putEpoch(epoch uint64) {
	self.t.Helper()
	self.fixture.put("meta-2", GkmEpochKey(self.groupId, epoch), self.fixture.marshal(&protocol.GkmEpochObject{
		Header:              &protocol.GkmCommitHeader{Generation: 1, Auth: fakeGkmPin(1)},
		SealedGroupInfo:     []byte("a sealed GroupInfo"),
		GroupInfoGeneration: 1,
	}))
}

// Writes a leaf's ack straight into {gka_}, at, with since set when absent, as the ack route would.
func (self *gkmReconcilerWorld) putAck(leafId sidecar.Id, epoch uint64, at time.Time) {
	self.t.Helper()
	redis := self.fixture.host.Redis
	key := GkmAckRedisKey(self.groupId)
	fieldValues := map[string][]byte{sidecar.EvsKeyId(leafId): gkmAckValue(epoch, at)}
	if _, found, err := redis.HashGet(self.fixture.ctx, key, gkmAckSinceField); err != nil {
		self.t.Fatal(err)
	} else if !found {
		fieldValues[gkmAckSinceField] = []byte(strconv.FormatInt(at.UnixMilli(), 10))
	}
	if err := redis.HashSet(self.fixture.ctx, key, fieldValues); err != nil {
		self.t.Fatal(err)
	}
	if _, err := redis.Expire(self.fixture.ctx, key, 31*24*time.Hour); err != nil {
		self.t.Fatal(err)
	}
}

// The group's epochs that stand.
func (self *gkmReconcilerWorld) standingEpochs(through uint64) []uint64 {
	standing := []uint64{}
	for epoch := uint64(0); epoch <= through; epoch += 1 {
		if self.fixture.object("meta-2", GkmEpochKey(self.groupId, epoch)) != nil {
			standing = append(standing, epoch)
		}
	}
	return standing
}

// §22.5's retention by acks (Q-KEYS-11): an epoch goes once 30 days old and every ack of the last 30 days has passed
// it, never the newest; the pointer moves to the newest epoch carrying a GroupInfo before its own epoch goes.
func TestGkmRetentionDeletesEpochsByAcks(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	world.key1 = world.putGeneration(nil, fakeGkmPin(1))
	for epoch := uint64(0); epoch <= 5; epoch += 1 {
		world.putEpoch(epoch)
	}
	fixture.put("meta-2", GkmGroupInfoKey(world.groupId), fixture.marshal(&protocol.GkmGroupInfoObject{Epoch: 1}))
	world.putAck(testId("sc-leaf-z"), 1, fixture.clock.Now())
	// past 30 days, inside the family's 31 day life
	fixture.clock.Advance(30*24*time.Hour + time.Hour)
	world.putAck(testId("sc-leaf-x"), 3, fixture.clock.Now())
	world.putAck(testId("sc-leaf-y"), 4, fixture.clock.Now())
	world.sweep()
	if standing := world.standingEpochs(5); !slicesEqual(standing, []uint64{4, 5}) {
		t.Errorf("epochs after retention: %v", standing)
	}
	pointer, err := parseGkmGroupInfoObject(fixture.object("meta-2", GkmGroupInfoKey(world.groupId)))
	if err != nil || pointer.GetEpoch() != 5 {
		t.Errorf("the pointer was not moved to the newest epoch before its own went: %v", err)
	}
}

// Retention never deletes the epoch the pointer moves to: when the newest epoch carrying a GroupInfo is old enough to
// go, as above 16 leaves no newer epoch carries one, it stays with the pointer on it.
func TestGkmRetentionKeepsTheEpochThePointerMovesTo(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	world.key1 = world.putGeneration(nil, fakeGkmPin(1))
	for epoch := uint64(0); epoch <= 5; epoch += 1 {
		object := &protocol.GkmEpochObject{Header: &protocol.GkmCommitHeader{Generation: 1, Auth: fakeGkmPin(1)}}
		if epoch <= 2 {
			object.SealedGroupInfo = []byte("a sealed GroupInfo")
			object.GroupInfoGeneration = 1
		}
		fixture.put("meta-2", GkmEpochKey(world.groupId, epoch), fixture.marshal(object))
	}
	fixture.put("meta-2", GkmGroupInfoKey(world.groupId), fixture.marshal(&protocol.GkmGroupInfoObject{Epoch: 1}))
	world.putAck(testId("sc-leaf-z"), 1, fixture.clock.Now())
	fixture.clock.Advance(30*24*time.Hour + time.Hour)
	world.putAck(testId("sc-leaf-x"), 3, fixture.clock.Now())
	world.sweep()
	if standing := world.standingEpochs(5); !slicesEqual(standing, []uint64{2, 4, 5}) {
		t.Errorf("epochs after retention: %v", standing)
	}
	pointer, err := parseGkmGroupInfoObject(fixture.object("meta-2", GkmGroupInfoKey(world.groupId)))
	if err != nil || pointer.GetEpoch() != 2 {
		t.Errorf("the pointer does not name the epoch it moved to: %v", err)
	}
}

// Whether two lists hold the same numbers in order.
func slicesEqual(a []uint64, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// D-KEYS-20: once every ack has expired, every epoch but the newest goes, and a device returning after 30 days
// commits the next epoch onto the newest.
func TestGkmRetentionKeepsTheNewestEpochForAReturningDevice(t *testing.T) {
	world := newGkmCommitWorld(t)
	fixture := world.fixture
	for i := 0; i < 3; i += 1 {
		world.commitAndAdopt(1, false)
	}
	ackPath := "/gkm/groups/" + sidecar.EvsKeyId(world.groupId) + "/ack"
	if recorder := fixture.serve(http.MethodPost, ackPath, world.adminToken, fixture.marshal(&protocol.GkmAckRequest{Epoch: 3})); recorder.Code != http.StatusOK {
		t.Fatalf("an ack: %d", recorder.Code)
	}
	// every ack older than 30 days, the family still inside its 31 day life
	fixture.clock.Advance(30*24*time.Hour + time.Hour)
	state := newFakeGkmReconcilerState()
	settings := DefaultGkmReconcilerSettings()
	settings.Service.DraftMls = true
	reconciler, err := NewGkmReconciler(fixture.ctx, fixture.host.ServiceHost(), settings, &GkmReconcilerDeps{State: state})
	if err != nil {
		t.Fatal(err)
	}
	defer reconciler.Close()
	sweeper := &gkmReconcilerWorld{t: t, fixture: fixture, reconciler: reconciler, groupId: world.groupId}
	sweeper.sweep()
	if standing := sweeper.standingEpochs(3); !slicesEqual(standing, []uint64{3}) {
		t.Fatalf("epochs once every ack expired: %v", standing)
	}
	world.adminToken = fixture.token(world.admin.sidecarId, repoScope(world.repoId, "admin"))
	world.commitAndAdopt(1, false)
	if world.storedEpoch(4) == nil {
		t.Errorf("the returning device's commit onto the newest epoch")
	}
}

// §10.6: a lost ack family deletes nothing for 30 days, since retention reads acks only from a family that has
// existed that long.
func TestGkmRetentionLostAckFamilyDeletesNothingFor30Days(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	world.key1 = world.putGeneration(nil, fakeGkmPin(1))
	for epoch := uint64(0); epoch <= 3; epoch += 1 {
		world.putEpoch(epoch)
	}
	fixture.clock.Advance(31 * 24 * time.Hour)
	world.sweep()
	if standing := world.standingEpochs(3); len(standing) != 4 {
		t.Fatalf("epochs with no ack family: %v", standing)
	}
	world.putAck(testId("sc-leaf-x"), 3, fixture.clock.Now())
	fixture.clock.Advance(29 * 24 * time.Hour)
	world.sweep()
	if standing := world.standingEpochs(3); len(standing) != 4 {
		t.Fatalf("epochs with a family 29 days old: %v", standing)
	}
	fixture.clock.Advance(24 * time.Hour)
	world.putAck(testId("sc-leaf-x"), 3, fixture.clock.Now())
	world.sweep()
	if standing := world.standingEpochs(3); !slicesEqual(standing, []uint64{3}) {
		t.Errorf("epochs with a family 30 days old: %v", standing)
	}
}

// The objects a sweep's TTLs judge, each put at the clock's time.
type gkmTtlWorld struct {
	*gkmReconcilerWorld
	key2         *sidecar.EvsRepoKey
	leaf         sidecar.Id
	revoked      sidecar.Id
	recipient    sidecar.Id
	ref          []byte
	staleWrapKey string
	oldKeyWrap   string
	newKeyWrap   string
	g1WrapKey    string
	staleRecover string
	welcomeKey   string
	pointerKey   string
	kpKey        string
	kpClaimKey   string
	revokedKpKey string
	readerKeyKey string
}

// A delivery key of the group under generation, c8 and recipient, k8 from fill.
func (self *gkmReconcilerWorld) wrapKey(generation uint64, c8 string, recipient sidecar.Id, fill byte) string {
	return GkmWrapRecipientPrefix(self.groupId, generation, c8, "s:"+sidecar.EvsKeyId(recipient)) + hex.EncodeToString(bytes.Repeat([]byte{fill}, 8))
}

// §2.8's TTLs on a fake clock: a lost claim's staged deliveries and recovery wraps at 24 h, a generation's deliveries
// once the next generation exists, a delivery to an older key 30 days after one to a newer key, KeyPackages and
// claims at 90 days and a revoked sidecar's KeyPackages at once, a ReaderKey 400 days past its not_after and a revoked
// sidecar's at it, and Welcomes at 90 days with a pointer gone at its recipient's ack.
func TestGkmSweepHonorsEachTtl(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	leaf, revoked, recipient := testId("sc-leaf"), testId("sc-revoked"), testId("sc-recipient")
	for _, sidecarId := range []sidecar.Id{leaf, revoked, recipient} {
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
	// a Welcome and its pointer, and the recipient's ack past it
	welcomeKey := GkmWelcomeKey(world.groupId, 1)
	fixture.put("meta-2", welcomeKey, []byte("a Welcome"))
	ref := bytes.Repeat([]byte{0xcd}, gkmKeyPackageRefByteCount)
	pointerKey := GkmWelcomePointerKey(recipient, world.groupId, 1)
	fixture.put("meta-1", pointerKey, fixture.marshal(&protocol.GkmWelcomePointer{GroupId: world.groupId.Bytes(), Epoch: 1, KeyPackageRef: ref}))
	// KeyPackages and a claim
	kpKey, _ := GkmKeyPackageKey(leaf, bytes.Repeat([]byte{0x11}, gkmKeyPackageRefByteCount))
	kpClaimKey, _ := GkmKeyPackageClaimKey(leaf, bytes.Repeat([]byte{0x22}, gkmKeyPackageRefByteCount))
	revokedKpKey, _ := GkmKeyPackageKey(revoked, bytes.Repeat([]byte{0x33}, gkmKeyPackageRefByteCount))
	for _, key := range []string{kpKey, kpClaimKey, revokedKpKey} {
		fixture.put("meta-1", key, []byte("a KeyPackage or claim"))
	}
	// ReaderKeys lapsing in 7 days
	readerKeyKey, revokedReaderKeyKey := GkmReaderKeyKey(leaf), GkmReaderKeyKey(revoked)
	for sidecarId, key := range map[sidecar.Id]string{leaf: readerKeyKey, revoked: revokedReaderKeyKey} {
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
	if stands("meta-1", revokedKpKey) {
		t.Errorf("a revoked sidecar's KeyPackage stayed")
	}

	fixture.clock.Advance(time.Hour)
	world.sweep()
	if stands("meta-2", staleWrapKey) || stands("meta-2", staleRecovery) {
		t.Errorf("a lost claim's staged objects stayed past 24 h")
	}
	if !stands("meta-2", oldKeyWrap) || !stands("meta-2", newKeyWrap) {
		t.Errorf("a current generation's deliveries went early")
	}

	world.putAck(recipient, 1, fixture.clock.Now())
	fixture.clock.Advance(7 * 24 * time.Hour)
	world.sweep()
	if stands("meta-1", pointerKey) {
		t.Errorf("a Welcome pointer stayed past its recipient's ack")
	}
	if stands("meta-1", revokedReaderKeyKey) || !stands("meta-1", readerKeyKey) {
		t.Errorf("past not_after the revoked sidecar's ReaderKey stands %t, the closed one's %t", stands("meta-1", revokedReaderKeyKey), stands("meta-1", readerKeyKey))
	}
	if !stands("meta-2", welcomeKey) || !stands("meta-1", kpKey) || !stands("meta-1", kpClaimKey) {
		t.Errorf("an object went before its 90 days")
	}

	fixture.clock.Advance(30 * 24 * time.Hour)
	world.sweep()
	if stands("meta-2", oldKeyWrap) || !stands("meta-2", newKeyWrap) {
		t.Errorf("a delivery to an older key 30 days after one to a newer key")
	}

	fixture.clock.Advance(60 * 24 * time.Hour)
	world.sweep()
	if stands("meta-2", welcomeKey) || stands("meta-1", kpKey) || stands("meta-1", kpClaimKey) {
		t.Errorf("a Welcome, KeyPackage or claim stayed past 90 days")
	}

	fixture.clock.Advance(309 * 24 * time.Hour)
	world.sweep()
	if !stands("meta-1", readerKeyKey) {
		t.Errorf("a ReaderKey went before 400 days past its not_after")
	}
	fixture.clock.Advance(2 * 24 * time.Hour)
	world.sweep()
	if stands("meta-1", readerKeyKey) {
		t.Errorf("a ReaderKey stayed 400 days past its not_after")
	}
}

// A preservation hold pauses every sweep in its scope, and no hold pauses ShredGroup (owner decision 133).
func TestGkmHoldPausesEverySweepButNotShredGroup(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	leaf := testId("sc-leaf")
	world.state.sidecarNetworks[leaf] = world.networkId
	world.key1 = world.putGeneration(nil, fakeGkmPin(1))
	for epoch := uint64(0); epoch <= 3; epoch += 1 {
		world.putEpoch(epoch)
	}
	staleWrapKey := world.wrapKey(1, "00000000000000ff", leaf, 1)
	fixture.put("meta-2", staleWrapKey, []byte("a lost claim's delivery"))
	kpKey, _ := GkmKeyPackageKey(leaf, bytes.Repeat([]byte{0x11}, gkmKeyPackageRefByteCount))
	fixture.put("meta-1", kpKey, []byte("a KeyPackage"))
	recoveryKey := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, gkmTestC8(world.key1), "00000000000000b1")
	fixture.put("meta-1", recoveryKey, gkmTestRecoveryCiphertext(1))
	world.putAck(leaf, 3, fixture.clock.Now())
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
	world.putAck(leaf, 3, fixture.clock.Now())
	world.sweep()
	if len(world.standingEpochs(3)) != 4 || fixture.object("meta-2", staleWrapKey) == nil || fixture.object("meta-1", kpKey) == nil {
		t.Fatalf("a sweep deleted under a hold")
	}
	if err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, true, fixture.settings); err != nil {
		t.Fatal(err)
	}
	if len(world.standingEpochs(3)) != 0 || fixture.object("meta-2", staleWrapKey) != nil || fixture.object("meta-1", recoveryKey) != nil {
		t.Errorf("ShredGroup kept the group's objects under a hold")
	}
}

// ShredGroup deletes the group's objects, its recovery wraps on every cluster and {gka_}; a straggler a write in
// flight lands after it is deleted by the repeat, which then deletes the forms, and a third run is harmless.
func TestGkmShredGroupDeletesTheGroupAndIsSafeToRepeat(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	world.key1 = world.putGeneration(nil, fakeGkmPin(1))
	world.putEpoch(0)
	world.putEpoch(1)
	recoveryKeys := []string{
		GkmRecoveryWrapKey(world.memberId, world.groupId, 1, gkmTestC8(world.key1), "00000000000000b1"),
		GkmRecoveryWrapKey(testId("member-b"), world.groupId, 1, gkmTestC8(world.key1), "00000000000000b2"),
	}
	otherGroupRecovery := GkmRecoveryWrapKey(world.memberId, testId("group-other"), 1, gkmTestC8(world.key1), "00000000000000b1")
	fixture.put("meta-1", recoveryKeys[0], gkmTestRecoveryCiphertext(1))
	fixture.put("meta-2", recoveryKeys[1], gkmTestRecoveryCiphertext(2))
	fixture.put("meta-1", otherGroupRecovery, gkmTestRecoveryCiphertext(3))
	world.putAck(testId("sc-leaf"), 1, fixture.clock.Now())
	shred := func(final bool) {
		if err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, final, fixture.settings); err != nil {
			t.Fatal(err)
		}
	}
	shred(false)
	if fixture.object("meta-2", GkmGenerationKey(world.groupId, 1)) != nil || len(world.standingEpochs(1)) != 0 ||
		fixture.object("meta-1", recoveryKeys[0]) != nil || fixture.object("meta-2", recoveryKeys[1]) != nil {
		t.Errorf("step 3 left the group's objects")
	}
	if fixture.object("meta-1", otherGroupRecovery) == nil {
		t.Errorf("step 3 deleted another group's recovery wrap")
	}
	if fieldValues, _ := fixture.host.Redis.HashGetAll(fixture.ctx, GkmAckRedisKey(world.groupId)); len(fieldValues) != 0 {
		t.Errorf("step 3 left {gka_}")
	}
	if fixture.object("meta-2", GkmFormKey(world.repoId, 1)) == nil || fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) == nil {
		t.Fatalf("step 3 deleted the binding the repeat reads")
	}
	// a commit in flight at step 3 lands after it
	world.putEpoch(2)
	fixture.clock.Advance(10 * time.Minute)
	shred(true)
	if len(world.standingEpochs(2)) != 0 || fixture.object("meta-2", GkmFormKey(world.repoId, 1)) != nil ||
		fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) != nil {
		t.Errorf("step 6 left a straggler, an owner or the forms")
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
		world.putEpoch(0)
		world.putEpoch(1)
		fixture.put("meta-1", GkmRecoveryWrapKey(world.memberId, world.groupId, 1, gkmTestC8(world.key1), "00000000000000b1"), gkmTestRecoveryCiphertext(1))
		world.putAck(testId("sc-leaf"), 1, fixture.clock.Now())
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
			// a generation, two epochs, a recovery wrap, the owner marker, the form and the acks
			if asked != allowed || allowed < 7 || fixture.object("meta-2", GkmFormKey(world.repoId, 1)) != nil {
				t.Fatalf("a whole shred asked %d times for %d objects", asked, removed)
			}
			return
		}
		// the acks are no object
		if !errors.Is(err, returned) || asked != allowed+1 || allowed < removed || removed < allowed-1 {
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
	world.putEpoch(1)
	world.putAck(testId("leaf"), 1, fixture.clock.Now())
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
		fixture.object("meta-2", GkmEpochKey(world.groupId, 1)) == nil || fixture.object("meta-1", wrap) == nil {
		t.Fatal("the refused shred changed an object")
	}
	if _, found, err := fixture.host.Redis.HashGet(fixture.ctx, GkmAckRedisKey(world.groupId), gkmAckSinceField); err != nil || !found {
		t.Fatalf("a foreign form deleted the group's acks: %v", err)
	}
}

// An ack hash spans metadata clusters. A second repo with the same group id on a different
// cluster makes deletion ambiguous, including the recovery wraps on that cluster.
func TestGkmShredGroupRefusesConflictingClusterOwners(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	fixture.fileForm(testId("other repo"), "meta-1", 1, world.groupId)
	world.putAck(testId("leaf"), 1, fixture.clock.Now())
	wrap := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "00000000000000a1", "00000000000000b1")
	fixture.put("meta-1", wrap, gkmTestRecoveryCiphertext(1))
	err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, true, fixture.settings)
	if !errors.Is(err, errGkmStoreFault) || fixture.object("meta-1", wrap) == nil || fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) == nil {
		t.Fatalf("conflicting markers did not stop the shred: %v", err)
	}
	if _, found, err := fixture.host.Redis.HashGet(fixture.ctx, GkmAckRedisKey(world.groupId), gkmAckSinceField); err != nil || !found {
		t.Fatalf("conflicting markers lost the acks: %v", err)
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
	world.putEpoch(1)
	world.putEpoch(2)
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
		{key: GkmEpochKey(world.groupId, 2), result: sidecartest.FailBeforeApply},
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
		if !wantOwner && (fixture.object("meta-1", wrap) != nil || len(world.standingEpochs(2)) != 0) {
			t.Fatal("the marker was deleted before the group was empty")
		}
	}
	if err := shred(); err != nil || fixture.object("meta-2", form) != nil {
		t.Fatalf("final retry: %v", err)
	}
}

// A form left by itself can be retired. It cannot authorize cleanup of a group whose owner
// is missing while its epochs, acks or recovery wraps still stand.
func TestGkmShredGroupMissingOwnerCannotSelectData(t *testing.T) {
	for _, kind := range []string{"epoch", "ack", "wrap"} {
		world := newGkmReconcilerWorld(t)
		fixture := world.fixture
		cluster := fixture.cluster("meta-2")
		if err := cluster.Delete(fixture.ctx, GkmGroupOwnerKey(world.groupId)); err != nil {
			t.Fatal(err)
		}
		wrap := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "00000000000000a1", "00000000000000b1")
		switch kind {
		case "epoch":
			world.putEpoch(1)
		case "ack":
			world.putAck(testId("leaf"), 1, fixture.clock.Now())
		case "wrap":
			fixture.put("meta-1", wrap, gkmTestRecoveryCiphertext(1))
		}
		for _, final := range []bool{false, true} {
			err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, final, fixture.settings)
			if !errors.Is(err, errGkmStoreFault) || fixture.object("meta-2", GkmFormKey(world.repoId, 1)) == nil {
				t.Fatalf("marker missing with %s remaining, final=%v: %v", kind, final, err)
			}
		}
		_, ack, err := fixture.host.Redis.HashGet(fixture.ctx, GkmAckRedisKey(world.groupId), gkmAckSinceField)
		if err != nil || kind == "ack" && !ack || kind == "epoch" && len(world.standingEpochs(1)) == 0 ||
			kind == "wrap" && fixture.object("meta-1", wrap) == nil {
			t.Fatalf("the unowned %s was lost: %v", kind, err)
		}
	}
}

// A matching repository id alone cannot authorize cleanup under a marker from another network.
func TestGkmShredGroupRequiresTheRepositoryNetworkOnEveryMarker(t *testing.T) {
	for _, network := range [][]byte{nil, {1}, sidecar.Id{}.Bytes(), testId("another network").Bytes()} {
		world := newGkmReconcilerWorld(t)
		fixture := world.fixture
		cluster := fixture.cluster("meta-2")
		world.putEpoch(1)
		other := testId("another group")
		fixture.fileForm(world.repoId, "meta-2", 2, other)
		ownerKey := GkmGroupOwnerKey(other)
		if err := cluster.Delete(fixture.ctx, ownerKey); err != nil {
			t.Fatal(err)
		}
		fixture.put("meta-2", ownerKey, fixture.marshal(&protocol.GkmGroupOwner{RepoId: world.repoId.Bytes(), NetworkId: network}))
		if keys, err := RepoAckKeys(fixture.ctx, cluster, world.repoId); !errors.Is(err, errGkmStoreFault) || keys != nil {
			t.Fatalf("unexpected network authorized an ack snapshot: %v, %v", keys, err)
		}
		for _, final := range []bool{false, true} {
			err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, final, fixture.settings)
			if !errors.Is(err, errGkmStoreFault) || len(world.standingEpochs(1)) != 1 || fixture.object("meta-2", ownerKey) == nil {
				t.Fatalf("unexpected owner network %x, final=%v: %v", network, final, err)
			}
		}
	}
}

// The first group still has its marker. A later form has lost its marker, but its surviving
// objects prove that this is not a retry after all dependent deletes succeeded.
func TestGkmShredGroupPreflightsMixedHistoriesBeforeAnyDeletion(t *testing.T) {
	for _, kind := range []string{"epoch", "ack without since", "recovery", "legacy recovery"} {
		world := newGkmReconcilerWorld(t)
		fixture := world.fixture
		cluster := fixture.cluster("meta-2")
		settings := *fixture.settings
		settings.ListPageCount = 1
		world.putEpoch(1)
		world.putAck(testId("first leaf"), 1, fixture.clock.Now())
		firstWrap := GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "00000000000000a1", "00000000000000b1")
		fixture.put("meta-1", firstWrap, gkmTestRecoveryCiphertext(1))
		other := testId("unbound group")
		fixture.fileForm(world.repoId, "meta-2", 2, other)
		if err := cluster.Delete(fixture.ctx, GkmGroupOwnerKey(other)); err != nil {
			t.Fatal(err)
		}
		field := sidecar.EvsKeyId(testId("second leaf"))
		var key string
		switch kind {
		case "epoch":
			key = GkmEpochKey(other, 1)
			fixture.put("meta-2", key, []byte("synthetic epoch"))
		case "ack without since":
			if err := fixture.host.Redis.HashSet(fixture.ctx, GkmAckRedisKey(other), map[string][]byte{
				field: gkmAckValue(2, fixture.clock.Now()),
			}); err != nil {
				t.Fatal(err)
			}
		case "recovery", "legacy recovery":
			key = GkmRecoveryWrapKey(world.memberId, other, 1, "00000000000000a2", "00000000000000b2")
			if kind == "legacy recovery" {
				key += "/extra"
			}
			fixture.put("meta-1", key, gkmTestRecoveryCiphertext(2))
		}
		err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, true, &settings)
		if !errors.Is(err, errGkmStoreFault) || len(world.standingEpochs(1)) != 1 || fixture.object("meta-1", firstWrap) == nil ||
			fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) == nil || fixture.object("meta-2", GkmFormKey(world.repoId, 1)) == nil ||
			fixture.object("meta-2", GkmFormKey(world.repoId, 2)) == nil {
			t.Fatalf("mixed history with %s did not stop before deletion: %v", kind, err)
		}
		if _, found, err := fixture.host.Redis.HashGet(fixture.ctx, GkmAckRedisKey(world.groupId), gkmAckSinceField); err != nil || !found {
			t.Fatalf("mixed history with %s lost earlier acks: %v", kind, err)
		}
		switch kind {
		case "epoch":
			if fixture.object("meta-2", key) == nil {
				t.Fatal("lost a markerless epoch")
			}
		case "ack without since":
			if _, found, err := fixture.host.Redis.HashGet(fixture.ctx, GkmAckRedisKey(other), field); err != nil || !found {
				t.Fatalf("lost a markerless ack without since: %v", err)
			}
		default:
			if fixture.object("meta-1", key) == nil {
				t.Fatal("lost a markerless recovery wrap")
			}
		}
	}
}

// Legacy migration admitted opaque suffixes below a member and group.
func TestGkmShredGroupCoversNestedLegacyRecoveryKeys(t *testing.T) {
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ARRIVING)
	fixture := world.fixture
	fixture.fileForm(world.repoId, "meta-2", 1, world.groupId)
	key := GkmRecoveryWrapKey(testId("member"), world.groupId, 1, "0123456789abcdef", "fedcba9876543210") + "/extra"
	if status := world.migrate(key, []byte("legacy recovery")); status != http.StatusOK || fixture.object("meta-2", key) == nil {
		t.Fatalf("legacy recovery migration: %d", status)
	}
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_MOVED, testId("migration"))
	err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, true, fixture.settings)
	if err != nil || fixture.object("meta-2", key) != nil {
		t.Fatalf("legacy recovery survived: %v", err)
	}
}

// A missing repository or unavailable ack store cannot prove that the final pass is safe.
func TestGkmShredGroupRequiresBothStores(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	cluster := fixture.cluster("meta-2")
	host := fixture.host.ServiceHost()
	world.putEpoch(1)
	withoutRedis := *host
	withoutRedis.Redis = nil
	if err := ShredGroup(fixture.ctx, &withoutRedis, cluster, world.repoId, true, fixture.settings); err == nil {
		t.Fatal("shred succeeded without Redis")
	}
	if err := cluster.Delete(fixture.ctx, GkmEvsRepoKey(world.repoId)); err != nil {
		t.Fatal(err)
	}
	err := ShredGroup(fixture.ctx, host, cluster, world.repoId, true, fixture.settings)
	if !errors.Is(err, errGkmRepoNotFound) || len(world.standingEpochs(1)) != 1 {
		t.Fatalf("missing repository did not stop the shred: %v", err)
	}
}

func TestGkmShredAckPresenceOnBothMemoryStores(t *testing.T) {
	fixture := newGkmFixture(t)
	memory, err := sidecar.NewStorageMemory(t.Context(), fixture.clock, sidecartest.NewFakeSequenceCeiling(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(memory.Close)
	key := GkmAckRedisKey(testId("ack presence"))
	for _, redis := range []sidecar.Redis{fixture.host.Redis, memory} {
		check := func(want int64) {
			t.Helper()
			reply, err := redis.RunScript(t.Context(), gkmAckExistsScript, []string{key}, nil)
			if err != nil || reply == nil || reply.Kind != sidecar.RedisReplyInteger || reply.Integer != want {
				t.Fatalf("ack presence on %T: %v, %v, want %d", redis, reply, err, want)
			}
		}
		check(0)
		if err := redis.HashSet(t.Context(), key, map[string][]byte{"leaf": []byte("ack")}); err != nil {
			t.Fatal(err)
		}
		check(1)
		if err := redis.Delete(t.Context(), []string{key}); err != nil {
			t.Fatal(err)
		}
		check(0)
	}
}

type gkmShredBrokenPage struct {
	sidecar.BlobCluster
	groupId   sidecar.Id
	malformed string
}

func (self *gkmShredBrokenPage) List(ctx context.Context, prefix string, after string, count int) ([]*sidecar.BlobInfo, bool, error) {
	if prefix == GkmGroupPrefix(self.groupId) && after == GkmEpochKey(self.groupId, 1) {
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

// The first page has an owned epoch and the second page is invalid. Even the valid first page must survive.
func TestGkmShredGroupPreflightsEveryOwnedPage(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	world.putEpoch(1)
	world.putAck(testId("leaf"), 1, fixture.clock.Now())
	settings := *fixture.settings
	settings.ListPageCount = 1
	for _, malformed := range []string{"outside prefix", "nested path", "lost owner"} {
		cluster := &gkmShredBrokenPage{BlobCluster: fixture.cluster("meta-2"), groupId: world.groupId, malformed: malformed}
		for _, final := range []bool{false, true} {
			err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, final, &settings)
			if !errors.Is(err, errGkmStoreFault) || len(world.standingEpochs(1)) != 1 ||
				fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)) == nil ||
				fixture.object("meta-2", GkmFormKey(world.repoId, 1)) == nil {
				t.Fatalf("%s, final=%v did not stop before the first delete: %v", malformed, final, err)
			}
			if _, found, err := fixture.host.Redis.HashGet(fixture.ctx, GkmAckRedisKey(world.groupId), gkmAckSinceField); err != nil || !found {
				t.Fatalf("%s lost the ack family: %v", malformed, err)
			}
		}
	}
}

func TestGkmShredGroupRefusesMalformedRecoveryInASelectedGroup(t *testing.T) {
	world := newGkmReconcilerWorld(t)
	fixture := world.fixture
	world.putEpoch(1)
	key := gkmRecoveryKeyPrefix + "invalid-member/" + sidecar.EvsKeyId(world.groupId) + "/legacy"
	fixture.put("meta-1", key, []byte("synthetic recovery"))
	err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), fixture.cluster("meta-2"), world.repoId, true, fixture.settings)
	if !errors.Is(err, errGkmStoreFault) || len(world.standingEpochs(1)) != 1 || fixture.object("meta-1", key) == nil {
		t.Fatalf("invalid recovery key in a selected group did not stop cleanup: %v", err)
	}
}
