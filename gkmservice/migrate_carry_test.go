package gkmservice

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"strconv"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A source that turns its key while its history is copied has its mover form the arrival again with the longer ladder: gkm
// takes the later form of the same move over its first and that form's ladder, and refuses one of another move, one that
// leaves out a generation the form before it carries, and one that follows a form no move made.
func TestGkmMovedFormFollowsTheSameMovesForm(t *testing.T) {
	world := newGkmGroupWorld(t)
	fixture := world.fixture
	fixture.settings.DraftMls = false
	fixture.start()
	migrationId, otherMigrationId := testId("the move"), testId("another move")
	genesis := sha256.Sum256([]byte("source authorization log"))
	sourceGroup := testId("the source's group")
	sourceSigner := &gkmTestSidecar{sidecarId: testId("source signer"), privateKey: bridge.TestSigningKey("synthetic source key")}
	key, first := world.firstGeneration(sourceSigner, sourceGroup, fixture.clock.Now(), fakeGkmPin(900))
	_, second := world.nextGenerationIn(sourceGroup, key)
	arriving := func(migrationId sidecar.Id) {
		t.Helper()
		cluster := fixture.cluster("meta-2")
		info, err := cluster.Head(fixture.ctx, GkmEvsRepoKey(world.repoId))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cluster.PutIfMatch(fixture.ctx, GkmEvsRepoKey(world.repoId), info.Etag, fixture.marshal(&protocol.EvsRepoObject{
			RepoId: world.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Format: 1, NetworkId: sidecar.Id(fixture.networkId).Bytes(),
			State:       protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING,
			MigrationId: migrationId.Bytes(), MigrationSourceGenesis: genesis[:],
		}), nil); err != nil {
			t.Fatal(err)
		}
		fixture.clock.Advance(fixture.settings.RepoCacheTtl)
	}
	form := func(migrationId sidecar.Id, groupId sidecar.Id, previousGroupId sidecar.Id, generations ...*bridge.Signed) []byte {
		t.Helper()
		ladder := sidecar.NewGkmMovedLadderFold(world.repoId)
		for _, generation := range generations {
			if err := ladder.Add(fixture.marshal(generation)); err != nil {
				t.Fatal(err)
			}
		}
		move := &sidecar.GkmMovedLadder{MigrationId: migrationId, SourceGenesis: genesis, Digest: ladder.Digest(), Cause: sidecar.GkmCauseRequest}
		signed, err := world.admin.sign(gkmGroupFormPurpose, bridge.SignedType_SIGNED_GROUP_FORM, fixture.marshal(&protocol.GroupForm{
			RepoId: world.repoId.Bytes(), GroupId: groupId.Bytes(), PreviousGroupId: previousGroupId.Bytes(),
			Generation: uint64(len(generations)), Auth: fakeGkmPin(10), Moved: move.Bytes(),
		}), nil)
		if err != nil {
			t.Fatal(err)
		}
		return fixture.marshal(&protocol.GkmGroupReformRequest{Form: signed})
	}
	post := func(body []byte) int {
		t.Helper()
		return fixture.serve(http.MethodPost, "/gkm/repos/"+sidecar.EvsKeyId(world.repoId)+"/forms", world.adminToken, body).Code
	}
	ladder := func(groupId sidecar.Id, generations ...*bridge.Signed) int {
		t.Helper()
		path := "/gkm/groups/" + sidecar.EvsKeyId(groupId) + "/ladder"
		return fixture.serve(http.MethodPost, path, world.adminToken, fixture.marshal(&protocol.GkmLadderRequest{Generations: generations})).Code
	}

	arriving(migrationId)
	firstGroup, secondGroup := testId("the first formed group"), testId("the second formed group")
	if code := post(form(migrationId, firstGroup, sourceGroup, first)); code != http.StatusOK {
		t.Fatalf("the move's first form: %d", code)
	}
	if code := ladder(firstGroup, first); code != http.StatusOK {
		t.Fatalf("the first form's ladder: %d", code)
	}
	again := form(migrationId, secondGroup, firstGroup, first, second)
	for range 2 {
		// the second time as after a lost answer
		if code := post(again); code != http.StatusOK {
			t.Fatalf("the same move's later form: %d", code)
		}
	}
	if code := ladder(secondGroup, first, second); code != http.StatusOK {
		t.Fatalf("the later form's ladder: %d", code)
	}
	if code := post(form(migrationId, testId("a shorter group"), secondGroup, first)); code != http.StatusForbidden {
		t.Errorf("a form that leaves out a generation: %d", code)
	}
	arriving(otherMigrationId)
	if code := post(form(otherMigrationId, testId("another move's group"), secondGroup, first, second)); code != http.StatusForbidden {
		t.Errorf("a form of another move over this one's: %d", code)
	}

	// a form no move made
	unmoved := newGkmGroupWorld(t)
	unmoved.createAndActivate()
	world, fixture = unmoved, unmoved.fixture
	key, first = world.firstGeneration(sourceSigner, sourceGroup, fixture.clock.Now(), fakeGkmPin(900))
	_, second = world.nextGenerationIn(sourceGroup, key)
	arriving(migrationId)
	if code := post(form(migrationId, testId("a moved group"), world.groupId, first, second)); code != http.StatusForbidden {
		t.Errorf("a moved form over a group of the destination's own: %d", code)
	}
}

func TestGkmMovedFormAndRecoveryUseTheDestinationPolicy(t *testing.T) {
	world := newGkmGroupWorld(t)
	fixture := world.fixture
	fixture.settings.DraftMls = false
	fixture.start()
	migrationId := testId("the authorized move")
	genesis := sha256.Sum256([]byte("source authorization log"))
	otherGroup := testId("previous source group")
	sourceSigner := &gkmTestSidecar{sidecarId: testId("source-only signer"), privateKey: bridge.TestSigningKey("synthetic source key")}
	key, signedGeneration := world.firstGeneration(sourceSigner, otherGroup, fixture.clock.Now(), fakeGkmPin(900))
	raw := fixture.marshal(signedGeneration)
	ladder := sidecar.NewGkmMovedLadderFold(world.repoId)
	if err := ladder.Add(raw); err != nil {
		t.Fatal(err)
	}
	move := &sidecar.GkmMovedLadder{MigrationId: migrationId, SourceGenesis: genesis, Digest: ladder.Digest(), Cause: sidecar.GkmCauseRemove}
	replaceRepo := func(object *protocol.EvsRepoObject) {
		t.Helper()
		cluster := fixture.cluster("meta-2")
		repoKey := GkmEvsRepoKey(world.repoId)
		info, err := cluster.Head(fixture.ctx, repoKey)
		if err != nil {
			t.Fatal(err)
		}
		object.RepoId = world.repoId.Bytes()
		object.Kind = protocol.RepoKind_REPO_KIND_GENERAL
		object.Format = 1
		object.NetworkId = sidecar.Id(fixture.networkId).Bytes()
		if _, err := cluster.PutIfMatch(fixture.ctx, repoKey, info.Etag, fixture.marshal(object), nil); err != nil {
			t.Fatal(err)
		}
	}
	updateRepo := func(object *protocol.EvsRepoObject) {
		t.Helper()
		replaceRepo(object)
		fixture.clock.Advance(fixture.settings.RepoCacheTtl)
	}
	postForm := func(token string, carry *sidecar.GkmMovedLadder) int {
		t.Helper()
		form := &protocol.GroupForm{
			RepoId: world.repoId.Bytes(), GroupId: world.groupId.Bytes(), PreviousGroupId: otherGroup.Bytes(),
			Generation: 1, Auth: fakeGkmPin(10),
		}
		if carry != nil {
			form.Moved = carry.Bytes()
		}
		signed, err := world.admin.sign(gkmGroupFormPurpose, bridge.SignedType_SIGNED_GROUP_FORM, fixture.marshal(form), nil)
		if err != nil {
			t.Fatal(err)
		}
		path := "/gkm/repos/" + sidecar.EvsKeyId(world.repoId) + "/forms"
		return fixture.serve(http.MethodPost, path, token, fixture.marshal(&protocol.GkmGroupReformRequest{Form: signed})).Code
	}
	if code := postForm(world.adminToken, move); code != http.StatusForbidden {
		t.Fatalf("moved form outside its arrival: %d", code)
	}
	updateRepo(&protocol.EvsRepoObject{
		State:       protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING,
		MigrationId: migrationId.Bytes(), MigrationSourceGenesis: genesis[:],
	})
	if code := postForm(world.adminToken, nil); code != http.StatusForbidden {
		t.Fatalf("ordinary form in a cross-log arrival: %d", code)
	}
	wrongSource := *move
	wrongSource.SourceGenesis[0] ^= 1
	if code := postForm(world.adminToken, &wrongSource); code != http.StatusForbidden {
		t.Fatalf("moved form of another source: %d", code)
	}
	if code := postForm(world.adminToken, move); code != http.StatusOK {
		t.Fatalf("moved form of this arrival: %d", code)
	}
	if code := world.postLadder(world.adminToken, signedGeneration).Code; code != http.StatusOK {
		t.Fatalf("the carried ladder: %d", code)
	}
	reader := world.newReader("destination reader")
	late := world.readerWrap(world.admin, key, reader.sidecarId, reader.xwingPublicKey, sidecar.GkmDeliveryLate, fakeGkmPin(10), fixture.clock.Now())
	updateRepo(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
	if code := world.postWrap(world.adminToken, 1, gkmTestC8(key), late); code != http.StatusForbidden {
		t.Fatalf("a LATE delivery without the verified activation floor: %d", code)
	}
	updateRepo(&protocol.EvsRepoObject{
		State:       protocol.EvsRepoState_EVS_REPO_MERGE_SEALED,
		MigrationId: migrationId.Bytes(), MigrationSourceGenesis: genesis[:],
	})
	if code := world.postWrap(world.adminToken, 1, gkmTestC8(key), late); code != http.StatusForbidden {
		t.Fatalf("a LATE delivery to an arriving repo: %d", code)
	}
	// the driver delivers the moment evs has the repo active, with the arrival gkm has just read behind it
	replaceRepo(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE, MovedGkmFloor: 1})
	if code := world.postWrap(world.adminToken, 1, gkmTestC8(key), late); code != http.StatusCreated {
		t.Fatalf("a LATE delivery at the destination form's pin: %d", code)
	}

	// The newest form is enough to authorize a moved recovery wrap, even when older form bodies cannot be read.
	firstFormKey := GkmFormKey(world.repoId, 1)
	movedForm := fixture.object("meta-2", firstFormKey)
	if len(movedForm) == 0 {
		t.Fatal("the authorized moved form is missing")
	}
	cluster := fixture.cluster("meta-2")
	first, err := cluster.Head(fixture.ctx, firstFormKey)
	if err != nil {
		t.Fatal(err)
	}
	previous := testId("historical first group")
	firstForm := world.form(world.admin, previous, nil, 1)
	if _, err := cluster.PutIfMatch(fixture.ctx, firstFormKey, first.Etag, fixture.marshal(firstForm), nil); err != nil {
		t.Fatal(err)
	}
	for seq := uint64(2); seq < 6; seq++ {
		group := testId("history-" + strconv.FormatUint(seq, 10))
		form := world.form(world.admin, group, &previous, 1)
		fixture.put("meta-2", GkmFormKey(world.repoId, seq), fixture.marshal(form))
		previous = group
	}
	fixture.put("meta-2", GkmFormKey(world.repoId, 6), movedForm)
	fixture.settings.ListPageCount = 2
	fixture.start()
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpGet, KeyPrefix: firstFormKey, Result: sidecartest.FailBeforeApply,
	}); err != nil {
		t.Fatal(err)
	}

	member, excluded := testId("another reading member"), testId("a source-only member")
	binding := bytes.Repeat([]byte{3}, 32)
	fixture.auth.recovery[member] = &RecoveryWrapCoverage{Current: binding, RepoIds: []sidecar.Id{world.repoId}}
	wrap := func(recipient sidecar.Id, digest []byte) *protocol.GkmRecoveryWrapItem {
		return &protocol.GkmRecoveryWrapItem{MemberId: recipient.Bytes(), BindingPrefix: digest[:gkmPrefixByteCount], Ciphertext: gkmTestRecoveryCiphertext(1)}
	}
	batch := &protocol.GkmRecoveryWrapBatch{Items: []*protocol.GkmRecoveryWrapItem{
		wrap(excluded, binding), wrap(member, bytes.Repeat([]byte{4}, 32)), wrap(member, binding),
	}}
	path := "/gkm/groups/" + sidecar.EvsKeyId(world.groupId) + "/recovery-wraps/1/" + gkmTestC8(key) +
		"?migration=" + sidecar.EvsKeyId(migrationId)
	otherAdmin := fixture.newSidecar("different admin", memberDeviceFacts(testId("different member")))
	fixture.auth.grant(otherAdmin.sidecarId, world.repoId, sidecar.AclEvsAdmin)
	otherToken := fixture.token(otherAdmin.sidecarId, repoScope(world.repoId, "admin"))
	if code := fixture.serve(http.MethodPost, path, otherToken, fixture.marshal(batch)).Code; code != http.StatusForbidden {
		t.Fatalf("the recovery carry by a different admin: %d", code)
	}
	reply := fixture.serve(http.MethodPost, path, world.adminToken, fixture.marshal(batch))
	result := &protocol.GkmWrapBatchReply{}
	if reply.Code != http.StatusOK || proto.Unmarshal(reply.Body.Bytes(), result) != nil || len(result.GetResults()) != 3 ||
		result.GetResults()[0].GetStatus() != http.StatusConflict || result.GetResults()[1].GetStatus() != http.StatusConflict ||
		result.GetResults()[2].GetStatus() != http.StatusCreated {
		t.Fatalf("the recovery carry: %d %v", reply.Code, result.GetResults())
	}
	if entry := fixture.engine.forms.repoEntries[world.repoId]; entry != nil {
		t.Fatalf("the moved recovery lookup retained %d full forms", len(entry.forms))
	}
}
