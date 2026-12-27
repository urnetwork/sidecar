package gkmservice

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// What a shred deletes is chosen by the repo's own forms, in their order, each group with its matching owner marker;
// another repo's groups are none of it, and one form that does not read answers none at all.
func TestGkmRepoGroupsFollowOnlyTheReposForms(t *testing.T) {
	f := newGkmFixture(t)
	cluster := f.cluster("meta-1")
	repo, other := testId("held-repo"), testId("other-repo")
	first, next := testId("first-group"), testId("next-group")
	groups, err := readGkmRepoGroups(f.ctx, cluster, repo, f.settings, false)
	if err != nil || len(groups) != 0 {
		t.Fatalf("empty repo: groups=%v err=%v", groups, err)
	}
	f.placeRepo(repo, "meta-1", protocol.EvsRepoState_EVS_REPO_ACTIVE)
	f.fileForm(repo, "meta-1", 1, first)
	f.fileForm(repo, "meta-1", 2, next)
	f.fileForm(other, "meta-1", 1, testId("other-group"))
	groups, err = readGkmRepoGroups(f.ctx, cluster, repo, f.settings, false)
	if err != nil || !slices.Equal(groups, []gkmRepoGroup{{seq: 1, groupId: first, owned: true}, {seq: 2, groupId: next, owned: true}}) {
		t.Fatalf("repo's groups: groups=%v err=%v", groups, err)
	}
	f.put("meta-1", GkmFormKey(repo, 3), []byte("malformed synthetic form"))
	groups, err = readGkmRepoGroups(f.ctx, cluster, repo, f.settings, false)
	if err == nil || groups != nil {
		t.Fatalf("malformed form returned groups=%v err=%v", groups, err)
	}
}

// A form cannot select another repository's group without its own matching owner marker.
func TestGkmRepoGroupsRequireTheStoredGroupOwner(t *testing.T) {
	f := newGkmFixture(t)
	cluster := f.cluster("meta-1")
	repo, other, group := testId("held"), testId("other"), testId("group")
	f.placeRepo(repo, "meta-1", protocol.EvsRepoState_EVS_REPO_ACTIVE)
	body := f.marshal(&protocol.GroupForm{RepoId: repo.Bytes(), GroupId: group.Bytes(), Generation: 1})
	f.put("meta-1", GkmFormKey(repo, 1), f.marshal(&bridge.Signed{Body: body, Type: uint32(bridge.SignedType_SIGNED_GROUP_FORM)}))
	if groups, err := readGkmRepoGroups(f.ctx, cluster, repo, f.settings, false); !errors.Is(err, errGkmStoreFault) || groups != nil {
		t.Fatalf("group without an owner returned %v, error %v", groups, err)
	}
	// the last pass may find the marker an interrupted one deleted, and then deletes no object by it
	if groups, err := readGkmRepoGroups(f.ctx, cluster, repo, f.settings, true); err != nil || len(groups) != 1 || groups[0].owned {
		t.Fatalf("the last pass over a group without an owner returned %v, error %v", groups, err)
	}
	f.put("meta-1", GkmGroupOwnerKey(group), f.marshal(&protocol.GkmGroupOwner{RepoId: other.Bytes(), NetworkId: sidecar.Id(f.networkId).Bytes()}))
	for _, final := range []bool{false, true} {
		if groups, err := readGkmRepoGroups(f.ctx, cluster, repo, f.settings, final); !errors.Is(err, errGkmStoreFault) || groups != nil {
			t.Fatalf("another repo's group returned %v, error %v, final=%v", groups, err, final)
		}
	}
}

// gkm rereads evs's repo/ by the key evs writes, which this package builds without linking evs.
func TestGkmEvsRepoKeyIsEvssOwn(t *testing.T) {
	repoId := testId("repo-r")
	if GkmEvsRepoKey(repoId) != evsservice.RepoKey(repoId) {
		t.Errorf("gkm reads %s, evs writes %s", GkmEvsRepoKey(repoId), evsservice.RepoKey(repoId))
	}
}

// QD-442's forms, which testdata/gkm/wrap_paths.json pins for the root's builders: 20-digit numbers and 32-hex ids.
func TestGkmObjectKeysHoldQd442sForms(t *testing.T) {
	groupId := testId("group-g")
	repoId := testId("repo-r")
	sidecarId := testId("sc-a")
	hexGroup := sidecar.EvsKeyId(groupId)
	for _, key := range []struct {
		got  string
		want string
	}{
		{got: GkmGenerationKey(groupId, 2), want: "gkm/" + hexGroup + "/gen/00000000000000000002"},
		{got: GkmFormKey(repoId, 1), want: "gkm/repo/" + sidecar.EvsKeyId(repoId) + "/00000000000000000001"},
		{got: GkmGroupOwnerKey(groupId), want: "gkm/" + hexGroup + "/owner"},
		{got: GkmGroupClosedKey(groupId), want: "gkm/" + hexGroup + "/closed"},
		{got: GkmReaderKeyKey(sidecarId), want: "gkm/rk/" + sidecar.EvsKeyId(sidecarId)},
	} {
		if key.got != key.want {
			t.Errorf("%s, want %s", key.got, key.want)
		}
	}
	if number, ok := parseGkmKeyNumber("18446744073709551615"); !ok || number != ^uint64(0) {
		t.Errorf("the largest number: %d %v", number, ok)
	}
	if _, ok := parseGkmKeyNumber("18446744073709551616"); ok {
		t.Error("a number past uint64 read back")
	}
}

// FS-63's gkm leg: a group's objects land on the cluster its repo's place/ names, even once place_new names another,
// and a restarted process resolves the same cluster; a place/ 404 is cached for 5 s and then clears.
func TestGkmGroupObjectsLandOnTheReposClusterAcrossARestart(t *testing.T) {
	repoId := testId("repo-r")
	groupId := testId("group-g")
	writes := 0
	fixture := newGkmFixtureWith(t, func(settings *GkmServiceSettings, deps *GkmEngineDeps) {
		deps.testServes = map[string]func(engine *GkmEngine, request *GkmRequest){
			// a claim's create, on the request's cluster
			"POST /gkm/groups/{group_id}/gen/{g}": func(engine *GkmEngine, request *GkmRequest) {
				writes += 1
				key := GkmGenerationKey(*request.GroupId, uint64(writes))
				writeCtx, ok := request.SpendWrites(request.Cluster, "", engine.settings.Prices.create(len("generation")))
				if !ok {
					return
				}
				if _, err := createGkmObject(writeCtx, request.Cluster, key, []byte("generation"), engine.settings.ObjectMaxByteCount); err != nil {
					request.Unavailable()
					return
				}
				request.Reply(nil)
			},
		}
	})
	writer := testId("sc-writer")
	fixture.auth.admit(writer, memberDeviceFacts(testId("member-m")))
	fixture.auth.grant(writer, repoId, sidecar.AclEvsWrite)
	token := fixture.token(writer, repoScope(repoId, "rw"))
	claimPath := "/gkm/groups/" + sidecar.EvsKeyId(groupId) + "/gen/1"
	formsPath := "/gkm/repos/" + sidecar.EvsKeyId(repoId) + "/forms"

	// before evs places the repo: 404, which the process keeps 5 s
	if recorder := fixture.serve(http.MethodGet, formsPath, token, nil); recorder.Code != http.StatusNotFound {
		t.Fatalf("an unplaced repo: %d", recorder.Code)
	}
	fixture.placeRepo(repoId, "meta-2", protocol.EvsRepoState_EVS_REPO_ACTIVE)
	fixture.fileForm(repoId, "meta-2", 1, groupId)
	if recorder := fixture.serve(http.MethodGet, formsPath, token, nil); recorder.Code != http.StatusNotFound {
		t.Errorf("a 404 within its 5 s: %d", recorder.Code)
	}
	fixture.clock.Advance(fixture.settings.Place.NotFoundTtl)
	if recorder := fixture.serve(http.MethodGet, formsPath, token, nil); recorder.Code != http.StatusOK {
		t.Errorf("a placed repo once the 404 cleared: %d", recorder.Code)
	}

	if recorder := fixture.serve(http.MethodPost, claimPath, token, nil); recorder.Code != http.StatusOK {
		t.Fatalf("a claim: %d", recorder.Code)
	}
	if fixture.object("meta-2", GkmGenerationKey(groupId, 1)) == nil || fixture.object("meta-1", GkmGenerationKey(groupId, 1)) != nil {
		t.Error("the group's object is not on the repo's cluster alone")
	}
	// place_new moves to the first cluster, and the process restarts with nothing cached
	fixture.host.Blobs.SetNewRepoClusterId("meta-1")
	fixture.start()
	if recorder := fixture.serve(http.MethodPost, claimPath, token, nil); recorder.Code != http.StatusOK {
		t.Fatalf("a claim after the restart: %d", recorder.Code)
	}
	if fixture.object("meta-2", GkmGenerationKey(groupId, 2)) == nil || fixture.object("meta-1", GkmGenerationKey(groupId, 2)) != nil {
		t.Error("the restarted process resolved another cluster")
	}
}

// A create answers the winner on a 412 and nothing for equal bytes, reads back a lost answer, and sends once more a
// create that never landed (§11.8's unknown row).
func TestGkmCreateAnswersTheWinnerAndResolvesLostAnswers(t *testing.T) {
	fixture := newGkmFixture(t)
	ctx := fixture.spentCtx()
	cluster := fixture.cluster("meta-1")
	key := "gkm/" + sidecar.EvsKeyId(testId("group-g")) + "/gen/00000000000000000002"
	if winner, err := createGkmObject(ctx, cluster, key, []byte("mine"), 1024); err != nil || winner != nil {
		t.Fatalf("the first create: %q %v", winner, err)
	}
	if winner, err := createGkmObject(ctx, cluster, key, []byte("mine"), 1024); err != nil || winner != nil {
		t.Errorf("a retry of equal bytes: %q %v", winner, err)
	}
	if winner, err := createGkmObject(ctx, cluster, key, []byte("theirs"), 1024); err != nil || string(winner) != "mine" {
		t.Errorf("a loser: %q %v", winner, err)
	}
	// the store took the create and the answer was lost: the read finds it
	lostKey := "gkm/" + sidecar.EvsKeyId(testId("group-g")) + "/gen/00000000000000000003"
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: lostKey, Result: sidecartest.ApplyThenDrop}); err != nil {
		t.Fatal(err)
	}
	if winner, err := createGkmObject(ctx, cluster, lostKey, []byte("mine"), 1024); err != nil || winner != nil {
		t.Errorf("a lost answer: %q %v", winner, err)
	}
	// the create never reached the store: it goes again
	sentKey := "gkm/" + sidecar.EvsKeyId(testId("group-g")) + "/gen/00000000000000000004"
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: sentKey, Result: sidecartest.FailBeforeApply}); err != nil {
		t.Fatal(err)
	}
	if winner, err := createGkmObject(ctx, cluster, sentKey, []byte("mine"), 1024); err != nil || winner != nil {
		t.Errorf("a create that never landed: %q %v", winner, err)
	}
	if !bytes.Equal(fixture.object("meta-1", sentKey), []byte("mine")) {
		t.Error("the second send did not land")
	}
	// the create never left this process: it is neither read back nor sent again
	unsentKey := "gkm/" + sidecar.EvsKeyId(testId("group-g")) + "/gen/00000000000000000005"
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: unsentKey, Result: sidecartest.Unsent}); err != nil {
		t.Fatal(err)
	}
	gets := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpGet)
	puts := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpPut)
	if winner, err := createGkmObject(ctx, cluster, unsentKey, []byte("mine"), 1024); !errors.Is(err, sidecar.ErrBlobUnsent) || winner != nil {
		t.Errorf("a create that was never sent: %q %v", winner, err)
	}
	if reads := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpGet) - gets; reads != 0 {
		t.Errorf("%d reads after a create that was never sent", reads)
	}
	if writes := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpPut) - puts; writes != 0 {
		t.Errorf("%d writes reached the store for a create that was never sent", writes)
	}
}

// repo/ and the GroupForms are cached at most 5 s, so a state change is seen within that. An active repo's deletion
// stands in for any change of a state its creation does not move on from within moments; a keying repo/'s ttl is
// TestGkmRepoCacheKeepsAKeyingRepoOnlyItsKeyingTtl's.
func TestGkmRepoAndFormCachesHoldAnAnswerAtMostTheirTtl(t *testing.T) {
	fixture := newGkmFixture(t)
	repoId := testId("repo-r")
	fixture.placeRepo(repoId, "meta-1", protocol.EvsRepoState_EVS_REPO_ACTIVE)
	cluster := fixture.cluster("meta-1")
	object, err := fixture.engine.repos.read(fixture.ctx, cluster, repoId)
	if err != nil || object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Fatalf("repo/: %v %v", object, err)
	}
	info, err := cluster.Head(fixture.ctx, GkmEvsRepoKey(repoId))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfMatch(fixture.ctx, GkmEvsRepoKey(repoId), info.Etag, fixture.marshal(&protocol.EvsRepoObject{
		RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, State: protocol.EvsRepoState_EVS_REPO_DELETED, Format: 1,
	}), nil); err != nil {
		t.Fatal(err)
	}
	if object, _ := fixture.engine.repos.read(fixture.ctx, cluster, repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_ACTIVE {
		t.Error("the cache did not hold its answer")
	}
	fixture.clock.Advance(fixture.settings.RepoCacheTtl)
	if object, _ := fixture.engine.repos.read(fixture.ctx, cluster, repoId); object.GetState() != protocol.EvsRepoState_EVS_REPO_DELETED {
		t.Error("the cache held its answer past its ttl")
	}

	groupId := testId("group-g")
	fixture.fileForm(repoId, "meta-1", 1, groupId)
	forms, err := fixture.engine.forms.forms(fixture.ctx, cluster, repoId)
	if err != nil || len(forms) != 1 || forms[0].GroupId != groupId {
		t.Fatalf("forms: %v %v", forms, err)
	}
	if repoOf, ok := fixture.engine.forms.groupRepo(groupId); !ok || repoOf != repoId {
		t.Error("the group's repo was not remembered")
	}
	// a stored form of another repo is a fault, never a group of this one
	otherRepoId := testId("repo-other")
	fixture.put("meta-1", GkmFormKey(otherRepoId, 1), fixture.object("meta-1", GkmFormKey(repoId, 1)))
	if _, err := fixture.engine.forms.forms(fixture.ctx, cluster, otherRepoId); !errors.Is(err, errGkmStoreFault) {
		t.Errorf("another repo's form: %v", err)
	}
}

// D-TEST-2: gkm's store suite on the fake its engine's tests run on, FakeBlobs, with gkm's own key builders.
// server/gkm runs the same suite on server's clusters.
func TestGkmStoreSuiteOnTheFakes(t *testing.T) {
	fixture := newGkmFixture(t)
	sidecartest.RunGkmStoreSuite(t, &sidecartest.GkmStoreSuiteTarget{
		Cluster:          fixture.cluster("meta-1"),
		GenerationKey:    GkmGenerationKey,
		GenerationPrefix: GkmGenerationPrefix,
		GroupOwnerKey:    GkmGroupOwnerKey,
		GroupPrefix:      GkmGroupPrefix,
		ReaderKeyKey:     GkmReaderKeyKey,
	})
}
