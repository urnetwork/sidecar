package gkmservice

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A destination's world for POST /gkm/repos/<id>/migrate: the repo placed on meta-2 in state, and an admin's token.
type gkmMigrateWorld struct {
	fixture *gkmFixture
	repoId  sidecar.Id
	groupId sidecar.Id
	token   string
}

func newGkmMigrateWorld(t *testing.T, state protocol.EvsRepoState) *gkmMigrateWorld {
	fixture := newGkmFixture(t)
	repoId, groupId, admin := testId("migrated repo"), testId("migrated group"), testId("sc-admin")
	fixture.placeRepo(repoId, "meta-2", state)
	fixture.auth.admit(admin, memberDeviceFacts(testId("member")))
	fixture.auth.grant(admin, repoId, sidecar.AclEvsAdmin)
	return &gkmMigrateWorld{fixture: fixture, repoId: repoId, groupId: groupId, token: fixture.token(admin, repoScope(repoId, "admin"))}
}

// One migrate call of key holding body.
func (self *gkmMigrateWorld) migrate(key string, body []byte) int {
	path := "/gkm/repos/" + sidecar.EvsKeyId(self.repoId) + "/migrate?key=" + url.QueryEscape(key)
	return self.fixture.serve(http.MethodPost, path, self.token, body).Code
}

// The form, the owner marker and the group's objects the source holds, as their bytes.
func (self *gkmMigrateWorld) sourceForm() []byte {
	source := newGkmFixture(self.fixture.t)
	source.placeRepo(self.repoId, "meta-2", protocol.EvsRepoState_EVS_REPO_ACTIVE)
	source.fileForm(self.repoId, "meta-2", 1, self.groupId)
	return source.object("meta-2", GkmFormKey(self.repoId, 1))
}

// An arriving repo takes its forms, its group's marker and then the group's objects, each once: a repeat of the same
// bytes answers 200, other bytes 409 with what stands, and an object of a group the repo's forms and marker do not
// tie to it is refused 403 and written nowhere.
func TestGkmMigrateCopiesOneObjectACallCreateOnceWhileArriving(t *testing.T) {
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ARRIVING)
	fixture := world.fixture
	generationKey := GkmGenerationKey(world.groupId, 1)
	// a group object before its form: not yet the repo's
	if status := world.migrate(generationKey, []byte("gen 1")); status != http.StatusForbidden {
		t.Fatalf("a group object before its form: %d", status)
	}
	form := world.sourceForm()
	formKey := GkmFormKey(world.repoId, 1)
	for i := 0; i < 2; i += 1 {
		if status := world.migrate(formKey, form); status != http.StatusOK {
			t.Fatalf("form, call %d: %d", i, status)
		}
	}
	// the marker names this repo; one naming another is refused
	otherMarker := fixture.marshal(&protocol.GkmGroupOwner{RepoId: testId("another repo").Bytes()})
	if status := world.migrate(GkmGroupOwnerKey(world.groupId), otherMarker); status != http.StatusForbidden {
		t.Fatalf("another repo's marker: %d", status)
	}
	if status := world.migrate(generationKey, []byte("gen 1")); status != http.StatusForbidden {
		t.Fatalf("a group object before its marker: %d", status)
	}
	marker := fixture.marshal(&protocol.GkmGroupOwner{RepoId: world.repoId.Bytes(), NetworkId: sidecar.Id(fixture.networkId).Bytes()})
	if status := world.migrate(GkmGroupOwnerKey(world.groupId), marker); status != http.StatusOK {
		t.Fatalf("marker: %d", status)
	}
	if status := world.migrate(generationKey, []byte("gen 1")); status != http.StatusOK {
		t.Fatalf("gen 1: %d", status)
	}
	recoveryKey := GkmRecoveryWrapKey(testId("member"), world.groupId, 1, "0123456789abcdef", "fedcba9876543210")
	if status := world.migrate(recoveryKey, []byte("a recovery wrap")); status != http.StatusOK {
		t.Fatalf("recovery wrap: %d", status)
	}
	// create-once: other bytes at a held key answer 409 with what stands, which stays
	recorder := fixture.serve(http.MethodPost, "/gkm/repos/"+sidecar.EvsKeyId(world.repoId)+"/migrate?key="+url.QueryEscape(generationKey), world.token, []byte("other bytes"))
	if recorder.Code != http.StatusConflict || !bytes.Equal(recorder.Body.Bytes(), []byte("gen 1")) {
		t.Fatalf("other bytes: %d %q", recorder.Code, recorder.Body.Bytes())
	}
	if held := fixture.object("meta-2", generationKey); !bytes.Equal(held, []byte("gen 1")) {
		t.Fatalf("gen 1 holds %q", held)
	}
}

// The keys a migration of the repo never writes: another repo's forms, per-sidecar and network objects, and names out
// of form, each 400 before anything is read.
func TestGkmMigrateRefusesKeysNotTheRepos(t *testing.T) {
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ARRIVING)
	readerKey := GkmReaderKeyKey(testId("sc-other"))
	for _, key := range []string{
		"",
		GkmFormKey(testId("another repo"), 1),
		GkmFormPrefix(world.repoId) + "0",
		readerKey,
		GkmDelegationKeyNetworkPrefix(testId("network-a")) + "x",
		"gkm/" + sidecar.EvsKeyId(world.groupId) + "/../owner",
		"gkm/" + sidecar.EvsKeyId(world.groupId),
		"repo/" + sidecar.EvsKeyId(world.repoId),
		"place/" + sidecar.EvsKeyId(world.repoId),
	} {
		if status := world.migrate(key, []byte("x")); status != http.StatusBadRequest {
			t.Errorf("key %q: %d", key, status)
		}
	}
}

// The route takes an arriving repo alone: an active one, the destination holding it already (the same-id rule's), and a
// moved tombstone answer 403 and write nothing.
func TestGkmMigrateRefusesARepoNotArriving(t *testing.T) {
	for _, state := range []protocol.EvsRepoState{protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsRepoState_EVS_REPO_KEYING, protocol.EvsRepoState_EVS_REPO_MOVED} {
		world := newGkmMigrateWorld(t, state)
		form := world.sourceForm()
		if status := world.migrate(GkmFormKey(world.repoId, 1), form); status != http.StatusForbidden {
			t.Errorf("%s: %d", state, status)
		}
		if world.fixture.object("meta-2", GkmFormKey(world.repoId, 1)) != nil {
			t.Errorf("%s: the form was written", state)
		}
	}
}

func TestGkmMigrateStreamsAndChecksTheSnapshotObject(t *testing.T) {
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ARRIVING)
	fixture := world.fixture
	fixture.settings.ListPageCount = 2
	fixture.start()
	migrationId := testId("migration of the source")
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_ARRIVING, migrationId)
	stream := func(id sidecar.Id, key string, body []byte, digest [sha256.Size]byte, want int) {
		t.Helper()
		query := url.Values{
			"migration":  {sidecar.EvsKeyId(id)},
			"stream_key": {key},
			"sha256":     {hex.EncodeToString(digest[:])},
		}
		path := "/gkm/repos/" + sidecar.EvsKeyId(world.repoId) + "/migrate?" + query.Encode()
		if recorder := fixture.serve(http.MethodPost, path, world.token, body); recorder.Code != want || recorder.Body.Len() != 0 {
			t.Fatalf("%s: status=%d body length=%d, want %d and no body", key, recorder.Code, recorder.Body.Len(), want)
		}
	}
	form := world.sourceForm()
	formKey := GkmFormKey(world.repoId, 1)
	stream(testId("unrelated move"), formKey, form, sha256.Sum256(form), http.StatusForbidden)
	stream(migrationId, formKey, form, sha256.Sum256(form), http.StatusOK)
	owner := fixture.marshal(&protocol.GkmGroupOwner{RepoId: world.repoId.Bytes(), NetworkId: sidecar.Id(fixture.networkId).Bytes()})
	stream(migrationId, GkmGroupOwnerKey(world.groupId), owner, sha256.Sum256(owner), http.StatusOK)

	// Snapshot objects can belong to the first group, across several pages of newer forms.
	wrongOwnerGroup := testId("migrate group owned by another repo")
	fixture.fileForm(world.repoId, "meta-2", 2, wrongOwnerGroup)
	fixture.fileForm(world.repoId, "meta-2", 3, testId("migrate third group"))
	fixture.fileForm(world.repoId, "meta-2", 4, testId("migrate fourth group"))
	fixture.fileForm(world.repoId, "meta-2", 5, testId("migrate final group"))
	cluster := fixture.cluster("meta-2")
	ownerKey := GkmGroupOwnerKey(wrongOwnerGroup)
	if prior, found, err := fixture.engine.owners.owner(fixture.ctx, cluster, wrongOwnerGroup); err != nil || !found || prior != world.repoId {
		t.Fatalf("warming the old owner cache: %v", err)
	}
	info, err := cluster.Head(fixture.ctx, ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongOwner := fixture.marshal(&protocol.GkmGroupOwner{RepoId: testId("migrate another repo").Bytes(), NetworkId: sidecar.Id(fixture.networkId).Bytes()})
	if _, err := cluster.PutIfMatch(fixture.ctx, ownerKey, info.Etag, wrongOwner, nil); err != nil {
		t.Fatal(err)
	}

	key := GkmGenerationKey(world.groupId, 1)
	body := bytes.Repeat([]byte{0x42}, 2*1024*1024)
	stream(migrationId, key, body, sha256.Sum256([]byte("different body")), http.StatusBadRequest)
	if fixture.object("meta-2", key) != nil {
		t.Fatal("a mismatched body wrote an object")
	}
	digest := sha256.Sum256(body)
	stream(migrationId, GkmGenerationKey(wrongOwnerGroup, 1), body, digest, http.StatusForbidden)
	wrongNetwork := fixture.marshal(&protocol.GkmGroupOwner{RepoId: world.repoId.Bytes(), NetworkId: testId("wrong network").Bytes()})
	if err := cluster.Delete(fixture.ctx, ownerKey); err != nil {
		t.Fatal(err)
	}
	fixture.put("meta-2", ownerKey, wrongNetwork)
	stream(migrationId, GkmGenerationKey(wrongOwnerGroup, 1), body, digest, http.StatusForbidden)
	stream(migrationId, key, body, digest, http.StatusOK)
	stream(migrationId, key, body, digest, http.StatusOK)
	if entry := fixture.engine.forms.repoEntries[world.repoId]; entry != nil {
		t.Fatalf("the streamed lookup retained %d full forms", len(entry.forms))
	}
	body[0] += 1
	stream(migrationId, key, body, sha256.Sum256(body), http.StatusConflict)
	if got := fixture.object("meta-2", key); sha256.Sum256(got) != digest {
		t.Fatal("a conflicting upload replaced the object")
	}
	stream(migrationId, GkmGroupPrefix(world.groupId)+"test-empty", nil, sha256.Sum256(nil), http.StatusOK)
	if _, err := fixture.cluster("meta-2").Head(fixture.ctx, GkmGroupPrefix(world.groupId)+"test-empty"); err != nil {
		t.Fatal(err)
	}
}

func TestGkmLegacyStoredFormHasTheSameColdAndWarmLookup(t *testing.T) {
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ARRIVING)
	fixture := world.fixture
	form := protowire.AppendTag(world.sourceForm(), 100, protowire.BytesType)
	form = protowire.AppendBytes(form, bytes.Repeat([]byte{'h'}, int(fixture.settings.StatementMaxByteCount)))
	if got := world.migrate(GkmFormKey(world.repoId, 1), form); got != http.StatusOK {
		t.Fatalf("legacy form: %d", got)
	}
	owner := fixture.marshal(&protocol.GkmGroupOwner{RepoId: world.repoId.Bytes(), NetworkId: sidecar.Id(fixture.networkId).Bytes()})
	if got := world.migrate(GkmGroupOwnerKey(world.groupId), owner); got != http.StatusOK {
		t.Fatalf("legacy form owner: %d", got)
	}
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_ACTIVE, sidecar.Id{})
	group := "/gkm/groups/" + sidecar.EvsKeyId(world.groupId)
	forms := "/gkm/repos/" + sidecar.EvsKeyId(world.repoId) + "/forms"
	cold := fixture.serve(http.MethodGet, group, world.token, nil)
	if cold.Code != http.StatusOK {
		t.Fatalf("cold historical form: %d", cold.Code)
	}
	ordinary := fixture.serve(http.MethodGet, forms+"?latest=1", world.token, nil)
	reply := &protocol.GkmFormsReply{}
	if ordinary.Code != http.StatusOK || proto.Unmarshal(ordinary.Body.Bytes(), reply) != nil ||
		len(reply.GetForms()) != 1 || !bytes.Equal(fixture.marshal(reply.GetForms()[0]), form) {
		t.Fatalf("ordinary latest omitted a legacy form: %d", ordinary.Code)
	}
	if result := fixture.serve(http.MethodGet, forms, world.token, nil); result.Code != http.StatusOK {
		t.Fatalf("warming the forms list: %d", result.Code)
	}
	warm := fixture.serve(http.MethodGet, group, world.token, nil)
	if warm.Code != http.StatusOK || !bytes.Equal(cold.Body.Bytes(), warm.Body.Bytes()) {
		t.Fatalf("warm historical form differs: %d", warm.Code)
	}
	if result := fixture.serve(http.MethodGet, forms+"/latest", world.token, nil); result.Code != http.StatusServiceUnavailable {
		t.Fatalf("the bounded latest reply took a legacy oversized form: %d", result.Code)
	}
	cluster := fixture.cluster("meta-2")
	if groups, err := readGkmRepoGroups(fixture.ctx, cluster, world.repoId, fixture.settings, false); err != nil || len(groups) != 1 || groups[0].groupId != world.groupId {
		t.Fatalf("reading the oversized form's group: %v %v", groups, err)
	}
	settings := *fixture.settings
	settings.ObjectMaxByteCount = int64(len(form)) - 1
	if err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, true, &settings); err == nil {
		t.Fatal("the shred read a form past its persisted-object limit")
	}
	if !bytes.Equal(fixture.object("meta-2", GkmGroupOwnerKey(world.groupId)), owner) {
		t.Fatal("a refused shred changed the marker")
	}
	settings.ObjectMaxByteCount = int64(len(form))
	if err := ShredGroup(fixture.ctx, fixture.host.ServiceHost(), cluster, world.repoId, true, &settings); err != nil {
		t.Fatalf("shredding at the legacy object limit: %v", err)
	}
}

func TestGkmMigrateWholeFormRangeIsImmutable(t *testing.T) {
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ARRIVING)
	fixture := world.fixture
	migrationId := testId("whole migration")
	raw := world.sourceForm()
	formKey := GkmFormKey(world.repoId, 1)
	digest := sha256.Sum256(raw)
	forms := sidecar.NewGkmWholeFormsInventory(world.repoId)
	if err := forms.Add(formKey, digest); err != nil {
		t.Fatal(err)
	}
	repo := &protocol.EvsRepoObject{
		MigrationId: migrationId.Bytes(), State: protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING,
	}
	world.writeRepoObject(repo)
	write := func(key string) int {
		query := url.Values{
			"migration": {sidecar.EvsKeyId(migrationId)}, "stream_key": {key}, "sha256": {hex.EncodeToString(digest[:])},
		}
		path := "/gkm/repos/" + sidecar.EvsKeyId(world.repoId) + "/migrate?" + query.Encode()
		return fixture.serve(http.MethodPost, path, world.token, raw).Code
	}
	if status := write(formKey); status != http.StatusForbidden {
		t.Fatalf("a streamed form before the source binds: %d", status)
	}
	formRoute := "/gkm/repos/" + sidecar.EvsKeyId(world.repoId) + "/forms"
	if status := fixture.serve(http.MethodPost, formRoute, world.token, raw).Code; status != http.StatusForbidden {
		t.Fatalf("the ordinary form route before the source binds: %d", status)
	}
	repo.MigrationGroupForms = forms.Bytes()
	world.writeRepoObject(repo)
	if status := fixture.serve(http.MethodPost, formRoute, world.token, raw).Code; status != http.StatusForbidden {
		t.Fatalf("the ordinary form route after the source binds: %d", status)
	}
	if status := world.migrate(formKey, raw); status != http.StatusForbidden {
		t.Fatalf("a whole arrival took a legacy form upload: %d", status)
	}
	unexpected := GkmFormKey(world.repoId, 2)
	if status := write(unexpected); status != http.StatusForbidden {
		t.Fatalf("a form outside the source inventory: %d", status)
	}
	if status := write(formKey); status != http.StatusOK {
		t.Fatalf("the source's form: %d", status)
	}
	repo.State = protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED
	world.writeRepoObject(repo)
	if status := write(unexpected); status != http.StatusForbidden {
		t.Fatalf("a form after sealing: %d", status)
	}
	if held := fixture.object("meta-2", unexpected); held != nil {
		t.Fatal("a form absent from the frozen inventory was stored")
	}
}

// A whole move files a group's form and marker before its generations. A device that reads the ladder in between is
// asked to come back, since an empty ladder would be a fork to it, and reads all of it once the repo is active.
func TestGkmWholeArrivalServesNoPartOfTheLadder(t *testing.T) {
	world := newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ACTIVE)
	fixture := world.fixture
	fixture.fileForm(world.repoId, "meta-2", 1, world.groupId)
	depositor := fixture.newSidecar("sc-depositor", &GkmSidecarFacts{})
	fixture.auth.grant(depositor.sidecarId, world.repoId, sidecar.AclEvsDeposit)
	depositToken := fixture.token(depositor.sidecarId, repoScope(world.repoId, "deposit"))
	// a member's read and a depositor's, which answer alike
	read := func() int {
		ladder := fixture.serve(http.MethodGet, "/gkm/groups/"+sidecar.EvsKeyId(world.groupId)+"/gen?since=0", world.token, nil).Code
		dropKey := fixture.serve(http.MethodGet, "/gkm/repos/"+sidecar.EvsKeyId(world.repoId)+"/drop-key?since=0", depositToken, nil).Code
		if ladder != dropKey {
			t.Fatalf("the ladder answers %d and the drop key %d", ladder, dropKey)
		}
		return ladder
	}
	migrationId := testId("whole migration")
	forms := sidecar.NewGkmWholeFormsInventory(world.repoId)
	if err := forms.Add(GkmFormKey(world.repoId, 1), sha256.Sum256(world.sourceForm())); err != nil {
		t.Fatal(err)
	}
	// the store gave the repo away and still remembers that as the repo comes back
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_MOVED, migrationId)
	if status := read(); status != http.StatusOK {
		t.Fatalf("the ladder of a repo given away: %d", status)
	}
	repo := &protocol.EvsRepoObject{
		MigrationId: migrationId.Bytes(), State: protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, MigrationGroupForms: forms.Bytes(),
	}
	world.writeRepoObject(repo)
	if status := read(); status != http.StatusServiceUnavailable {
		t.Fatalf("the ladder of an arriving repo: %d", status)
	}
	repo.State = protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED
	world.writeRepoObject(repo)
	if status := read(); status != http.StatusServiceUnavailable {
		t.Fatalf("the ladder of a sealed arrival: %d", status)
	}
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_ACTIVE, sidecar.Id{})
	if status := read(); status != http.StatusOK {
		t.Fatalf("the ladder of the repo once it is active: %d", status)
	}
}

func (self *gkmMigrateWorld) setRepoState(state protocol.EvsRepoState, migrationId sidecar.Id) {
	self.writeRepoObject(&protocol.EvsRepoObject{State: state, MigrationId: migrationId.Bytes()})
}

func (self *gkmMigrateWorld) writeRepoObject(repo *protocol.EvsRepoObject) {
	fixture := self.fixture
	fixture.t.Helper()
	cluster := fixture.cluster("meta-2")
	key := GkmEvsRepoKey(self.repoId)
	info, err := cluster.Head(fixture.ctx, key)
	if err != nil {
		fixture.t.Fatal(err)
	}
	repo.RepoId = self.repoId.Bytes()
	repo.Kind = protocol.RepoKind_REPO_KIND_GENERAL
	repo.Format = 1
	repo.NetworkId = sidecar.Id(fixture.networkId).Bytes()
	if _, err := cluster.PutIfMatch(fixture.ctx, key, info.Etag, fixture.marshal(repo), nil); err != nil {
		fixture.t.Fatal(err)
	}
}

// The migration repo-state: forms and the ladder take an arriving repo beside reseed's states, a member's recovery
// wraps take active or arriving, and the migrate route arriving alone.
func TestGkmMigrationRepoStatesAdmitArriving(t *testing.T) {
	want := map[string]gkmRepoState{
		"POST /gkm/repos/{repo_id}/forms":      gkmRepoStateMigration,
		"POST /gkm/groups/{group_id}/ladder":   gkmRepoStateMigration,
		"POST /gkm/recovery/{member_id}/wraps": gkmRepoStateActiveOrArriving,
		"POST /gkm/repos/{repo_id}/migrate":    gkmRepoStateArriving,
	}
	for _, route := range gkmRoutes {
		if state, ok := want[route.Pattern]; ok && route.RepoState != state {
			t.Errorf("%s: repo state %d, want %d", route.Pattern, route.RepoState, state)
		}
	}
}
