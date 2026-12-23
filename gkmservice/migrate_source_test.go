package gkmservice

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A source's world: the repo moving under a migration with the objects of its group, and another repo's beside them.
type gkmMigrateSourceWorld struct {
	*gkmMigrateWorld
	migrationId sidecar.Id
	memberId    sidecar.Id
	// the repo's own objects, by key
	objects map[string][]byte
	// objects of another repo's group and of no repo, which this repo's admin is never served
	others []string
}

func newGkmMigrateSourceWorld(t *testing.T) *gkmMigrateSourceWorld {
	world := &gkmMigrateSourceWorld{
		gkmMigrateWorld: newGkmMigrateWorld(t, protocol.EvsRepoState_EVS_REPO_ACTIVE),
		migrationId:     testId("the move down"), memberId: testId("member"), objects: map[string][]byte{},
	}
	fixture := world.fixture
	put := func(key string, body []byte) { fixture.put("meta-2", key, body) }
	own := func(key string, body []byte) {
		t.Helper()
		world.objects[key] = body
		put(key, body)
	}
	// the form with its group's marker
	fixture.fileForm(world.repoId, "meta-2", 1, world.groupId)
	for _, key := range []string{GkmFormKey(world.repoId, 1), GkmGroupOwnerKey(world.groupId)} {
		world.objects[key] = fixture.object("meta-2", key)
	}
	own(GkmGenerationKey(world.groupId, 1), []byte("gen 1"))
	own(GkmGenerationKey(world.groupId, 2), []byte("gen 2"))
	own(GkmRecoveryWrapKey(world.memberId, world.groupId, 1, "0123456789abcdef", "fedcba9876543210"), []byte("a recovery wrap"))

	otherRepoId, otherGroupId := testId("another repo"), testId("another group")
	fixture.placeRepo(otherRepoId, "meta-2", protocol.EvsRepoState_EVS_REPO_ACTIVE)
	fixture.fileForm(otherRepoId, "meta-2", 1, otherGroupId)
	otherGeneration := GkmGenerationKey(otherGroupId, 1)
	put(otherGeneration, []byte("another repo's gen 1"))
	world.others = []string{GkmFormKey(otherRepoId, 1), GkmGroupOwnerKey(otherGroupId), otherGeneration, GkmReaderKeyKey(testId("sc-other"))}
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_MOVING, world.migrationId)
	return world
}

// One read of the source route under migrationId with query's fields.
func (self *gkmMigrateSourceWorld) read(migrationId sidecar.Id, query url.Values, token string) (int, []byte) {
	if query == nil {
		query = url.Values{}
	}
	query.Set("migration", sidecar.EvsKeyId(migrationId))
	recorder := self.fixture.serve(http.MethodGet, "/gkm/repos/"+sidecar.EvsKeyId(self.repoId)+"/migrate?"+query.Encode(), token, nil)
	return recorder.Code, recorder.Body.Bytes()
}

// The pages of one prefix, each of at most count objects.
func (self *gkmMigrateSourceWorld) list(prefix string, count int) []*protocol.EvsListedObject {
	t := self.fixture.t
	t.Helper()
	objects := []*protocol.EvsListedObject{}
	for after := ""; ; {
		query := url.Values{"prefix": {prefix}}
		if after != "" {
			query.Set("after", after)
		}
		status, body := self.read(self.migrationId, query, self.token)
		page := &protocol.EvsObjectsReply{}
		if status != http.StatusOK || proto.Unmarshal(body, page) != nil || count < len(page.GetObjects()) {
			t.Fatalf("a page of %s after %q: %d with %d objects", prefix, after, status, len(page.GetObjects()))
		}
		objects = append(objects, page.GetObjects()...)
		if page.GetAfter() == "" {
			return objects
		}
		if page.GetAfter() <= after {
			t.Fatalf("the page after %q names %q", after, page.GetAfter())
		}
		after = page.GetAfter()
	}
}

// A moving repo's admin reads its frozen state and every gkm object of its own, by pages that carry each object's hash,
// and each object's bytes as stored: the whole of what a move copies, and nothing of another repo.
func TestGkmMigrateSourceServesTheMovingReposObjects(t *testing.T) {
	world := newGkmMigrateSourceWorld(t)
	world.fixture.settings.MigratePageCount = 1
	world.fixture.start()

	status, body := world.read(world.migrationId, nil, world.token)
	repo := &protocol.EvsRepoObject{}
	if status != http.StatusOK || proto.Unmarshal(body, repo) != nil || repo.GetState() != protocol.EvsRepoState_EVS_REPO_MOVING ||
		!bytes.Equal(repo.GetMigrationId(), world.migrationId.Bytes()) || !bytes.Equal(repo.GetRepoId(), world.repoId.Bytes()) {
		t.Fatalf("the frozen repo: %d %v", status, repo)
	}

	listed := map[string]*protocol.EvsListedObject{}
	for _, prefix := range []string{
		GkmFormPrefix(world.repoId), "gkm/" + sidecar.EvsKeyId(world.groupId) + "/",
		"gkm/recovery/" + sidecar.EvsKeyId(world.memberId) + "/" + sidecar.EvsKeyId(world.groupId) + "/",
	} {
		for _, object := range world.list(prefix, 1) {
			listed[object.GetKey()] = object
		}
	}
	if len(listed) != len(world.objects) {
		t.Fatalf("the source lists %d objects of %d", len(listed), len(world.objects))
	}
	for key, want := range world.objects {
		digest := sha256.Sum256(want)
		object := listed[key]
		if object == nil || object.GetByteCount() != uint64(len(want)) || !bytes.Equal(object.GetSha256(), digest[:]) {
			t.Errorf("%s is listed as %v", key, object)
		}
		if status, body := world.read(world.migrationId, url.Values{"key": {key}}, world.token); status != http.StatusOK || !bytes.Equal(body, want) {
			t.Errorf("%s reads %d %q", key, status, body)
		}
	}
	if status, _ := world.read(world.migrationId, url.Values{"key": {GkmGenerationKey(world.groupId, 9)}}, world.token); status != http.StatusNotFound {
		t.Errorf("a generation the group does not have: %d", status)
	}
}

// Nothing of another repo, no per-sidecar object and no wider prefix is served: a listing takes the repo's own three
// prefixes alone.
func TestGkmMigrateSourceRefusesWhatIsNotTheRepos(t *testing.T) {
	world := newGkmMigrateSourceWorld(t)
	refused := func(field string, value string) {
		t.Helper()
		if status, body := world.read(world.migrationId, url.Values{field: {value}}, world.token); status != http.StatusBadRequest && status != http.StatusForbidden || len(body) != 0 {
			t.Errorf("%s %q: %d with %d bytes", field, value, status, len(body))
		}
	}
	for _, key := range world.others {
		refused("key", key)
		refused("prefix", key[:strings.LastIndex(key, "/")+1])
	}
	group := "gkm/" + sidecar.EvsKeyId(world.groupId) + "/"
	for _, prefix := range []string{"", "gkm/", "gkm/repo/", "gkm/recovery/", "gkm/recovery/" + sidecar.EvsKeyId(world.memberId) + "/", strings.TrimSuffix(group, "/"), group + "gen/", "repo/"} {
		refused("prefix", prefix)
	}
	if status, _ := world.read(world.migrationId, url.Values{"prefix": {group}, "after": {"gkm/zz"}}, world.token); status != http.StatusBadRequest {
		t.Errorf("a cursor outside its prefix: %d", status)
	}
}

// The route serves a repo moving under the migration named alone, and its admin alone: not an active one, whose keys
// may still change, not another migration's, and no writer of the repo.
func TestGkmMigrateSourceNeedsTheStoppedRepoAndItsAdmin(t *testing.T) {
	world := newGkmMigrateSourceWorld(t)
	fixture := world.fixture
	key := url.Values{"key": {GkmGenerationKey(world.groupId, 1)}}
	if status, _ := world.read(testId("another move"), copyGkmQuery(key), world.token); status != http.StatusForbidden {
		t.Errorf("another migration's read: %d", status)
	}
	writer := testId("sc-writer")
	fixture.auth.admit(writer, memberDeviceFacts(testId("member")))
	fixture.auth.grant(writer, world.repoId, sidecar.AclEvsWrite)
	if status, _ := world.read(world.migrationId, copyGkmQuery(key), fixture.token(writer, repoScope(world.repoId, "rw"))); status != http.StatusForbidden {
		t.Errorf("a writer's read: %d", status)
	}
	for _, state := range []protocol.EvsRepoState{protocol.EvsRepoState_EVS_REPO_ACTIVE, protocol.EvsRepoState_EVS_REPO_MOVED, protocol.EvsRepoState_EVS_REPO_ARRIVING} {
		world.setRepoState(state, world.migrationId)
		if status, _ := world.read(world.migrationId, copyGkmQuery(key), world.token); status != http.StatusForbidden {
			t.Errorf("a %s repo's read: %d", state, status)
		}
	}
	world.setRepoState(protocol.EvsRepoState_EVS_REPO_MOVING, world.migrationId)
	fixture.auth.revoke(testId("sc-admin"))
	if status, _ := world.read(world.migrationId, copyGkmQuery(key), world.token); status != http.StatusUnauthorized {
		t.Errorf("a revoked admin's read: %d", status)
	}
}

// A write that read the repo active before the cut may still be sent while that answer is cached, and lands within the
// store's own time for a write after that: the source serves nothing until both have passed since the cut, and says
// how long that is.
func TestGkmMigrateSourceWaitsOutTheRepoCache(t *testing.T) {
	world := newGkmMigrateSourceWorld(t)
	fixture := world.fixture
	world.writeRepoObject(&protocol.EvsRepoObject{
		State: protocol.EvsRepoState_EVS_REPO_MOVING, MigrationId: world.migrationId.Bytes(), StateMs: fixture.clock.Now().UnixMilli(),
	})
	query := url.Values{"key": {GkmGenerationKey(world.groupId, 1)}, "migration": {sidecar.EvsKeyId(world.migrationId)}}
	path := "/gkm/repos/" + sidecar.EvsKeyId(world.repoId) + "/migrate?" + query.Encode()
	if recorder := fixture.serve(http.MethodGet, path, world.token, nil); recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") != "15" {
		t.Fatalf("a read at the cut: %d, again after %q s", recorder.Code, recorder.Header().Get("Retry-After"))
	}
	fixture.clock.Advance(fixture.settings.RepoCacheMaxTtl)
	if recorder := fixture.serve(http.MethodGet, path, world.token, nil); recorder.Code != http.StatusServiceUnavailable || recorder.Header().Get("Retry-After") != "10" {
		t.Fatalf("a read while a write sent last may land: %d, again after %q s", recorder.Code, recorder.Header().Get("Retry-After"))
	}
	fixture.clock.Advance(fixture.settings.MigrateSourceSettleTimeout - fixture.settings.RepoCacheMaxTtl)
	if recorder := fixture.serve(http.MethodGet, path, world.token, nil); recorder.Code != http.StatusOK {
		t.Fatalf("a read once no write is left: %d", recorder.Code)
	}
}

// A copy of query, which a read adds its migration to.
func copyGkmQuery(query url.Values) url.Values {
	copied := url.Values{}
	for name, values := range query {
		copied[name] = slices.Clone(values)
	}
	return copied
}
