//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The key objects a copy reads from a hosted store (storage_migrate_hosted_source.go).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// gkm's side of a stopped repo, as gkmservice's migrate_source.go answers: pages of two objects, or one object.
type testHostedGkm struct {
	t           *testing.T
	repoId      Id
	migrationId Id
	objects     map[string][]byte
	// what a read answers in place of the object listed
	changed map[string][]byte
	// what becomes of a page before it is answered, nil for nothing
	page func(page *protocol.EvsObjectsReply)
}

// A page, or one object, of the stopped repo by its path.
func (self *testHostedGkm) RoundTrip(request *http.Request) (*http.Response, error) {
	answer := func(status int, body []byte) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: request}, nil
	}
	query := request.URL.Query()
	if request.Method != http.MethodGet || request.URL.Path != "/gkm/repos/"+gkmUrlId(self.repoId)+"/migrate" || query.Get("migration") != gkmUrlId(self.migrationId) {
		return answer(http.StatusForbidden, nil)
	}
	reply := func(message proto.Message) (*http.Response, error) {
		body, err := proto.Marshal(message)
		if err != nil {
			self.t.Error(err)
		}
		return answer(http.StatusOK, body)
	}
	switch {
	case query.Has("key"):
		body, ok := self.objects[query.Get("key")]
		if !ok {
			return answer(http.StatusNotFound, nil)
		}
		if changed, ok := self.changed[query.Get("key")]; ok {
			body = changed
		}
		return answer(http.StatusOK, body)
	case query.Has("prefix"):
		if strings.Count(query.Get("prefix"), "/") < 2 {
			return answer(http.StatusBadRequest, nil)
		}
		keys := []string{}
		for key := range self.objects {
			if strings.HasPrefix(key, query.Get("prefix")) && query.Get("after") < key {
				keys = append(keys, key)
			}
		}
		slices.Sort(keys)
		page := &protocol.EvsObjectsReply{}
		if 2 < len(keys) {
			keys = keys[:2]
			page.After = keys[1]
		}
		for _, key := range keys {
			digest := sha256.Sum256(self.objects[key])
			page.Objects = append(page.Objects, &protocol.EvsListedObject{Key: key, ByteCount: uint64(len(self.objects[key])), Sha256: digest[:]})
		}
		if self.page != nil {
			self.page(page)
		}
		return reply(page)
	}
	return reply(&protocol.EvsRepoObject{
		RepoId: self.repoId.Bytes(), State: protocol.EvsRepoState_EVS_REPO_MOVING, MigrationId: self.migrationId.Bytes(), MovedGkmFloor: 3,
	})
}

// A stopped hosted repo with one group and a recovery wrap of each of two members, and its source.
func newTestHostedSource(t *testing.T) (*storageHostedSource, *testHostedGkm, []string) {
	t.Helper()
	repoId, groupId, migrationId, networkId := NewId(), NewId(), NewId(), NewId()
	members := []Id{NewId(), NewId()}
	marshal := func(message proto.Message) []byte {
		body, err := proto.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	form := marshal(&bridge.Signed{
		Body: marshal(&protocol.GroupForm{RepoId: repoId.Bytes(), GroupId: groupId.Bytes(), Generation: 1}),
		Type: uint32(bridge.SignedType_SIGNED_GROUP_FORM),
	})
	group := "gkm/" + gkmPathId(groupId) + "/"
	gkm := &testHostedGkm{t: t, repoId: repoId, migrationId: migrationId, changed: map[string][]byte{}, objects: map[string][]byte{
		"gkm/repo/" + gkmPathId(repoId) + "/00000000000000000001": form,
		GkmGroupOwnerPath(groupId):                                marshal(&protocol.GkmGroupOwner{RepoId: repoId.Bytes()}),
		GkmGenerationPath(groupId, 1):                             []byte("generation 1"),
		group + "wrap/a":                                          []byte("wrap a"),
		group + "wrap/b":                                          []byte("wrap b"),
	}}
	for _, memberId := range members {
		gkm.objects["gkm/recovery/"+gkmPathId(memberId)+"/"+gkmPathId(groupId)+"/1"] = []byte("recovery of " + memberId.String())
	}
	keys := []string{}
	for key := range gkm.objects {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	// a removed member's wrap, which the source never asks for
	gkm.objects["gkm/recovery/"+gkmPathId(NewId())+"/"+gkmPathId(groupId)+"/1"] = []byte("a removed member's")
	api, err := NewGkmApi(&GkmApiArgs{GkmUrl: "https://gkm.example", Transport: gkm, ServiceToken: newGkmTestTokens().serviceToken})
	if err != nil {
		t.Fatal(err)
	}
	api.SetRepoScopes([]GkmRepoScope{{RepoId: repoId, Role: GkmScopeRoleAdmin}})
	return &storageHostedSource{
		migrationId: migrationId, repoId: repoId, networkId: networkId, genesis: bytes.Repeat([]byte{1}, sha256.Size),
		tip: &bridge.AuthPin{Version: 1, Chain: bytes.Repeat([]byte{2}, sha256.Size)}, members: members, gkm: api,
	}, gkm, keys
}

// The copy's own walk over a hosted source gives every key object of the stopped repo once, its form and the group's
// marker before the rest, page after page, and nothing of a removed member.
func TestStorageHostedSourceGivesEveryKeyObject(t *testing.T) {
	source, gkm, want := newTestHostedSource(t)
	repo, err := storageFrozenWholeRepo(t.Context(), source, source.migrationId, source.repoId)
	if err != nil || repo.GetMovedGkmFloor() != 3 {
		t.Fatalf("the stopped repo: %v, %v", repo, err)
	}
	visited := []string{}
	if err := VisitStorageGkmRepoObjects(t.Context(), source, source.repoId, func(object *StorageObject) error {
		body, err := source.Open(t.Context(), object)
		if err != nil {
			return err
		}
		defer body.Close()
		if bytes, err := io.ReadAll(body); err != nil || string(bytes) != string(gkm.objects[object.Key]) {
			t.Errorf("%s reads %q: %v", object.Key, bytes, err)
		}
		visited = append(visited, object.Key)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(visited[0], "gkm/repo/") || !strings.HasSuffix(visited[1], "/owner") {
		t.Errorf("the walk starts with %v", visited[:2])
	}
	slices.Sort(visited)
	if !slices.Equal(visited, want) {
		t.Errorf("the walk gave %v, wanted %v", visited, want)
	}
}

// An object whose bytes are not the ones listed is refused, never copied; a missing one is told apart from a source
// that did not answer.
func TestStorageHostedSourceRefusesChangedBytes(t *testing.T) {
	source, gkm, keys := newTestHostedSource(t)
	object, err := source.Stat(t.Context(), keys[0])
	if err != nil || object == nil {
		t.Fatal(err)
	}
	gkm.changed[object.Key] = []byte("other bytes")
	if _, err := source.Open(t.Context(), object); !errors.Is(err, ErrStorageMigrateMismatch) {
		t.Errorf("changed bytes: %v", err)
	}
	missing := &StorageObject{Key: keys[0] + "9", ByteCount: 1, Sha256: make([]byte, sha256.Size)}
	if object, err := source.Stat(t.Context(), missing.Key); err != nil || object != nil {
		t.Errorf("a missing object: %v, %v", object, err)
	}
	if _, err := source.Open(t.Context(), missing); !errors.Is(err, ErrBlobNotFound) {
		t.Errorf("a missing object opened: %v", err)
	}
	source.migrationId = NewId()
	if _, err := source.Stat(t.Context(), keys[0]); err == nil {
		t.Error("another migration read the source")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Stat(canceled, keys[0]); err == nil {
		t.Error("a source that did not answer read as missing")
	}
}

// A list of the source's key objects that names more after it and does not go on is refused and never read as whole, so
// nothing it left out is freed.
func TestStorageHostedSourceRefusesAListThatDoesNotGoOn(t *testing.T) {
	for name, page := range map[string]func(page *protocol.EvsObjectsReply){
		"a page of nothing with more after it": func(page *protocol.EvsObjectsReply) {
			page.Objects, page.After = nil, "gkm/z"
		},
		"a page that goes on past what it left out": func(page *protocol.EvsObjectsReply) {
			if page.GetAfter() != "" {
				page.After = page.GetAfter() + "z"
			}
		},
	} {
		source, gkm, _ := newTestHostedSource(t)
		gkm.page = page
		if err := VisitStorageGkmRepoObjects(t.Context(), source, source.repoId, func(object *StorageObject) error { return nil }); !errors.Is(err, ErrStorageMigrateMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A store's list of a repo's objects whose next page starts where the last one did, or before it, is refused and never
// read as the list's end.
func TestStorageMigrateListRefusesAPageThatDoesNotGoOn(t *testing.T) {
	repoId := NewId()
	afters := map[string]string{}
	client := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		after := request.URL.Query().Get("after")
		body, err := proto.Marshal(&protocol.EvsObjectsReply{Objects: []*protocol.EvsListedObject{{Key: "seg/" + after, ByteCount: 1}}, After: afters[after]})
		if err != nil {
			t.Error(err)
		}
		writer.Write(body)
	}), newEvsTestStore(t)).client
	list := func() (int, error) {
		count := 0
		err := storageMigrateListObjects(t.Context(), client, repoId, func(object *protocol.EvsListedObject) error {
			count += 1
			return nil
		})
		return count, err
	}
	afters[""], afters["b"] = "b", "c"
	if count, err := list(); err != nil || count != 3 {
		t.Fatalf("a list of three pages: %d, %v", count, err)
	}
	for _, back := range []string{"b", "a"} {
		afters["b"] = back
		if _, err := list(); !errors.Is(err, ErrStorageMigrateMismatch) {
			t.Errorf("a page after b that goes on after %s: %v", back, err)
		}
	}
}
