package evsservice

import (
	"bytes"
	"crypto/sha256"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A local store's fixture: the store routes on, the reader decided by the answer reader gives, and the store's
// objects page bounded at pageCount.
func newStoreObjectsFixture(t *testing.T, local bool, pageCount int, reader func(principal *sidecar.Principal) EvsAuthAnswer) *evsFixture {
	fixture := newEvsFixtureWith(t, func(hostSettings *sidecartest.FakeHostSettings, settings *EvsSettings) {
		settings.LocalStoreRoutes = local
		settings.ObjectListPageCount = pageCount
	})
	fixture.engine.deps.StoreReader = reader
	return fixture
}

// The store's whole list through every page, as an export reads it.
func (self *evsFixture) listStore(token string, pageMax int) []*protocol.EvsListedObject {
	self.t.Helper()
	listed := []*protocol.EvsListedObject{}
	after := ""
	for pageCount := 0; pageCount < 1000; pageCount += 1 {
		path := "/evs/v1/store/objects"
		if after != "" {
			path += "?after=" + url.QueryEscape(after)
		}
		recorder := self.serve(http.MethodGet, path, token, nil)
		if recorder.Code != http.StatusOK {
			self.t.Fatalf("page %d: %d (%s)", pageCount, recorder.Code, refusalOf(self.t, recorder).GetCode())
		}
		reply := &protocol.EvsStoreObjectsReply{}
		if err := proto.Unmarshal(recorder.Body.Bytes(), reply); err != nil {
			self.t.Fatal(err)
		}
		if pageMax < len(reply.GetObjects()) {
			self.t.Fatalf("a page of %d", len(reply.GetObjects()))
		}
		listed = append(listed, reply.GetObjects()...)
		if reply.GetAfter() == "" {
			return listed
		}
		after = reply.GetAfter()
	}
	self.t.Fatal("the list never ends")
	return nil
}

// The store row: an Owner's consented device pages the whole store by key as stored, ascending, each object's size
// and SHA-256 as its bytes, and reads each object's bytes as stored.
func TestStoreObjectsListAndServeTheStoreAsStored(t *testing.T) {
	owner := testId("owner device")
	fixture := newStoreObjectsFixture(t, true, 3, func(principal *sidecar.Principal) EvsAuthAnswer {
		if principal.SidecarId != nil && sidecar.Id(*principal.SidecarId) == owner {
			return EvsAuthAllowed
		}
		return EvsAuthDenied
	})
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	fixture.plantRepoObjects(repoId)
	token := fixture.token(owner)
	listed := fixture.listStore(token, 3)
	// a local store's one directory: the fake host's first and segment clusters, the second metadata cluster no
	// holder has
	segments, err := fixture.host.Blobs.SegmentCluster()
	if err != nil {
		t.Fatal(err)
	}
	stored := map[string][]byte{}
	for _, cluster := range []sidecar.BlobCluster{fixture.rawCluster("meta-1"), segments} {
		infos, _, err := cluster.List(fixture.ctx, "", "", 10000)
		if err != nil {
			t.Fatal(err)
		}
		for _, info := range infos {
			object, err := cluster.Get(fixture.ctx, info.Key)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(object.Body)
			object.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			stored[info.Key] = body
		}
	}
	if len(listed) != len(stored) {
		t.Fatalf("listed %d of %d", len(listed), len(stored))
	}
	for i, object := range listed {
		if 0 < i && object.GetKey() <= listed[i-1].GetKey() {
			t.Fatalf("out of order at %s", object.GetKey())
		}
		body, ok := stored[object.GetKey()]
		digest := sha256.Sum256(body)
		if !ok || object.GetByteCount() != uint64(len(body)) || !bytes.Equal(object.GetSha256(), digest[:]) {
			t.Fatalf("%s: %d %x", object.GetKey(), object.GetByteCount(), object.GetSha256())
		}
		recorder := fixture.serve(http.MethodGet, "/evs/v1/store/object/"+object.GetKey(), token, nil)
		if recorder.Code != http.StatusOK || !bytes.Equal(recorder.Body.Bytes(), body) {
			t.Fatalf("GET %s: %d", object.GetKey(), recorder.Code)
		}
	}
	requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/store/object/no/such/key", token, nil), http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	// a key out of form, which the mux's own cleaning sends elsewhere before the route sees it
	keyMaxByteCount := DefaultEvsSettings().StoreObjectKeyMaxByteCount
	for _, key := range []string{"", "repo/../place", "./repo", "repo//x", "/repo", strings.Repeat("k", keyMaxByteCount+1)} {
		if evsStoreObjectKeyValid(key, keyMaxByteCount) {
			t.Errorf("key %q taken", key)
		}
	}
	if !evsStoreObjectKeyValid(strings.Repeat("k", keyMaxByteCount), keyMaxByteCount) {
		t.Error("a key at the backends' bound refused")
	}
	// any other device is refused
	requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/store/objects", fixture.token(admin, repoScope(repoId, "admin")), nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
}

// The hosted store does not take the store routes, 404; a local store with no Owner's consent check supplied refuses
// every device 403, failing closed; one whose check cannot tell answers 503.
func TestStoreObjectsAreALocalStoresForAConsentedOwnerAlone(t *testing.T) {
	device := testId("device")
	hosted := newStoreObjectsFixture(t, false, 1000, func(principal *sidecar.Principal) EvsAuthAnswer { return EvsAuthAllowed })
	requireRefusal(t, hosted.serve(http.MethodGet, "/evs/v1/store/objects", hosted.token(device), nil), http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	requireRefusal(t, hosted.serve(http.MethodGet, "/evs/v1/store/object/repo/x", hosted.token(device), nil), http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	unchecked := newStoreObjectsFixture(t, true, 1000, nil)
	requireRefusal(t, unchecked.serve(http.MethodGet, "/evs/v1/store/objects", unchecked.token(device), nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	unknown := newStoreObjectsFixture(t, true, 1000, func(principal *sidecar.Principal) EvsAuthAnswer { return EvsAuthUnknown })
	requireRefusal(t, unknown.serve(http.MethodGet, "/evs/v1/store/objects", unknown.token(device), nil), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
}
