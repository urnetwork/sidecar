package evsservice

import (
	"crypto/sha256"
	"net/http"
	"net/url"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Every page of GET .../objects from the start, by admin's token, each page at most want.
func (self *evsFixture) listObjects(repoId sidecar.Id, admin sidecar.Id, pageMax int) []*protocol.EvsListedObject {
	self.t.Helper()
	listed := []*protocol.EvsListedObject{}
	after := ""
	for pageCount := 0; ; pageCount += 1 {
		if 100 < pageCount {
			self.t.Fatal("the list never ends")
		}
		path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/objects"
		if after != "" {
			path += "?after=" + url.QueryEscape(after)
		}
		recorder := self.serve(http.MethodGet, path, self.token(admin, repoScope(repoId, "admin")), nil)
		if recorder.Code != http.StatusOK {
			self.t.Fatalf("page %d: %d (%s)", pageCount, recorder.Code, refusalOf(self.t, recorder).GetCode())
		}
		reply := &protocol.EvsObjectsReply{}
		if err := proto.Unmarshal(recorder.Body.Bytes(), reply); err != nil {
			self.t.Fatal(err)
		}
		if pageMax < len(reply.GetObjects()) {
			self.t.Fatalf("a page of %d objects", len(reply.GetObjects()))
		}
		listed = append(listed, reply.GetObjects()...)
		if reply.GetAfter() == "" {
			return listed
		}
		after = reply.GetAfter()
	}
}

// The list row: a repo's pmap, reseed, seg and slot objects by logical key in the mirror layout's names, ascending,
// paged at the page bound by ?after=, each with its size and the SHA-256 of its bytes as served; the repo's other
// families (idx, head, log, pidx, spidx, hp, drops, pack) are no listed object. A moving and a moved source still list.
func TestObjectsListPagesTheReposObjectsByLogicalKey(t *testing.T) {
	fixture := newEvsFixtureWith(t, func(hostSettings *sidecartest.FakeHostSettings, settings *EvsSettings) {
		settings.ObjectListPageCount = 2
	})
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	fixture.plantRepoObjects(repoId)
	refId := testId("ref")
	if _, err := fixture.rawCluster("meta-1").PutIfNoneMatch(fixture.ctx, ReseedKey(repoId, refId), []byte("a signed EvsReseed"), nil); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"pmap/" + sidecar.EvsKeyId(refId) + "/" + keyNumber(2) + "/" + hexZeros(32) + "/" + keyNumber(1),
		"reseed/" + sidecar.EvsKeyId(refId),
		"seg/" + hexByteThenZeros(1, 32),
		"slot/" + sidecar.EvsKeyId(testId("slot")),
	}
	listed := fixture.listObjects(repoId, admin, 2)
	if len(listed) != len(want) {
		t.Fatalf("listed %v", listed)
	}
	for i, object := range listed {
		wantBytes := []byte("ciphertext")
		if i == 1 {
			wantBytes = []byte("a signed EvsReseed")
		}
		digest := sha256.Sum256(wantBytes)
		if object.GetKey() != want[i] || object.GetByteCount() != uint64(len(wantBytes)) || string(object.GetSha256()) != string(digest[:]) {
			t.Errorf("object %d: %s %d %x, want %s", i, object.GetKey(), object.GetByteCount(), object.GetSha256(), want[i])
		}
	}
	fixture.moveOut(repoId, admin, testId("migration"), protocol.EvsStoreMode_EVS_STORE_NETWORK)
	if moved := fixture.listObjects(repoId, admin, 2); len(moved) != len(want) {
		t.Fatalf("a moved source lists %d", len(moved))
	}
}

// ?after= naming no listed family is 400; an arriving repo, which holds no source's objects, answers as keying's; a
// writer's token holds no list.
func TestObjectsListRefusesWhatItsRowDoesNot(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/objects"
	token := fixture.token(admin, repoScope(repoId, "admin"))
	for _, after := range []string{"idx/x", "seg", "seg/", "nothing"} {
		requireRefusal(t, fixture.serve(http.MethodGet, path+"?after="+url.QueryEscape(after), token, nil), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	writer := testId("writer")
	fixture.auth.grant(writer, repoId, sidecar.AclEvsWrite)
	requireRefusal(t, fixture.serve(http.MethodGet, path, fixture.token(writer, repoScope(repoId, "rw")), nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)

	arriving, arrivingAdmin := testId("arriving"), testId("sidecar-b")
	fixture.projectRepo(arriving, arrivingAdmin)
	arrivingToken := fixture.token(arrivingAdmin, repoScope(arriving, "admin"))
	if recorder := fixture.serve(http.MethodPut, "/evs/v1/repos/"+sidecar.EvsKeyId(arriving)+"?migration="+sidecar.EvsKeyId(testId("migration")), arrivingToken, nil); recorder.Code != http.StatusOK {
		t.Fatalf("place: %d", recorder.Code)
	}
	requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(arriving)+"/objects", arrivingToken, nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
}

// n lowercase hex zero bytes.
func hexZeros(n int) string {
	return hexByteThenZeros(0, n)
}

// first, then n-1 zero bytes, in lowercase hex.
func hexByteThenZeros(first byte, n int) string {
	digits := "0123456789abcdef"
	text := []byte{digits[first>>4], digits[first&15]}
	for i := 1; i < n; i += 1 {
		text = append(text, '0', '0')
	}
	return string(text)
}
