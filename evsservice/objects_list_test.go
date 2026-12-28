package evsservice

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Every page of GET .../objects from the start, by admin's token, each page at most want.
func (self *evsFixture) listObjects(repoId sidecar.Id, admin sidecar.Id, pageMax int) []*protocol.EvsListedObject {
	self.t.Helper()
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/objects"
	token := self.token(admin, repoScope(repoId, "admin"))
	return listObjectPages(self.t, pageMax, func(query string) []byte {
		recorder := self.serve(http.MethodGet, path+query, token, nil)
		if recorder.Code != http.StatusOK {
			self.t.Fatalf("%s: %d (%s)", query, recorder.Code, refusalOf(self.t, recorder).GetCode())
		}
		return recorder.Body.Bytes()
	})
}

// Every page of GET .../objects of the push fixture's repo from the start, by token, each page at most pageMax.
func (self *pushFixture) listObjects(token string, pageMax int) []*protocol.EvsListedObject {
	self.t.Helper()
	return listObjectPages(self.t, pageMax, func(query string) []byte {
		recorder := self.call(token, http.MethodGet, "/objects"+query, nil)
		if recorder.Code != http.StatusOK {
			self.t.Fatalf("%s: %d (%s)", query, recorder.Code, refusalOf(self.t, recorder).GetCode())
		}
		return recorder.Body.Bytes()
	})
}

// The pages get answers for each ?after= query in turn, from none, until a page names no after.
func listObjectPages(t *testing.T, pageMax int, get func(query string) []byte) []*protocol.EvsListedObject {
	t.Helper()
	listed := []*protocol.EvsListedObject{}
	after := ""
	for pageCount := 0; ; pageCount += 1 {
		if 100 < pageCount {
			t.Fatal("the list never ends")
		}
		query := ""
		if after != "" {
			query = "?after=" + url.QueryEscape(after)
		}
		reply := &protocol.EvsObjectsReply{}
		if err := proto.Unmarshal(get(query), reply); err != nil {
			t.Fatal(err)
		}
		if pageMax < len(reply.GetObjects()) {
			t.Fatalf("a page of %d objects", len(reply.GetObjects()))
		}
		listed = append(listed, reply.GetObjects()...)
		if reply.GetAfter() == "" {
			return listed
		}
		after = reply.GetAfter()
	}
}

// The listed objects of one family, by its logical keys' first segment.
func listedFamily(listed []*protocol.EvsListedObject, family string) []*protocol.EvsListedObject {
	objects := []*protocol.EvsListedObject{}
	for _, object := range listed {
		if strings.HasPrefix(object.GetKey(), family+"/") {
			objects = append(objects, object)
		}
	}
	return objects
}

// The list row: a repo's pmap, reseed, seg and slot objects by logical key in the mirror layout's names, ascending,
// paged at the page bound by ?after=, each with its size and the SHA-256 of its bytes as served; the repo's other
// stored families (idx, head, log, pidx, spidx, hp, drops, pack) are no listed object. stmt/ is read through the
// heads, so a head that does not parse is a store's fault, 503. A moving source still lists, unchanged, and a moved
// source answers 409 MOVED naming the destination's mode, recording nothing, as every route of a moved repo does.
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
	// a head that is no head: the page that reaches stmt/ answers 503, refusing nothing
	info, err := fixture.rawCluster("meta-1").Head(fixture.ctx, HeadKey(repoId, refId))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.rawCluster("meta-1").PutIfMatch(fixture.ctx, HeadKey(repoId, refId), info.Etag, []byte("ciphertext"), nil); err != nil {
		t.Fatal(err)
	}
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/objects?after=" + url.QueryEscape("slot/"+sidecar.EvsKeyId(testId("slot")))
	requireRefusal(t, fixture.serve(http.MethodGet, path, fixture.token(admin, repoScope(repoId, "admin")), nil), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if err := fixture.rawCluster("meta-1").Delete(fixture.ctx, HeadKey(repoId, refId)); err != nil {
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
	migrationId := testId("migration")
	token := fixture.token(admin, repoScope(repoId, "admin"))
	movePath := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/move"
	move := mustMarshal(t, &protocol.EvsMoveRequest{MigrationId: migrationId.Bytes(), To: protocol.EvsRepoState_EVS_REPO_MOVING})
	if response := fixture.serve(http.MethodPost, movePath, token, move); response.Code != http.StatusOK {
		t.Fatalf("the cut-over answered %d", response.Code)
	}
	if moving := fixture.listObjects(repoId, admin, 2); !slices.EqualFunc(moving, listed, func(a, b *protocol.EvsListedObject) bool { return proto.Equal(a, b) }) {
		t.Fatalf("a moving source changed its object list: %v", moving)
	}

	fixture.moveOut(repoId, admin, migrationId, protocol.EvsStoreMode_EVS_STORE_NETWORK)
	response := fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/objects", token, nil)
	requireRefusal(t, response, http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_MOVED)
	if refusal := refusalOf(t, response); refusal.GetMovedTo() != protocol.EvsStoreMode_EVS_STORE_NETWORK || refusal.GetRecorded() {
		t.Fatalf("a moved source answered %v", refusal)
	}
}

// The list row's stmt/: each ref's statement at each version from 1 to its head's, as stmt/<ref>/<version> in the
// mirror layout's names, sized and hashed as GET .../log serves it: the window's from their records and the older
// ones from their log page, paged by ?after= inside a ref's versions and across the window's start.
func TestObjectsListListsEachVersionsStatementAsTheLogServesIt(t *testing.T) {
	fixture := newPushFixture(t, func(settings *EvsSettings) {
		settings.ObjectListPageCount = 50
	})
	fixture.commitOthers("n", 70)
	fixture.foldRef()
	fixture.commitOthers("m", 60)
	if head := fixture.head().Head; head.GetVersion() != 130 || EvsHeadWindowFirstVersion(head) != 64 {
		t.Fatalf("the head at %d, its window from %d", head.GetVersion(), EvsHeadWindowFirstVersion(head))
	}
	admin := fixture.check.otherId
	fixture.auth.grant(admin, fixture.check.repoId, sidecar.AclEvsAdmin)
	statements := listedFamily(fixture.listObjects(fixture.token(admin, "admin"), 50), "stmt")

	recorder := fixture.call(fixture.token(fixture.check.signerId), http.MethodGet, "/log?ref="+sidecar.EvsKeyId(fixture.check.refId)+"&since=1", nil)
	if recorder.Code != http.StatusOK {
		t.Fatalf("log: %d (%s)", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	log := &protocol.EvsLogReply{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), log); err != nil {
		t.Fatal(err)
	}
	if len(log.GetStatements()) != 130 || len(statements) != 130 {
		t.Fatalf("the log serves %d statements, the list %d", len(log.GetStatements()), len(statements))
	}
	for i, served := range log.GetStatements() {
		key, err := sidecar.EvsMirrorStatementKey(fixture.check.refId, served.GetVersion()).Name()
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(served.GetStatement())
		object := statements[i]
		if object.GetKey() != key || object.GetByteCount() != uint64(len(served.GetStatement())) || string(object.GetSha256()) != string(digest[:]) {
			t.Errorf("version %d: listed %s %d %x, want %s %d %x", served.GetVersion(), object.GetKey(), object.GetByteCount(), object.GetSha256(), key, len(served.GetStatement()), digest)
		}
	}
}

// The verify row across stores (§11.13.1): a destination lists its arriving copy before activation, and each
// statement the migration took lists under the source's key with the source's size and hash, the bytes never
// re-signed, though its record is the destination's own.
func TestObjectsListAnArrivingCopysStatementsMatchTheSources(t *testing.T) {
	source := newPushFixture(t, nil)
	bodies := []*protocol.EvsPushRequest{}
	for i := 0; i < 2; i += 1 {
		plan := source.plan()
		source.create(plan, fmt.Sprintf("file %d", i))
		body := source.body(plan)
		source.requireCommitted(source.post(source.token(source.check.signerId), body), uint64(i+1))
		bodies = append(bodies, body)
	}
	source.auth.grant(source.check.otherId, source.check.repoId, sidecar.AclEvsAdmin)
	sourceStatements := listedFamily(source.listObjects(source.token(source.check.otherId, "admin"), DefaultEvsSettings().ObjectListMaxCount), "stmt")

	destination := newMigrateFixture(t)
	destination.arriving()
	adminToken := destination.token(destination.adminId, "admin")
	if listed := destination.listObjects(adminToken, DefaultEvsSettings().ObjectListMaxCount); len(listed) != 0 {
		t.Fatalf("an empty arrival lists %v", listed)
	}
	for i, body := range bodies {
		destination.requireCommitted(destination.migrate(&protocol.EvsReseedRequest{Statement: body.GetStatement(), Payload: body.GetPayload()}), uint64(i+1))
	}
	if record := destination.recordAt(destination.check.refId, 1); record.Type != protocol.EvsBatchRecordType_EVS_BATCH_RESEED {
		t.Fatalf("the destination's record is %s", record.Type)
	}
	destinationStatements := listedFamily(destination.listObjects(adminToken, DefaultEvsSettings().ObjectListMaxCount), "stmt")
	if len(sourceStatements) != 2 || len(destinationStatements) != 2 {
		t.Fatalf("the source lists %d statements, the destination %d", len(sourceStatements), len(destinationStatements))
	}
	for i := range sourceStatements {
		if !proto.Equal(sourceStatements[i], destinationStatements[i]) {
			t.Errorf("statement %d: the source lists %v, the destination %v", i, sourceStatements[i], destinationStatements[i])
		}
	}
	if destination.repoObject().GetState() != protocol.EvsRepoState_EVS_REPO_ARRIVING {
		t.Fatal("the list moved the arrival")
	}
}

// ?after= naming no listed family, or a statement key out of its form, is 400; a keying repo answers its refusal; a
// writer's token holds no list.
func TestObjectsListRefusesWhatItsRowDoesNot(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId, admin := testId("repo"), testId("sidecar-a")
	fixture.activeRepo(repoId, admin)
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/objects"
	token := fixture.token(admin, repoScope(repoId, "admin"))
	refKey := sidecar.EvsKeyId(testId("ref"))
	for _, after := range []string{
		"idx/x", "seg", "seg/", "nothing", "stmt/x", "stmt/" + refKey, "stmt/" + refKey + "/1", "stmt/" + refKey + "/" + keyNumber(0),
		"stmt/" + strings.Repeat("A", 32) + "/" + keyNumber(1), "stmt/" + refKey + "/" + keyNumber(1) + "/x",
	} {
		requireRefusal(t, fixture.serve(http.MethodGet, path+"?after="+url.QueryEscape(after), token, nil), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	// a statement key in its form starts a page, past the last version a ref holds
	for _, version := range []uint64{1, 1<<64 - 1} {
		key, err := sidecar.EvsMirrorStatementKey(testId("ref"), version).Name()
		if err != nil {
			t.Fatal(err)
		}
		if recorder := fixture.serve(http.MethodGet, path+"?after="+url.QueryEscape(key), token, nil); recorder.Code != http.StatusOK {
			t.Fatalf("after %s: %d", key, recorder.Code)
		}
	}
	writer := testId("writer")
	fixture.auth.grant(writer, repoId, sidecar.AclEvsWrite)
	requireRefusal(t, fixture.serve(http.MethodGet, path, fixture.token(writer, repoScope(repoId, "rw")), nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)

	keying, keyingAdmin := testId("keying"), testId("sidecar-b")
	fixture.projectRepo(keying, keyingAdmin)
	if status := fixture.putRepo(keying, keyingAdmin); status != http.StatusOK {
		t.Fatalf("place: %d", status)
	}
	requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(keying)+"/objects", fixture.token(keyingAdmin, repoScope(keying, "admin")), nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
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

// A page ends once it read and hashed its bytes, however few objects those are, so that a list of large objects answers
// before its caller gives up: every object is listed all the same, one larger than the bound on a page of its own.
func TestObjectsListEndsAPageByItsBytes(t *testing.T) {
	for _, byteCount := range []int64{1, 11, 1 << 20} {
		fixture := newEvsFixtureWith(t, func(hostSettings *sidecartest.FakeHostSettings, settings *EvsSettings) {
			settings.ObjectListHashByteCount = byteCount
		})
		repoId, admin := testId("repo"), testId("sidecar-a")
		fixture.activeRepo(repoId, admin)
		fixture.plantRepoObjects(repoId)
		if err := fixture.rawCluster("meta-1").Delete(fixture.ctx, HeadKey(repoId, testId("ref"))); err != nil {
			t.Fatal(err)
		}
		// each planted object has 10 bytes
		pageMax := int(min(1+(byteCount-1)/10, 1000))
		if listed := fixture.listObjects(repoId, admin, pageMax); len(listed) != 3 {
			t.Fatalf("pages of %d bytes list %v", byteCount, listed)
		}
		clusters, err := fixture.engine.storeClusters()
		if err != nil {
			t.Fatal(err)
		}
		want, err := (&EvsEngine{settings: DefaultEvsSettings()}).listStoreObjects(fixture.ctx, clusters, "")
		if err != nil {
			t.Fatal(err)
		}
		keys := []string{}
		for after := ""; ; {
			reply, err := fixture.engine.listStoreObjects(fixture.ctx, clusters, after)
			if err != nil {
				t.Fatal(err)
			}
			if byteCount == 1 && 1 < len(reply.GetObjects()) {
				t.Fatalf("a page of one byte holds %d objects of the store", len(reply.GetObjects()))
			}
			for _, object := range reply.GetObjects() {
				keys = append(keys, object.GetKey())
			}
			if after = reply.GetAfter(); after == "" {
				break
			}
		}
		if len(keys) != len(want.GetObjects()) {
			t.Fatalf("pages of %d bytes list %d objects of the store, of %d", byteCount, len(keys), len(want.GetObjects()))
		}
	}
}
