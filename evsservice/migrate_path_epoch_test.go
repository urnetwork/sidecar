package evsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func postMigrationMapPart(fixture *migrateFixture, migrationId sidecar.Id, stage sidecar.Id, statement []byte, number int, digest [sha256.Size]byte, raw []byte) *httptest.ResponseRecorder {
	query := url.Values{
		"migration": {sidecar.EvsKeyId(migrationId)}, "map_stage": {sidecar.EvsKeyId(stage)},
		"map_part": {strconv.Itoa(number)}, "statement": {base64.RawURLEncoding.EncodeToString(statement)},
		"part_sha256": {hex.EncodeToString(digest[:])},
	}
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(fixture.check.repoId) + "/migrate?" + query.Encode()
	request := httptest.NewRequestWithContext(fixture.ctx, http.MethodPost, path, bytes.NewReader(raw))
	request.Header.Set("Authorization", "Bearer "+fixture.token(fixture.adminId, "admin"))
	request.Header.Set("Content-Type", "application/octet-stream")
	response := httptest.NewRecorder()
	fixture.engine.Handler().ServeHTTP(response, request)
	return response
}

func postMigrationMapPush(fixture *migrateFixture, stage sidecar.Id, body *protocol.EvsReseedRequest) *httptest.ResponseRecorder {
	path := "/migrate?migration=" + sidecar.EvsKeyId(fixture.migrationId) + "&map_stage=" + sidecar.EvsKeyId(stage)
	return fixture.call(fixture.token(fixture.adminId, "admin"), http.MethodPost, path, &protocol.EvsMigrateRequest{
		Statement: body.GetStatement(), Payload: body.GetPayload(),
	})
}

func migrationTestRootMove() *protocol.EvsPathMove {
	return &protocol.EvsPathMove{Sources: []*protocol.EvsSourcePath{{Epoch: 1}}}
}

type migrationTestMapCluster struct {
	sidecar.BlobCluster
	raw []byte
}

func (self *migrationTestMapCluster) Get(ctx context.Context, key string) (*sidecar.BlobObject, error) {
	return &sidecar.BlobObject{ByteCount: int64(len(self.raw)), Body: io.NopCloser(bytes.NewReader(self.raw))}, nil
}

type migrationMapperLookup struct {
	sidecar.GkmAuthView
	lookups int
}

func (self *migrationMapperLookup) IdentityKey(id sidecar.Id) []byte {
	self.lookups++
	return self.GkmAuthView.IdentityKey(id)
}

func TestMigratePathMapRejectsMalformedBodiesBeforeMapperLookup(t *testing.T) {
	fixture := newCheckFixture(t)
	view := &migrationMapperLookup{GkmAuthView: fixture.auth}
	mapPart := &protocol.EvsPathMap{
		RepoId: fixture.repoId.Bytes(), RefId: fixture.refId.Bytes(), Part: 1, Parts: 1, PathEpoch: 2,
		SourceChain: make([]byte, sha256.Size), Moves: []*protocol.EvsPathMove{migrationTestRootMove()},
	}
	push := &protocol.EvsPush{RepoId: mapPart.RepoId, RefId: mapPart.RefId, PathEpoch: 2, MapSourceChain: mapPart.SourceChain}
	read := func(body []byte, wrongHash bool) error {
		t.Helper()
		signed, err := checkTestSign(fixture.signingKey, fixture.signerId)(evsPathMapPurpose, bridge.SignedType_SIGNED_EVS_PATH_MAP, body, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		push.PathMapSha256 = sidecar.EvsPathMapSha256([][]byte{raw})
		if wrongHash {
			push.PathMapSha256[0] ^= 1
		}
		_, err = readMigrationPathMap(t.Context(), spoolPlace{directory: t.TempDir()}, &migrationTestMapCluster{raw: raw}, "private/", &sidecar.EvsStatement{Push: push}, testId("stage"), view, true)
		return err
	}
	if err := read([]byte{0x80}, false); !errors.Is(err, errMigrationPathMapInvalid) || view.lookups != 0 {
		t.Fatalf("malformed map reached the verifier: %d lookups, %v", view.lookups, err)
	}
	body, err := proto.Marshal(mapPart)
	if err != nil {
		t.Fatal(err)
	}
	if err := read(body, true); !errors.Is(err, errMigrationPathMapInvalid) || view.lookups != 0 {
		t.Fatalf("wrong commitment reached the verifier: %d lookups, %v", view.lookups, err)
	}
	if err := read(body, false); err != nil || view.lookups != 1 {
		t.Fatalf("valid retry: %d lookups, %v", view.lookups, err)
	}
}

func requireMigrationMapPart(t *testing.T, fixture *migrateFixture, key string, want []byte) {
	t.Helper()
	object, err := fixture.cluster.Get(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer object.Body.Close()
	held, err := io.ReadAll(object.Body)
	if err != nil || !bytes.Equal(held, want) {
		t.Fatalf("stored bytes at %s differ from the original: %v", key, err)
	}
}

func requireMigrationMapTranscript(t *testing.T, fixture *migrateFixture, statementBytes []byte, stage sidecar.Id, parts [][]byte) string {
	t.Helper()
	statement, err := sidecar.ParseEvsStatementFormat2(statementBytes)
	if err != nil {
		t.Fatal(err)
	}
	root := migrationPathMapRoot(fixture.check.repoId, fixture.repoObject())
	suffix := migrationPathMapSuffix(statement, stage)
	requireMigrationMapPart(t, fixture, root+"ready/"+suffix, statementBytes)
	var expected []byte
	for _, raw := range parts {
		signed, _, err := sidecar.ParseEvsPathMap(raw)
		if err != nil {
			t.Fatal(err)
		}
		digest := bridge.SignedBytesSha256(evsPathMapPurpose, bridge.SignedType_SIGNED_EVS_PATH_MAP, signed.GetBody())
		expected = append(expected, digest[:]...)
	}
	key := root + "transcripts/" + suffix
	requireMigrationMapPart(t, fixture, key, expected)
	return key
}

func TestMigratePathMapChecksPartsBeforePublishing(t *testing.T) {
	fixture := newMigrateFixture(t)
	commitment := fixture.crossRemove(false)
	head := fixture.head()
	parts, mapHash := fixture.mapPartsAt(2, head.Version(), head.Head.GetChain(),
		[]*protocol.EvsPathMove{migrationTestRootMove()}, []*protocol.EvsPathMove{pathEpochTestMove("a")})
	body := fixture.reseedBody(fixture.pathEpochPlan(commitment, mapHash, head.Version(), head.Head.GetChain()))
	fixture.arriving()
	good := testId("complete map stage")
	invalid := protocol.EvsRefusalCode_EVS_REFUSAL_INVALID
	missing := protocol.EvsRefusalCode_EVS_REFUSAL_MAP_PARTS
	put := func(stage sidecar.Id, number int, raw []byte) {
		t.Helper()
		if reply := postMigrationMapPart(fixture, fixture.migrationId, stage, body.GetStatement(), number, sha256.Sum256(raw), raw); reply.Code != http.StatusOK {
			t.Fatalf("part %d: %d %s", number, reply.Code, refusalOf(t, reply).GetCode())
		}
	}
	requirePrivate := func() {
		t.Helper()
		if fixture.head().Version() != head.Version() {
			t.Fatal("an unverified map advanced the ref")
		}
		for i := range parts {
			key := PathMapKey(fixture.check.repoId, fixture.check.refId, 2, mapHash, uint32(i+1))
			if _, err := fixture.cluster.Head(t.Context(), key); !errors.Is(err, sidecar.ErrBlobNotFound) {
				t.Fatalf("an unverified part reached %s: %v", key, err)
			}
		}
	}
	bad := bytes.Clone(parts[0])
	bad[len(bad)-1] ^= 1
	requireRefusal(t, postMigrationMapPart(fixture, fixture.migrationId, good, body.GetStatement(), 1, sha256.Sum256(parts[0]), bad), http.StatusBadRequest, invalid)
	requireRefusal(t, postMigrationMapPart(fixture, testId("other migration"), good, body.GetStatement(), 1, sha256.Sum256(parts[0]), parts[0]), http.StatusBadRequest, invalid)
	put(good, 2, parts[1])
	partial := postMigrationMapPush(fixture, good, body)
	requireRefusal(t, partial, http.StatusConflict, missing)
	if refusalOf(t, partial).GetRecorded() {
		t.Fatal("a missing map part permanently refused the original statement")
	}
	requirePrivate()

	reordered := testId("swapped map ordinals")
	put(reordered, 1, parts[1])
	put(reordered, 2, parts[0])
	requireRefusal(t, postMigrationMapPush(fixture, reordered, body), http.StatusConflict, missing)
	requirePrivate()

	other, _ := fixture.mapPartsAt(2, head.Version(), head.Head.GetChain(),
		[]*protocol.EvsPathMove{migrationTestRootMove()}, []*protocol.EvsPathMove{pathEpochTestMove("changed")})
	wrongHash := testId("valid parts under another map hash")
	put(wrongHash, 1, other[0])
	put(wrongHash, 2, other[1])
	requireRefusal(t, postMigrationMapPush(fixture, wrongHash, body), http.StatusConflict, missing)
	requirePrivate()

	put(good, 1, parts[0])
	put(good, 1, parts[0])
	fixture.requireCommitted(postMigrationMapPush(fixture, good, body), head.Version()+1)
	fixture.requireCommitted(postMigrationMapPush(fixture, good, body), head.Version()+1)
	requireMigrationMapTranscript(t, fixture, body.GetStatement(), good, parts)
	if got := fixture.head().Head.GetFoldedThrough(); got != head.Version() {
		t.Fatalf("hidden PATH_EPOCH folded through %d, want %d", got, head.Version())
	}
	for i, part := range parts {
		requireMigrationMapPart(t, fixture, PathMapKey(fixture.check.repoId, fixture.check.refId, 2, mapHash, uint32(i+1)), part)
	}
	fixture.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
	requireRefusal(t, postMigrationMapPart(fixture, fixture.migrationId, good, body.GetStatement(), 1, sha256.Sum256(parts[0]), parts[0]),
		http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	if reply := fixture.postRoute("/path-epoch", &protocol.EvsPathMapRequest{PathMapSha256: mapHash, Part: parts[0]}); reply.Code != http.StatusOK {
		t.Fatalf("the ordinary mapper's upload changed: %d %s", reply.Code, refusalOf(t, reply).GetCode())
	}
}

func TestMigrationFoldRequiresItsExactOpenArrival(t *testing.T) {
	fixture := newMigrateFixture(t)
	plan := fixture.plan()
	fixture.create(plan, "unfolded")
	fixture.requireCommitted(fixture.push(plan), 1)
	fixture.awaitStepEights()
	fixture.arriving()
	ctx, cluster := t.Context(), fixture.cluster
	repoId, refId := fixture.check.repoId, fixture.check.refId
	head, now := fixture.head(), fixture.clock.Now()
	arrival := fixture.repoObject()
	fold := func(authorization *protocol.EvsRepoObject) error {
		_, err := fixture.engine.folder.foldAll(ctx, cluster, repoId, refId, head, now, now.Add(time.Minute), authorization)
		return err
	}
	refuses := func(label string, authorization *protocol.EvsRepoObject) {
		t.Helper()
		if err := fold(authorization); !errors.Is(err, ErrEvsFoldRepoState) {
			t.Fatalf("%s: %v", label, err)
		}
	}
	refuses("background fold", nil)
	other := cloneEvsRepoObject(arrival)
	other.MigrationId = testId("another arrival").Bytes()
	refuses("another migration", other)
	fixture.putRepoObject(&protocol.EvsRepoObject{State: protocol.EvsRepoState_EVS_REPO_ACTIVE})
	refuses("stale arrival on an active repo", arrival)
	fixture.arriving()
	if _, err := cluster.PutIfNoneMatch(ctx, migrationPathMapClosedKey(repoId, arrival), []byte{1}, nil); err != nil {
		t.Fatal(err)
	}
	refuses("closed same-log arrival", arrival)
	if got := fixture.engine.folder.Horizon(repoId, refId, head.Head); got != 0 {
		t.Fatalf("a refused scope folded through %d", got)
	}
	if _, err := cluster.Head(ctx, IndexEntryKey(repoId, refId, 1, checkTestPath("unfolded"))); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("a refused scope wrote an index entry: %v", err)
	}
}

func TestMigratePathMapFencedActivationRepairsPromotion(t *testing.T) {
	world := newMergeArrivalFixture(t)
	repoId, refId := world.check.repoId, world.check.refId
	world.requireCommitted(world.take(world.sourceOnlyPush(refId, 0, sidecar.EvsChainStart(repoId, refId))), 1)
	world.awaitStepEights()
	commitment := world.putGenerationTwo(sidecar.GkmCauseRequest)
	head := world.head()
	parts, _ := world.mapPartsAt(2, head.Version(), head.Head.GetChain(), []*protocol.EvsPathMove{migrationTestRootMove()})
	// The mapper and committing writer are known to the source log alone.
	sourceOnly := testId("source-only epoch mapper")
	part, pathMap, err := sidecar.ParseEvsPathMap(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	mappedBody, err := proto.Marshal(pathMap)
	if err != nil {
		t.Fatal(err)
	}
	part, err = checkTestSign(world.check.signingKey, sourceOnly)(evsPathMapPurpose, bridge.SignedType_SIGNED_EVS_PATH_MAP, mappedBody, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(part)
	if err != nil {
		t.Fatal(err)
	}
	mapHash := sidecar.EvsPathMapSha256([][]byte{raw})
	plan := world.pathEpochPlan(commitment, mapHash, head.Version(), head.Head.GetChain())
	plan.Auth = &bridge.AuthPin{Version: 123, Chain: bytes.Repeat([]byte{7}, sha256.Size)}
	plan.SignerSidecarId = sourceOnly
	body := world.signedBody(plan, world.check.signingKey, sourceOnly)
	stage := testId("source-only map stage")
	if reply := postMigrationMapPart(world.migrateFixture, world.migrationId, stage, body.GetStatement(), 1, sha256.Sum256(raw), raw); reply.Code != http.StatusOK {
		t.Fatalf("stage: %d %s", reply.Code, refusalOf(t, reply).GetCode())
	}
	key := PathMapKey(repoId, refId, 2, mapHash, 1)
	failPromotion := func() {
		t.Helper()
		if _, err := world.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: key, Result: sidecartest.FailBeforeApply}); err != nil {
			t.Fatal(err)
		}
	}
	failPromotion()
	requireRefusal(t, postMigrationMapPush(world.migrateFixture, stage, body), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if held := world.head(); held.Version() != head.Version()+1 || held.Head.GetPathEpoch().GetCurrent() != 2 {
		t.Fatalf("the PATH_EPOCH did not commit before the interrupted promotion: %v", held)
	}
	requireMigrationMapTranscript(t, world.migrateFixture, body.GetStatement(), stage, [][]byte{raw})
	if _, err := world.cluster.Head(t.Context(), key); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("promotion failure did not leave the part private: %v", err)
	}
	requireRefusal(t, world.activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING)
	boundary := world.fileBoundary(world.genesis[:])
	world.requireCommitted(world.take(&protocol.EvsMigrateRequest{Moved: boundary}), world.head().Version())
	failPromotion()
	requireRefusal(t, world.activate(), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if state := world.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_MERGE_SEALED {
		t.Fatalf("activation opened a repo with unfinished path maps: %s", state)
	}
	requireRefusal(t, world.call(world.token, http.MethodGet, "/refs", nil), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	if reply := world.activate(); reply.Code != http.StatusOK {
		t.Fatalf("activation retry: %d %s", reply.Code, refusalOf(t, reply).GetCode())
	}
	requireMigrationMapPart(t, world.migrateFixture, key, raw)
}

func TestMigratePathMapSameLogActivationRepairsPromotion(t *testing.T) {
	fixture := newMigrateFixture(t)
	commitment := fixture.crossRemove(false)
	fixture.awaitStepEights()
	head := fixture.head()
	parts, mapHash := fixture.mapPartsAt(2, head.Version(), head.Head.GetChain(), []*protocol.EvsPathMove{migrationTestRootMove()})
	body := fixture.reseedBody(fixture.pathEpochPlan(commitment, mapHash, head.Version(), head.Head.GetChain()))
	repoId, refId := fixture.check.repoId, fixture.check.refId
	fixture.arriving()
	stage := testId("staged same-log map")
	token := fixture.token(fixture.adminId, "admin")
	stagePart := func() *httptest.ResponseRecorder {
		return postMigrationMapPart(fixture, fixture.migrationId, stage, body.GetStatement(), 1, sha256.Sum256(parts[0]), parts[0])
	}
	activate := func() *httptest.ResponseRecorder {
		return fixture.call(token, http.MethodPost, "/activate", nil)
	}
	requireRefusal(t, activate(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_GROUP_NOT_READY)
	if reply := stagePart(); reply.Code != http.StatusOK {
		t.Fatalf("group keying closed the arrival early: %d %s", reply.Code, refusalOf(t, reply).GetCode())
	}
	form, err := proto.Marshal(&protocol.GroupForm{RepoId: repoId.Bytes(), GroupId: fixture.check.groupId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Type: uint32(bridge.SignedType_SIGNED_GROUP_FORM), Body: form})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.cluster.PutIfNoneMatch(t.Context(), evsGkmFormPrefix(repoId)+keyNumber(1), signed, nil); err != nil {
		t.Fatal(err)
	}
	key := PathMapKey(repoId, refId, 2, mapHash, 1)
	failPromotion := func() {
		t.Helper()
		if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpPut, KeyPrefix: key, Result: sidecartest.FailBeforeApply}); err != nil {
			t.Fatal(err)
		}
	}
	failPromotion()
	requireRefusal(t, postMigrationMapPush(fixture, stage, body), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if fixture.head().Version() != head.Version()+1 {
		t.Fatal("the path epoch was lost before the interrupted promotion")
	}
	transcript := requireMigrationMapTranscript(t, fixture, body.GetStatement(), stage, parts)
	info, err := fixture.cluster.Head(fixture.ctx, transcript)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.cluster.PutIfMatch(fixture.ctx, transcript, info.Etag, make([]byte, sha256.Size), nil); err != nil {
		t.Fatal(err)
	}
	requireRefusal(t, activate(), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if _, err := fixture.cluster.Head(fixture.ctx, key); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("an inconsistent transcript allowed promotion: %v", err)
	}
	// Simulate a ready record from a previous build. Activation must check the staged map
	// again and record its transcript before it can repair the interrupted promotion.
	if err := fixture.cluster.Delete(fixture.ctx, transcript); err != nil {
		t.Fatal(err)
	}
	failPromotion()
	requireRefusal(t, activate(), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	requireMigrationMapTranscript(t, fixture, body.GetStatement(), stage, parts)
	if state := fixture.repoObject().GetState(); state != protocol.EvsRepoState_EVS_REPO_ARRIVING {
		t.Fatalf("activation opened an arrival with an unfinished path map: %s", state)
	}
	if _, err := fixture.cluster.Head(t.Context(), key); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("the interrupted part was already public: %v", err)
	}
	requireRefusal(t, stagePart(), http.StatusConflict, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING)
	if reply := activate(); reply.Code != http.StatusOK {
		t.Fatalf("activation retry: %d %s", reply.Code, refusalOf(t, reply).GetCode())
	}
	requireMigrationMapPart(t, fixture, key, parts[0])
}

func TestMigratePathMapWholeReplayUsesItsDurableClose(t *testing.T) {
	fixture := newMigrateFixture(t)
	commitment := fixture.crossRemove(false)
	fixture.awaitStepEights()
	head := fixture.head()
	parts, mapHash := fixture.mapPartsAt(2, head.Version(), head.Head.GetChain(), []*protocol.EvsPathMove{migrationTestRootMove()})
	body := fixture.reseedBody(fixture.pathEpochPlan(commitment, mapHash, head.Version(), head.Head.GetChain()))
	fixture.wholeArriving()
	// A stale ordinary close marker is not an authority for this whole arrival.
	if _, err := fixture.cluster.PutIfNoneMatch(t.Context(), migrationPathMapClosedKey(fixture.check.repoId, fixture.repoObject()), []byte{1}, nil); err != nil {
		t.Fatal(err)
	}
	path := fixture.wholeOpenPath("/migrate?migration="+sidecar.EvsKeyId(fixture.migrationId), 0)
	token := fixture.token(fixture.adminId, "admin")
	if result := fixture.call(token, http.MethodPost, path, &protocol.EvsMigrateRequest{}); result.Code != http.StatusOK {
		t.Fatalf("bind the whole arrival: %d", result.Code)
	}
	stage := testId("whole map after ordinary close attempt")
	if result := postMigrationMapPart(fixture, fixture.migrationId, stage, body.GetStatement(), 1, sha256.Sum256(parts[0]), parts[0]); result.Code != http.StatusOK {
		t.Fatalf("the stale ordinary close blocked whole map replay: %d %s", result.Code, refusalOf(t, result).GetCode())
	}
}

func TestMigratePathMapStagingStaysOutOfStoreExports(t *testing.T) {
	fixture := newStoreObjectsFixture(t, true, 1, func(*sidecar.Principal) EvsAuthAnswer { return EvsAuthAllowed })
	cluster := fixture.rawCluster("meta-1")
	private := []string{migrationPathMapPrefix + "private/part/1", migrationPathMapPrefix + "private/part/2", sidecar.EvsMovedRefreshKeyPrefix + "private/witness"}
	for _, key := range append([]string{"a/first", "z/last"}, private...) {
		if _, err := cluster.PutIfNoneMatch(t.Context(), key, []byte("fixture bytes"), nil); err != nil {
			t.Fatal(err)
		}
	}
	token := fixture.token(testId("owner"))
	listed := fixture.listStore(token, 1)
	if len(listed) != 2 || listed[0].GetKey() != "a/first" || listed[1].GetKey() != "z/last" {
		t.Fatalf("export skipped a visible key or disclosed staging: %v", listed)
	}
	for _, key := range private {
		requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/store/object/"+key, token, nil), http.StatusNotFound,
			protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
	}
}
