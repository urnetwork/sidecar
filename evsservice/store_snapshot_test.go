package evsservice

// The snapshot a held store keeps for the device exporting it (store_snapshot.go) and the export another device makes of
// it (sidecar's storage_export_remote.go), over a real storage backend on this system's disk and the replay fixture's
// log: what the snapshot froze is what every page, object and export reads while the store goes on; it is its taker's
// alone; and it ends for idleness, at its taker's next, with the engine and when the store's writes outrun it.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A held store whose engine hands its snapshot to two devices of its Owner's.
type storeSnapshotFixture struct {
	*evsFixture
	backend *sidecar.StorageBackend
	world   *sidecartest.ConfigLogSuiteWorld
	device  sidecar.Id
	other   sidecar.Id
	// the store's objects as they were first written
	stood map[string]string
	// where the store's files are
	directory string
}

func newStoreSnapshotFixture(t *testing.T, backendSettings *sidecar.StorageBackendSettings) *storeSnapshotFixture {
	t.Helper()
	fixture := &storeSnapshotFixture{device: testId("laptop"), other: testId("phone"), stood: map[string]string{}}
	fixture.evsFixture = newStoreObjectsFixture(t, true, 3, func(principal *sidecar.Principal) EvsAuthAnswer {
		if id := sidecar.Id(*principal.SidecarId); id == fixture.device || id == fixture.other {
			return EvsAuthAllowed
		}
		return EvsAuthDenied
	})
	fixture.directory = t.TempDir()
	storageFs, err := sidecar.NewStorageOsFs(fixture.directory)
	if err != nil {
		t.Fatal(err)
	}
	fixture.backend, err = sidecar.OpenStorageBackend(storageFs, "store", fixture.clock, backendSettings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fixture.backend.Close() })
	fixture.engine.deps.StoreHold = func(ctx context.Context) (StoreSnapshotHold, error) {
		return fixture.backend.HoldExport(ctx)
	}
	// ends before the backend closes
	t.Cleanup(fixture.engine.Close)
	cluster, err := fixture.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	fixture.world = sidecartest.NewConfigLogReplayWorld(fixture.ctx, cluster)
	header, rows, genesis, pushes := fixture.world.BaseOne()
	sequencer := sidecar.NewConfigSequencer(cluster, &sidecar.ConfigSequencerSettings{Clock: fixture.clock}, nil)
	if _, err := sequencer.AppendBase(fixture.ctx, fixture.world.NetworkId(), &sidecar.ConfigLogBase{SignedHeader: header, Rows: rows, Genesis: genesis, ConfigPushes: pushes}); err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		fixture.put(fmt.Sprintf("seg/%s/%020d", sidecar.EvsKeyId(testId("repo")), i), bytes.Repeat([]byte{byte(i + 1)}, 3000*(i+1)))
	}
	for after, more := "", true; more; {
		infos, following, err := cluster.List(fixture.ctx, "", after, 100)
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
			fixture.stood[info.Key] = string(body)
			after = info.Key
		}
		more = following
	}
	return fixture
}

func (self *storeSnapshotFixture) segmentKey(i int) string {
	return fmt.Sprintf("seg/%s/%020d", sidecar.EvsKeyId(testId("repo")), i)
}

func (self *storeSnapshotFixture) put(key string, body []byte) {
	self.t.Helper()
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	info, err := cluster.Head(self.ctx, key)
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
		_, err = cluster.PutIfNoneMatch(self.ctx, key, body, nil)
	case err == nil:
		_, err = cluster.PutIfMatch(self.ctx, key, info.Etag, body, nil)
	}
	if err != nil {
		self.t.Fatal(err)
	}
}

func (self *storeSnapshotFixture) delete(key string) {
	self.t.Helper()
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		self.t.Fatal(err)
	}
	if err := cluster.Delete(self.ctx, key); err != nil {
		self.t.Fatal(err)
	}
}

// The store goes on: one segment gone, one replaced and one new, beside whatever a snapshot froze.
func (self *storeSnapshotFixture) goOn() {
	self.delete(self.segmentKey(1))
	self.put(self.segmentKey(2), []byte("another segment"))
	self.put(self.segmentKey(9), []byte("a new segment"))
}

// A page of the snapshot named name after after, as sidecarId reads it, and the snapshot's id and time.
func (self *storeSnapshotFixture) page(sidecarId sidecar.Id, name string, after string) (*protocol.EvsStoreObjectsReply, string, string) {
	self.t.Helper()
	recorder := self.serve(http.MethodGet, storeSnapshotPath(name, after), self.token(sidecarId), nil)
	if recorder.Code != http.StatusOK {
		self.t.Fatalf("snapshot %s after %q: %d (%s)", name, after, recorder.Code, refusalOf(self.t, recorder).GetCode())
	}
	reply := &protocol.EvsStoreObjectsReply{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), reply); err != nil {
		self.t.Fatal(err)
	}
	return reply, recorder.Header().Get(sidecar.EvsStoreSnapshotHeader), recorder.Header().Get(sidecar.EvsStoreSnapshotTimeHeader)
}

func storeSnapshotPath(name string, after string) string {
	query := url.Values{sidecar.EvsStoreSnapshotParameter: {name}}
	if after != "" {
		query.Set("after", after)
	}
	return "/evs/v1/store/objects?" + query.Encode()
}

// Holds that sidecarId's read of the snapshot named name answers it has ended, or was never its own.
func (self *storeSnapshotFixture) requireEnded(sidecarId sidecar.Id, name string) {
	self.t.Helper()
	requireRefusal(self.t, self.serve(http.MethodGet, storeSnapshotPath(name, ""), self.token(sidecarId), nil),
		http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}

// The holder's transport as a stream of device's gives it: the caller is known by its stream, and sends no token.
type storeSnapshotTransport struct {
	fixture *storeSnapshotFixture
	device  sidecar.Id
}

func (self *storeSnapshotTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Header.Get("Authorization") != "" {
		return nil, errors.New("a token crossed the stream")
	}
	served := request.Clone(request.Context())
	served.RequestURI = request.URL.RequestURI()
	served.Header.Set("Authorization", "Bearer "+self.fixture.token(self.device))
	recorder := httptest.NewRecorder()
	self.fixture.engine.Handler().ServeHTTP(recorder, served)
	return recorder.Result(), nil
}

// The snapshot as device's export takes it.
func (self *storeSnapshotFixture) remote(device sidecar.Id) (sidecar.StorageExportFrozen, error) {
	return sidecar.NewStorageExportRemote(self.ctx, self.remoteArgs(device))
}

func (self *storeSnapshotFixture) remoteArgs(device sidecar.Id) *sidecar.StorageExportRemoteArgs {
	return &sidecar.StorageExportRemoteArgs{
		Endpoint: sidecar.StorageEndpoint{
			Url: sidecar.StorageServiceUrl, Transport: &storeSnapshotTransport{fixture: self, device: device}, PeerAuthenticated: true,
		},
		Clock: self.clock,
	}
}

func TestStoreSnapshotReadsTheStoreAsItWasTaken(t *testing.T) {
	fixture := newStoreSnapshotFixture(t, nil)
	takenAt := fixture.clock.Now()
	reply, name, timeMs := fixture.page(fixture.device, sidecar.EvsStoreSnapshotNew, "")
	if len(name) != 2*len(sidecar.Id{}) || timeMs != fmt.Sprint(takenAt.UnixMilli()) {
		t.Fatalf("the snapshot is named %q, taken at %s", name, timeMs)
	}
	fixture.goOn()
	read := map[string]string{}
	for {
		if 3 < len(reply.GetObjects()) {
			t.Fatalf("a page of %d", len(reply.GetObjects()))
		}
		for _, object := range reply.GetObjects() {
			recorder := fixture.serve(http.MethodGet, "/evs/v1/store/object/"+object.GetKey()+"?snapshot="+name, fixture.token(fixture.device), nil)
			digest := sha256.Sum256(recorder.Body.Bytes())
			if recorder.Code != http.StatusOK || uint64(recorder.Body.Len()) != object.GetByteCount() || !bytes.Equal(digest[:], object.GetSha256()) {
				t.Fatalf("%s: %d, %d bytes", object.GetKey(), recorder.Code, recorder.Body.Len())
			}
			read[object.GetKey()] = recorder.Body.String()
		}
		if reply.GetAfter() == "" {
			break
		}
		reply, _, _ = fixture.page(fixture.device, name, reply.GetAfter())
	}
	if !maps.Equal(read, fixture.stood) {
		t.Fatalf("the snapshot reads %d objects of %d, or other bytes", len(read), len(fixture.stood))
	}
	requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/store/object/"+fixture.segmentKey(9)+"?snapshot="+name, fixture.token(fixture.device), nil),
		http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}

func TestStoreSnapshotIsItsTakersAloneAndEnds(t *testing.T) {
	fixture := newStoreSnapshotFixture(t, nil)
	_, name, _ := fixture.page(fixture.device, sidecar.EvsStoreSnapshotNew, "")
	// another device's read of it, and its own while this one stands
	fixture.requireEnded(fixture.other, name)
	requireRefusal(t, fixture.serve(http.MethodGet, storeSnapshotPath(sidecar.EvsStoreSnapshotNew, ""), fixture.token(fixture.other), nil),
		http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	// a device the store does not hand itself to takes none, and a name out of form is no snapshot
	requireRefusal(t, fixture.serve(http.MethodGet, storeSnapshotPath(sidecar.EvsStoreSnapshotNew, ""), fixture.token(testId("a member's")), nil),
		http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	requireRefusal(t, fixture.serve(http.MethodGet, storeSnapshotPath("7", ""), fixture.token(fixture.device), nil),
		http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/store/object/"+fixture.segmentKey(0)+"?snapshot="+sidecar.EvsStoreSnapshotNew, fixture.token(fixture.device), nil),
		http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)

	// the taker's next one ends it, as an export run again after a kill takes its own anew
	_, next, _ := fixture.page(fixture.device, sidecar.EvsStoreSnapshotNew, "")
	if next == name {
		t.Fatal("a new snapshot took the old one's name")
	}
	fixture.requireEnded(fixture.device, name)

	// it stands for as long as it is read, and ends a while after the last read
	idle := DefaultEvsSettings().StoreSnapshotIdleTimeout
	for range 3 {
		fixture.clock.Advance(idle - time.Second)
		fixture.page(fixture.device, next, "")
	}
	fixture.clock.Advance(idle)
	hold, err := awaitStoreHold(t, fixture)
	if err != nil {
		t.Fatalf("the store is held after its snapshot idled: %v", err)
	}
	hold.Release()
	fixture.requireEnded(fixture.device, next)

	// the engine's end ends it too
	fixture.page(fixture.other, sidecar.EvsStoreSnapshotNew, "")
	fixture.engine.Close()
	if hold, err = fixture.backend.HoldExport(fixture.ctx); err != nil {
		t.Fatalf("the store is held after its engine closed: %v", err)
	}
	hold.Release()
}

// The store's own hold once the idle snapshot let it go: the timer ends it on a goroutine of its own.
func awaitStoreHold(t *testing.T, fixture *storeSnapshotFixture) (*sidecar.StorageExportHold, error) {
	t.Helper()
	guard := time.After(30 * time.Second)
	for {
		hold, err := fixture.backend.HoldExport(fixture.ctx)
		if !errors.Is(err, sidecar.ErrStorageExportHeld) {
			return hold, err
		}
		select {
		case <-guard:
			t.Fatalf("the store stays held: %v", err)
		default:
			runtime.Gosched()
		}
	}
}

// §11.13.1's export of a store another device holds: the same directory the holder's own export writes, from the
// snapshot, while the store goes on.
func TestStorageExportReadsAStoreAnotherDeviceHolds(t *testing.T) {
	fixture := newStoreSnapshotFixture(t, nil)
	// a removed path's entry in the current epoch, whose state is in its metadata alone
	removedKey := IndexEntryKey(sidecar.NewId(), sidecar.NewId(), 2, sidecar.EvsTokenPath{{1}})
	cluster, err := fixture.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfNoneMatch(fixture.ctx, removedKey, []byte("removed"), &sidecar.BlobPutOptions{Metadata: EvsEntryStateValue{State: EvsEntryStateRemoved}.Metadata()}); err != nil {
		t.Fatal(err)
	}
	fixture.stood[removedKey] = "removed"
	remote, err := fixture.remote(fixture.device)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Release()
	if !remote.Time().Equal(fixture.clock.Now()) {
		t.Fatalf("the snapshot was taken at %s", remote.Time())
	}
	fixture.goOn()
	for key, want := range map[string]bool{
		fixture.segmentKey(0): true, fixture.segmentKey(1): true, fixture.segmentKey(9): false, "seg": false, "no family": false,
	} {
		object, err := remote.Stat(fixture.ctx, key)
		if err != nil || (object != nil) != want || (want && object.ByteCount != int64(len(fixture.stood[key]))) {
			t.Fatalf("stat %s: %+v, %v", key, object, err)
		}
	}
	for _, prefix := range []string{"seg/", fixture.segmentKey(0)[:len(fixture.segmentKey(0))-1], fixture.segmentKey(3)} {
		listed := 0
		for after, more := "", true; more; {
			var objects []*sidecar.StorageObject
			objects, after, more, err = remote.List(fixture.ctx, prefix, after, 2)
			if err != nil {
				t.Fatal(err)
			}
			listed += len(objects)
		}
		if want := map[bool]int{true: 1, false: 5}[prefix == fixture.segmentKey(3)]; listed != want {
			t.Fatalf("%s lists %d objects, not %d", prefix, listed, want)
		}
	}
	snapshot, err := sidecar.NewStorageExportSnapshot(fixture.ctx, fixture.world.NetworkId(), remote, nil)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	folder, err := sidecar.NewStorageDirFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	result, err := sidecar.ExportStorage(fixture.ctx, &sidecar.StorageExportArgs{
		Source: snapshot, Folder: folder,
		Sign: func(body []byte) (*bridge.Signed, error) {
			return storeSnapshotSign(fixture.world, body), nil
		},
		Settings: &sidecar.StorageExportSettings{PageCount: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := sidecar.OpenStorageExportReadOnly(folder, result.Directory, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	exported := map[string]string{}
	if err := reader.Objects(fixture.ctx, func(object *sidecar.StorageObject) error {
		if want := map[bool]string{true: "removed"}[object.Key == removedKey]; object.EntryState != want {
			t.Errorf("the export lists %s with the state %q, not %q", object.Key, object.EntryState, want)
		}
		body, err := reader.Open(fixture.ctx, object)
		if err != nil {
			return err
		}
		defer body.Close()
		content, err := io.ReadAll(body)
		exported[object.Key] = string(content)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(exported, fixture.stood) {
		t.Fatalf("the export holds %d objects of %d, or other bytes", len(exported), len(fixture.stood))
	}
}

// A device signs no export of a store whose log is not the one it follows: a holder's store put back to an earlier day
// ends before what the device verified, and one with another history holds another chain there.
func TestStorageExportRefusesAHoldersOtherLog(t *testing.T) {
	fixture := newStoreSnapshotFixture(t, nil)
	take := func(follows *bridge.AuthPin) (*sidecar.StorageExportSnapshot, error) {
		return sidecar.NewStorageExportRemoteSnapshot(fixture.ctx, fixture.world.NetworkId(), follows, fixture.remoteArgs(fixture.device))
	}
	remote, err := fixture.remote(fixture.device)
	if err != nil {
		t.Fatal(err)
	}
	stands, err := sidecar.NewStorageExportSnapshot(fixture.ctx, fixture.world.NetworkId(), remote, nil)
	if err != nil {
		t.Fatal(err)
	}
	tip := stands.Tip()
	if snapshot, err := take(tip); err != nil || snapshot.Tip().GetVersion() != tip.GetVersion() {
		t.Fatalf("the store this device follows: %+v, %v", snapshot, err)
	}
	for name, follows := range map[string]*bridge.AuthPin{
		"a store behind this device": {Version: tip.GetVersion() + 1, Chain: bytes.Repeat([]byte{1}, sha256.Size)},
		"another history":            {Version: tip.GetVersion(), Chain: bytes.Repeat([]byte{1}, sha256.Size)},
		"a device that follows none": nil,
	} {
		if snapshot, err := take(follows); !errors.Is(err, sidecar.ErrStorageExportInvalid) || snapshot != nil {
			t.Errorf("%s: %+v, %v", name, snapshot, err)
		}
	}
}

// What the holder refuses reaches the person as the export's own refusals.
func TestStorageExportOfAnotherDevicesStoreIsRefused(t *testing.T) {
	settings := sidecar.DefaultStorageBackendSettings()
	settings.ExportHoldMaxCount = 1
	fixture := newStoreSnapshotFixture(t, settings)
	if _, err := fixture.remote(testId("a member's")); !errors.Is(err, sidecar.ErrStorageExportOwner) {
		t.Fatalf("a member's export: %v", err)
	}
	if refusal := sidecar.StorageActRefusal(fmt.Errorf("export: %w", sidecar.ErrStorageExportOwner)); refusal == nil || refusal.Code != sidecar.StorageRefusalNotDriver {
		t.Fatalf("a member's refusal: %+v", refusal)
	}
	remote, err := fixture.remote(fixture.device)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.remote(fixture.other); !errors.Is(err, sidecar.ErrStorageExportHeld) {
		t.Fatalf("a second device's export: %v", err)
	}
	// the store's writes outrun the hold
	object, err := remote.Stat(fixture.ctx, fixture.segmentKey(3))
	if err != nil || object == nil {
		t.Fatalf("stat: %+v, %v", object, err)
	}
	for i := range 4 {
		fixture.put(fixture.segmentKey(i), []byte("another segment"))
	}
	if _, err := remote.Open(fixture.ctx, object); !errors.Is(err, sidecar.ErrStorageExportHoldLost) {
		t.Fatalf("an object of a lost snapshot: %v", err)
	}
	// it went with the read, so the next export takes one
	if _, err := fixture.remote(fixture.other); err != nil {
		t.Fatalf("an export after a lost snapshot: %v", err)
	}
	// a hosted store, which sends tokens, hands itself to nobody
	if _, err := sidecar.NewStorageExportRemote(fixture.ctx, &sidecar.StorageExportRemoteArgs{}); !errors.Is(err, sidecar.ErrStorageExportIncomplete) {
		t.Fatalf("a hosted store's export: %v", err)
	}
	// a holder that keeps no snapshot
	fixture.engine.deps.StoreHold = nil
	if _, err := fixture.remote(fixture.device); !errors.Is(err, sidecar.ErrStorageExportIncomplete) {
		t.Fatalf("an export from a holder with no snapshot: %v", err)
	}
}

// An object whose bytes are not the ones the list named ends in damage, never in a whole read.
func TestStorageExportHoldsAnotherDevicesObjectToItsHash(t *testing.T) {
	fixture := newStoreSnapshotFixture(t, nil)
	remote, err := fixture.remote(fixture.device)
	if err != nil {
		t.Fatal(err)
	}
	object, err := remote.Stat(fixture.ctx, fixture.segmentKey(0))
	if err != nil || object == nil {
		t.Fatalf("stat: %+v, %v", object, err)
	}
	other := *object
	other.Sha256 = bytes.Repeat([]byte{1}, sha256.Size)
	shorter := *object
	shorter.ByteCount -= 1
	for _, wrong := range []*sidecar.StorageObject{&other, &shorter} {
		body, err := remote.Open(fixture.ctx, wrong)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(body); !errors.Is(err, sidecar.ErrStorageDamaged) {
			t.Fatalf("other bytes: %v", err)
		}
		body.Close()
	}
}

// The replay fixture's owner signs the manifest.
func storeSnapshotSign(world *sidecartest.ConfigLogSuiteWorld, body []byte) *bridge.Signed {
	seed := sha256.Sum256([]byte("sidecartest authorization-log replay fixture"))
	key, err := bridge.SigningKeyFromSeed(seed[:])
	if err != nil {
		panic(err)
	}
	return &bridge.Signed{
		Body: body, SignerId: world.OwnerSidecarId().Bytes(), Type: uint32(bridge.SignedType_SIGNED_EVS_STORE_MANIFEST),
		Signature: key.Sign(sidecar.StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body),
	}
}

// Changes one byte of the i-th segment's file: the last one of its header, or of its bytes.
func (self *storeSnapshotFixture) damage(t *testing.T, i int, inHeader bool) {
	t.Helper()
	body, damaged := bytes.Repeat([]byte{byte(i + 1)}, 3000*(i+1)), 0
	if err := filepath.WalkDir(self.directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil || !bytes.HasSuffix(content, body) {
			return err
		}
		damaged += 1
		at := len(content) - 1
		if inHeader {
			at = len(content) - len(body) - 1
		}
		content[at] ^= 0xff
		return os.WriteFile(path, content, 0o600)
	}); err != nil || damaged != 1 {
		t.Fatalf("%d files damaged: %v", damaged, err)
	}
}

// What the holder's disk doesn't give is left out of another device's export by name, header or bytes, and the holder says so
// itself: a body that broke off on its way isn't one.
func TestStorageExportLeavesOutWhatTheHoldersDiskDoesNotGive(t *testing.T) {
	fixture := newStoreSnapshotFixture(t, nil)
	fixture.damage(t, 1, true)
	fixture.damage(t, 2, false)
	remote, err := fixture.remote(fixture.device)
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Release()
	checker := remote.(interface {
		Reads(ctx context.Context, key string) (bool, error)
	})
	for i, want := range []bool{true, false, false, true} {
		if reads, err := checker.Reads(fixture.ctx, fixture.segmentKey(i)); err != nil || reads != want {
			t.Fatalf("segment %d reads there: %t %v", i, reads, err)
		}
	}
	if _, _, _, err := remote.List(fixture.ctx, "seg/", "", 10); !errors.Is(err, sidecar.ErrStorageDamaged) {
		t.Fatalf("a list that nobody asked to go on: %v", err)
	}
	snapshot, err := sidecar.NewStorageExportSnapshot(fixture.ctx, fixture.world.NetworkId(), remote, nil)
	if err != nil {
		t.Fatal(err)
	}
	folder, err := sidecar.NewStorageDirFolder(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	result, err := sidecar.ExportStorage(fixture.ctx, &sidecar.StorageExportArgs{
		Source: snapshot, Folder: folder,
		Sign: func(body []byte) (*bridge.Signed, error) {
			return storeSnapshotSign(fixture.world, body), nil
		},
		Settings: &sidecar.StorageExportSettings{PageCount: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if manifest := result.Manifest; manifest.GetObjectCount() != uint64(len(fixture.stood)-2) || manifest.GetLeftOutCount() != 2 ||
		!slices.Equal(manifest.GetLeftOutKeys(), []string{fixture.segmentKey(1), fixture.segmentKey(2)}) {
		t.Fatalf("%d objects, left out %q", manifest.GetObjectCount(), manifest.GetLeftOutKeys())
	}
}
