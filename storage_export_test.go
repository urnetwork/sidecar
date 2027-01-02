//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// `ur storage export` (storage_export.go, storage_backend.go's hold): the hold keeps one snapshot while the store's
// writes and deletions go on, an export writes the store's objects at their keys with the list and the manifest its
// device signs, and a killed export run again writes what it lacks and leaves no stale object. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func newStorageExportTestBackend(t *testing.T, clock sidecar.Clock, settings *sidecar.StorageBackendSettings) *sidecar.StorageBackend {
	t.Helper()
	return newStorageExportTestBackendAt(t, t.TempDir(), clock, settings)
}

func newStorageExportTestBackendAt(t *testing.T, directory string, clock sidecar.Clock, settings *sidecar.StorageBackendSettings) *sidecar.StorageBackend {
	t.Helper()
	storageFs, err := sidecar.NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := sidecar.OpenStorageBackend(storageFs, "store", clock, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })
	return backend
}

// Puts body at key, in place of what stands there.
func storageExportTestPut(t *testing.T, backend *sidecar.StorageBackend, key string, body []byte) {
	t.Helper()
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	info, err := cluster.Head(ctx, key)
	switch {
	case errors.Is(err, sidecar.ErrBlobNotFound):
		_, err = cluster.PutIfNoneMatch(ctx, key, body, nil)
	case err == nil:
		_, err = cluster.PutIfMatch(ctx, key, info.Etag, body, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func storageExportTestDelete(t *testing.T, backend *sidecar.StorageBackend, key string) {
	t.Helper()
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	if err := cluster.Delete(context.Background(), key); err != nil {
		t.Fatal(err)
	}
}

// Every object of a set with its bytes, read through its pages of two.
func storageExportTestObjects(t *testing.T, objects sidecar.StorageExportObjects) map[string]string {
	t.Helper()
	ctx := context.Background()
	read := map[string]string{}
	for after, more := "", true; more; {
		var page []*sidecar.StorageObject
		var err error
		page, after, more, err = objects.List(ctx, "", after, 2)
		if err != nil {
			t.Fatal(err)
		}
		if 2 < len(page) {
			t.Fatalf("a page of at most 2 objects holds %d", len(page))
		}
		for _, object := range page {
			body, err := objects.Open(ctx, object)
			if err != nil {
				t.Fatal(err)
			}
			content, err := io.ReadAll(body)
			body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if _, twice := read[object.Key]; twice || sha256.Sum256(content) != [32]byte(object.Sha256) || int64(len(content)) != object.ByteCount {
				t.Fatalf("%s listed twice or not as its bytes", object.Key)
			}
			read[object.Key] = string(content)
		}
	}
	return read
}

func TestStorageExportHoldKeepsTheSnapshot(t *testing.T) {
	ctx := context.Background()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend := newStorageExportTestBackend(t, clock, nil)
	stood := map[string]string{"a/1": "one", "a/2": "two", "b/x/3": "three", "c/4": "four", "c/5": "five"}
	for key, body := range stood {
		storageExportTestPut(t, backend, key, []byte(body))
	}
	hold, err := backend.HoldExport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.HoldExport(context.Background()); !errors.Is(err, sidecar.ErrStorageExportHeld) {
		t.Fatalf("a second hold: %v", err)
	}
	// the clock stands still, so a stamp tells none of these from the snapshot
	storageExportTestPut(t, backend, "a/2", []byte("two again"))
	storageExportTestDelete(t, backend, "b/x/3")
	storageExportTestPut(t, backend, "a/0", []byte("new before"))
	storageExportTestPut(t, backend, "d/9", []byte("new after"))
	storageExportTestPut(t, backend, "d/9", []byte("new after, again"))
	// one deleted and made again, one made and deleted, then the clock moves
	storageExportTestDelete(t, backend, "c/4")
	storageExportTestPut(t, backend, "c/4", []byte("four again"))
	storageExportTestPut(t, backend, "c/6", []byte("six"))
	storageExportTestDelete(t, backend, "c/6")
	clock.Advance(time.Second)
	storageExportTestPut(t, backend, "a/1", []byte("one again"))
	storageExportTestPut(t, backend, "e/7", []byte("seven"))
	storageExportTestDelete(t, backend, "c/5")

	if got := storageExportTestObjects(t, hold); !mapsEqual(got, stood) {
		t.Fatalf("the snapshot reads %v", got)
	}
	for key, want := range map[string]bool{"a/1": true, "b/x/3": true, "c/5": true, "a/0": false, "d/9": false, "e/7": false, "c/6": false, "no family": false} {
		object, err := hold.Stat(ctx, key)
		if err != nil || (object != nil) != want {
			t.Fatalf("stat %s: %v, %v", key, object, err)
		}
	}
	// the store went on
	cluster, _ := backend.BlobStore().FirstCluster()
	live, _, err := cluster.List(ctx, "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	liveKeys := []string{}
	for _, info := range live {
		liveKeys = append(liveKeys, info.Key)
	}
	if want := []string{"a/0", "a/1", "a/2", "c/4", "d/9", "e/7"}; !slices.Equal(liveKeys, want) {
		t.Fatalf("the store holds %v", liveKeys)
	}
	if _, err := cluster.Head(ctx, "b/x/3"); !errors.Is(err, sidecar.ErrBlobNotFound) {
		t.Fatalf("a deleted object: %v", err)
	}
	hold.Release()
	hold.Release()
	if _, _, _, err := hold.List(ctx, "", "", 2); !errors.Is(err, sidecar.ErrStorageExportHoldLost) {
		t.Fatalf("a list after the release: %v", err)
	}
	if _, err := hold.Stat(ctx, "a/1"); !errors.Is(err, sidecar.ErrStorageExportHoldLost) {
		t.Fatalf("a stat after the release: %v", err)
	}
	// nothing aside is left, and the next hold's snapshot is the store as it stands
	next, err := backend.HoldExport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer next.Release()
	want := map[string]string{"a/0": "new before", "a/1": "one again", "a/2": "two again", "c/4": "four again", "d/9": "new after, again", "e/7": "seven"}
	if got := storageExportTestObjects(t, next); !mapsEqual(got, want) {
		t.Fatalf("the next snapshot reads %v", got)
	}
}

func mapsEqual(a map[string]string, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if other, ok := b[key]; !ok || other != value {
			return false
		}
	}
	return true
}

// Past its bound a hold is lost, and no write waits or fails for it.
func TestStorageExportHoldExcludesPrivateMigrationObjects(t *testing.T) {
	ctx := t.Context()
	settings := sidecar.DefaultStorageBackendSettings()
	settings.ExportHoldMaxCount = 1
	backend := newStorageExportTestBackend(t, sidecartest.NewFakeClock(sidecartest.DefaultClockStart()), settings)
	private := []string{sidecar.EvsMigrationPathMapKeyPrefix + "arrival/part", sidecar.EvsMovedRefreshKeyPrefix + "arrival/witness"}
	for _, key := range private {
		storageExportTestPut(t, backend, key, []byte("uncommitted"))
	}
	visible := []string{"pmap/repo/path", "reseed/repo/committed"}
	for _, key := range visible {
		storageExportTestPut(t, backend, key, []byte("exportable"))
	}
	hold, err := backend.HoldExport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Release()
	for _, key := range private {
		storageExportTestPut(t, backend, key, []byte("retry"))
		if object, err := hold.Stat(ctx, key); err != nil || object != nil {
			t.Fatalf("stat on private object: %v %v", object, err)
		}
		if body, err := hold.Open(ctx, &sidecar.StorageObject{Key: key}); !errors.Is(err, sidecar.ErrBlobNotFound) {
			if body != nil {
				body.Close()
			}
			t.Fatalf("open on private object: %v", err)
		}
	}
	after := ""
	for i, key := range visible {
		objects, next, more, err := hold.List(ctx, "", after, 1)
		if err != nil || len(objects) != 1 || objects[0].Key != key || next != key || more != (i+1 < len(visible)) {
			t.Fatalf("public page %d: %v %q %t %v", i, objects, next, more, err)
		}
		after = next
	}
}

func TestStorageExportHoldBound(t *testing.T) {
	ctx := context.Background()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := sidecar.DefaultStorageBackendSettings()
	settings.ExportHoldMaxCount = 2
	backend := newStorageExportTestBackend(t, clock, settings)
	for _, key := range []string{"a/1", "a/2", "a/3"} {
		storageExportTestPut(t, backend, key, []byte(key))
	}
	hold, err := backend.HoldExport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	storageExportTestPut(t, backend, "a/1", []byte("again"))
	storageExportTestDelete(t, backend, "a/2")
	if _, _, _, err := hold.List(ctx, "", "", 10); err != nil {
		t.Fatalf("a hold within its bound: %v", err)
	}
	storageExportTestPut(t, backend, "a/3", []byte("again"))
	storageExportTestPut(t, backend, "a/4", []byte("new"))
	if _, _, _, err := hold.List(ctx, "", "", 10); !errors.Is(err, sidecar.ErrStorageExportHoldLost) {
		t.Fatalf("a hold past its bound: %v", err)
	}
	if _, err := backend.HoldExport(context.Background()); !errors.Is(err, sidecar.ErrStorageExportHeld) {
		t.Fatalf("a hold beside a lost one: %v", err)
	}
	hold.Release()
	settings = sidecar.DefaultStorageBackendSettings()
	settings.ExportHoldMaxCount = 0
	if _, err := newStorageExportTestBackend(t, clock, settings).HoldExport(context.Background()); !errors.Is(err, sidecar.ErrStorageExportHeld) {
		t.Fatalf("a hold with no room: %v", err)
	}
}

// An object an earlier process stamped later than this one's clock reads, as after a clock set back between them,
// stood when the hold began, so it is in the snapshot; and what lands under the hold is not, whatever its stamp.
func TestStorageExportHoldKeepsWhatAnEarlierProcessStampedLater(t *testing.T) {
	ctx := context.Background()
	storageFs, err := sidecar.NewStorageOsFs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := sidecartest.DefaultClockStart()
	earlier, err := sidecar.OpenStorageBackend(storageFs, "store", sidecartest.NewFakeClock(start.Add(time.Hour)), nil)
	if err != nil {
		t.Fatal(err)
	}
	stood := map[string]string{"a/1": "one", "a/2": "two", "b/3": "three"}
	for key, body := range stood {
		storageExportTestPut(t, earlier, key, []byte(body))
	}
	if err := earlier.Close(); err != nil {
		t.Fatal(err)
	}
	// the next process, its clock an hour behind the stamps the store holds
	clock := sidecartest.NewFakeClock(start)
	backend, err := sidecar.OpenStorageBackend(storageFs, "store", clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })
	hold, err := backend.HoldExport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Release()
	if hold.Since().Before(start.Add(time.Hour)) || !hold.Time().Equal(start) {
		t.Fatalf("the hold tells its snapshot by %s, taken at %s", hold.Since(), hold.Time())
	}
	storageExportTestPut(t, backend, "a/2", []byte("two again"))
	storageExportTestPut(t, backend, "a/9", []byte("new"))
	storageExportTestDelete(t, backend, "b/3")
	clock.Advance(2 * time.Hour)
	storageExportTestPut(t, backend, "c/4", []byte("newer"))
	if got := storageExportTestObjects(t, hold); !mapsEqual(got, stood) {
		t.Fatalf("the snapshot reads %v", got)
	}
}

// A local store with its network's log at base 1 and one repo: a repo/, its ref's head/ and its sealed objects.
type storageExportTestStore struct {
	clock     *sidecartest.FakeClock
	backend   *sidecar.StorageBackend
	directory string
	world     *sidecartest.ConfigLogSuiteWorld
	networkId sidecar.Id
	tip       *bridge.AuthPin
	repoId    sidecar.Id
	refId     sidecar.Id
	// the device its next export is made on, none for the zero id
	exporterId sidecar.Id
}

func newStorageExportTestStore(t *testing.T) *storageExportTestStore {
	t.Helper()
	ctx := context.Background()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	fixtureCluster, err := sidecartest.NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	store := &storageExportTestStore{clock: clock, world: sidecartest.NewConfigLogReplayWorld(ctx, fixtureCluster)}
	store.networkId = store.world.NetworkId()
	store.directory = t.TempDir()
	store.backend = newStorageExportTestBackendAt(t, store.directory, clock, nil)
	cluster, err := store.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	header, rows, genesis, pushes := store.world.BaseOne()
	sequencer := sidecar.NewConfigSequencer(cluster, &sidecar.ConfigSequencerSettings{Clock: clock}, nil)
	store.tip, err = sequencer.AppendBase(ctx, store.networkId, &sidecar.ConfigLogBase{SignedHeader: header, Rows: rows, Genesis: genesis, ConfigPushes: pushes})
	if err != nil {
		t.Fatal(err)
	}
	store.repoId, store.refId = sidecar.NewId(), sidecar.NewId()
	repoObject, err := sidecar.MarshalEvsRepoObject(&protocol.EvsRepoObject{
		RepoId: store.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, State: protocol.EvsRepoState_EVS_REPO_ACTIVE,
		Format: sidecar.EvsRepoFormat2, NetworkId: store.networkId.Bytes(),
	})
	if err != nil {
		t.Fatal(err)
	}
	storageExportTestPut(t, store.backend, sidecar.EvsRepoObjectKey(store.repoId), repoObject)
	store.putHead(t, 3)
	for i := range 5 {
		storageExportTestPut(t, store.backend, store.objectKey(i), bytes.Repeat([]byte{byte(i + 1)}, 3000*(i+1)))
	}
	return store
}

func (self *storageExportTestStore) headKey() string {
	return "head/" + sidecar.EvsKeyId(self.repoId) + "/" + sidecar.EvsKeyId(self.refId)
}

func (self *storageExportTestStore) objectKey(i int) string {
	return fmt.Sprintf("seg/%s/%020d", sidecar.EvsKeyId(self.repoId), i)
}

func (self *storageExportTestStore) putHead(t *testing.T, version uint64) {
	t.Helper()
	head, err := proto.Marshal(&protocol.EvsHead{Version: version, Chain: bytes.Repeat([]byte{byte(version)}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	storageExportTestPut(t, self.backend, self.headKey(), head)
}

// The manifest's signer: the network's first device, whose key the log's Genesis names.
func (self *storageExportTestStore) sign(body []byte) (*bridge.Signed, error) {
	return storageExportTestSign(storageExportTestOwnerKey(), self.world.OwnerSidecarId(), body), nil
}

// The replay fixture's owner key (sidecartest.NewConfigLogReplayWorld).
func storageExportTestOwnerKey() *bridge.SigningSeamKey {
	seed := sha256.Sum256([]byte("sidecartest authorization-log replay fixture"))
	key, err := bridge.SigningKeyFromSeed(seed[:])
	if err != nil {
		panic(err)
	}
	return key
}

func storageExportTestSign(key *bridge.SigningSeamKey, signerId sidecar.Id, body []byte) *bridge.Signed {
	return &bridge.Signed{
		Body: body, SignerId: signerId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_EVS_STORE_MANIFEST),
		Signature: key.Sign(sidecar.StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body),
	}
}

// One export of the store into the directory at root; stopAfter kills it once it has listed that many objects.
func (self *storageExportTestStore) export(t *testing.T, root string, stopAfter int64) (*sidecar.StorageExportResult, error) {
	t.Helper()
	hold, err := self.backend.HoldExport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Release()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	snapshot, err := sidecar.NewStorageExportSnapshot(ctx, self.networkId, hold, nil)
	if err != nil {
		// a log that doesn't read ends the export here
		return nil, err
	}
	folder, err := sidecar.NewStorageDirFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	return sidecar.ExportStorage(ctx, &sidecar.StorageExportArgs{
		Source: snapshot, Folder: folder, Sign: self.sign, ExporterId: self.exporterId,
		Progress: func(progress sidecar.StorageExportProgress) {
			if 0 < stopAfter && stopAfter <= progress.ObjectCount {
				cancel()
			}
		},
		Settings: &sidecar.StorageExportSettings{PageCount: 3, CopyByteCount: 1024, StaleCount: 1},
	})
}

// Every file under root, by its name relative to root, with its bytes.
func storageExportTestTree(t *testing.T, root string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		relative, _ := filepath.Rel(root, path)
		tree[filepath.ToSlash(relative)] = string(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// Holds the directory to its list: every line's object is a file with its bytes, and no other file is there.
func storageExportTestWhole(t *testing.T, root string, directory string, want map[string]string) {
	t.Helper()
	tree := storageExportTestTree(t, root)
	lines := strings.SplitAfter(tree[directory+"/objects"], "\n")
	lines = lines[:len(lines)-1]
	listed := map[string]string{}
	last := ""
	for _, line := range lines {
		object, err := sidecar.ParseStorageExportListLine(strings.TrimSuffix(line, "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if object.Key <= last {
			t.Fatalf("the list is out of order at %s", object.Key)
		}
		last = object.Key
		// these keys spell themselves
		content, ok := tree[directory+"/"+object.Key]
		if !ok || sha256.Sum256([]byte(content)) != [32]byte(object.Sha256) || int64(len(content)) != object.ByteCount {
			t.Fatalf("%s is not in the folder as its line says", object.Key)
		}
		listed[object.Key] = content
	}
	for key, body := range want {
		if listed[key] != body {
			t.Fatalf("the export's %s is not the snapshot's", key)
		}
		delete(listed, key)
	}
	for key := range listed {
		if !strings.HasPrefix(key, "proj") {
			t.Fatalf("the export lists %s, which the snapshot lacks", key)
		}
	}
	names := []string{}
	for name := range tree {
		if strings.HasPrefix(name, directory+"/") {
			names = append(names, name)
		}
	}
	if count := len(names); count != len(lines)+2 {
		slices.Sort(names)
		t.Fatalf("the folder holds %d files for %d objects, a list and a manifest: %v", count, len(lines), names)
	}
}

// Holds the directory so, and root to it alone: no file stands beside it.
func storageExportTestAlone(t *testing.T, root string, directory string, want map[string]string) {
	t.Helper()
	storageExportTestWhole(t, root, directory, want)
	for name := range storageExportTestTree(t, root) {
		if !strings.HasPrefix(name, directory+"/") {
			t.Fatalf("%s is beside the export's %s", name, directory)
		}
	}
}

func TestStorageExportWritesObjectsAndASignedManifest(t *testing.T) {
	store := newStorageExportTestStore(t)
	want := storageExportTestLive(t, store.backend)
	root := t.TempDir()
	result, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if networkId, exportId, ok := sidecar.ParseStorageExportDirectoryName(result.Directory); !ok || networkId != store.networkId || exportId != result.ExportId {
		t.Fatalf("the directory is %s", result.Directory)
	}
	if result.KeptByteCount != 0 || result.WrittenByteCount == 0 {
		t.Fatalf("a first export kept %d and wrote %d bytes", result.KeptByteCount, result.WrittenByteCount)
	}
	storageExportTestAlone(t, root, result.Directory, want)
	// the manifest: signed by the device, naming the snapshot's log and the repo's head
	tree := storageExportTestTree(t, root)
	signed, manifest, err := sidecar.ParseStorageExportManifest([]byte(tree[result.Directory+"/manifest"]))
	if err != nil {
		t.Fatal(err)
	}
	if err := sidecar.VerifyStorageExportManifest(signed, store.world.OwnerIdentityPublicKey()); err != nil {
		t.Fatal(err)
	}
	genesis := sha256.Sum256(store.world.SignedGenesis())
	if !proto.Equal(manifest, result.Manifest) || !proto.Equal(manifest.GetTip(), store.tip) || !bytes.Equal(manifest.GetGenesisSha256(), genesis[:]) ||
		manifest.GetTimeMs() != store.clock.Now().UnixMilli() || manifest.GetFormat() != 1 {
		t.Fatalf("the manifest is %v", manifest)
	}
	objectsSha256 := sha256.Sum256([]byte(tree[result.Directory+"/objects"]))
	if !bytes.Equal(manifest.GetObjectsSha256(), objectsSha256[:]) || manifest.GetObjectCount() != uint64(strings.Count(tree[result.Directory+"/objects"], "\n")) {
		t.Fatal("the manifest does not name the list as written")
	}
	wantRepos := []*protocol.EvsStoreManifestRepo{{RepoId: store.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Refs: []*protocol.EvsStoreManifestRef{
		{RefId: store.refId.Bytes(), Version: 3, Chain: bytes.Repeat([]byte{3}, 32)},
	}}}
	if len(manifest.GetRepos()) != 1 || !proto.Equal(manifest.GetRepos()[0], wantRepos[0]) {
		t.Fatalf("the manifest's repos are %v", manifest.GetRepos())
	}
	// a finished export is never resumed: the next one is its own directory
	again, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if again.Directory == result.Directory || again.KeptByteCount != 0 {
		t.Fatalf("a second export wrote into %s, keeping %d bytes", again.Directory, again.KeptByteCount)
	}
}

// The store's objects with their bytes, as they stand.
func storageExportTestLive(t *testing.T, backend *sidecar.StorageBackend) map[string]string {
	t.Helper()
	hold, err := backend.HoldExport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Release()
	return storageExportTestObjects(t, hold)
}

// Two of a person's devices may export to one disk, at the same time too, and neither can tell whether the other's is
// running still: each goes on with its own unfinished export alone, and changes nothing of the other's.
func TestStorageExportLeavesAnotherDevicesUnfinishedOneAlone(t *testing.T) {
	store := newStorageExportTestStore(t)
	root := t.TempDir()
	laptopId, phoneId := sidecar.NewId(), sidecar.NewId()
	stopAfter := int64(len(storageExportTestLive(t, store.backend)) - 2)
	store.exporterId = laptopId
	if _, err := store.export(t, root, stopAfter); !errors.Is(err, context.Canceled) {
		t.Fatalf("the laptop's export: %v", err)
	}
	begun := storageExportTestTree(t, root)
	// what the laptop wrote has gone from the store the phone exports
	storageExportTestDelete(t, store.backend, store.objectKey(0))
	want := storageExportTestLive(t, store.backend)
	store.exporterId = phoneId
	phone, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	storageExportTestWhole(t, root, phone.Directory, want)
	after := storageExportTestTree(t, root)
	for name, content := range begun {
		if after[name] != content {
			t.Fatalf("the phone's export changed or removed %s of the laptop's", name)
		}
	}
	store.exporterId = laptopId
	laptop, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if laptop.Directory == phone.Directory || laptop.KeptByteCount == 0 {
		t.Fatalf("the laptop went on in %s, keeping %d bytes, beside the phone's %s", laptop.Directory, laptop.KeptByteCount, phone.Directory)
	}
	storageExportTestWhole(t, root, laptop.Directory, want)
	storageExportTestWhole(t, root, phone.Directory, want)
	for name := range storageExportTestTree(t, root) {
		if strings.HasSuffix(name, ".resume") {
			t.Fatalf("%s is left after both exports", name)
		}
	}
}

func TestStorageExportResumesWithNoStaleObject(t *testing.T) {
	store := newStorageExportTestStore(t)
	root := t.TempDir()
	private := []string{sidecar.EvsMigrationPathMapKeyPrefix + "arrival/part", sidecar.EvsMovedRefreshKeyPrefix + "arrival/witness"}
	for _, key := range private {
		storageExportTestPut(t, store.backend, key, []byte("private holder state"))
	}
	// killed two objects short of the end: the keys run head/, proj/, repo/, seg/, so segments are written by then
	stopAfter := int64(len(storageExportTestLive(t, store.backend)) - 2)
	if _, err := store.export(t, root, stopAfter); !errors.Is(err, context.Canceled) {
		t.Fatalf("the killed export: %v", err)
	}
	killed := storageExportTestTree(t, root)
	resume := "ur-store-" + store.networkId.String() + ".resume"
	directory := "ur-store-" + store.networkId.String() + "-" + strings.TrimSuffix(killed[resume], "\n")
	if _, ok := killed[directory+"/manifest"]; ok || len(killed) < 4 {
		t.Fatalf("the killed export left %d files", len(killed))
	}
	for _, key := range private {
		if _, ok := killed[directory+"/"+key]; ok {
			t.Fatalf("the partial export wrote %s", key)
		}
		name := filepath.Join(root, directory, key)
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("a stale private file"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// since the kill the store moved: an object the killed run wrote is gone, the head is another, and one is new
	gone := ""
	for i := range 5 {
		if _, ok := killed[directory+"/"+store.objectKey(i)]; ok {
			gone = store.objectKey(i)
			break
		}
	}
	if _, wroteHead := killed[directory+"/"+store.headKey()]; gone == "" || !wroteHead {
		t.Fatalf("the killed export wrote no segment or no head: %d files", len(killed))
	}
	store.putHead(t, 4)
	storageExportTestDelete(t, store.backend, gone)
	storageExportTestPut(t, store.backend, store.objectKey(9), []byte("new since the kill"))
	// and a write the kill cut short
	if err := os.WriteFile(filepath.Join(root, directory, "seg", ".part-0011223344556677"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := storageExportTestLive(t, store.backend)
	result, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if result.Directory != directory || result.KeptByteCount == 0 || result.WrittenByteCount == 0 {
		t.Fatalf("the rerun wrote %d bytes into %s, keeping %d, after a kill in %s", result.WrittenByteCount, result.Directory, result.KeptByteCount, directory)
	}
	if _, ok := want[gone]; ok {
		t.Fatal("the deleted object is still in the store")
	}
	storageExportTestAlone(t, root, directory, want)
	if _, err := os.Stat(filepath.Join(root, resume)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the resume file after the export: %v", err)
	}
	if len(result.Manifest.GetRepos()) != 1 || result.Manifest.GetRepos()[0].GetRefs()[0].GetVersion() != 4 {
		t.Fatalf("the rerun's manifest names %v", result.Manifest.GetRepos())
	}
	offer, err := storageImportTestCheck(t, root, &sidecar.StorageExportCheck{NetworkId: store.networkId})
	if err != nil {
		t.Fatal(err)
	}
	destination := newStorageExportTestBackend(t, store.clock, nil)
	if written, err := offer.RestoreInto(t.Context(), destination); err != nil || written != int64(len(want)) {
		t.Fatalf("the resumed archive restored %d of %d objects: %v", written, len(want), err)
	}
	cluster, err := destination.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range private {
		if _, err := cluster.Head(t.Context(), key); !errors.Is(err, sidecar.ErrBlobNotFound) {
			t.Fatalf("the portable restore contains %s: %v", key, err)
		}
	}
}

// A person takes the directory a killed export left for a folder to export into. The next export of the folder would go on
// in that directory and remove all that its store does not hold: it begins anew beside it, and the one inside stays whole.
func TestStorageExportRemovesNoExportInsideItsUnfinishedOne(t *testing.T) {
	store := newStorageExportTestStore(t)
	root := t.TempDir()
	want := storageExportTestLive(t, store.backend)
	if _, err := store.export(t, root, int64(len(want)-2)); !errors.Is(err, context.Canceled) {
		t.Fatalf("the killed export: %v", err)
	}
	resume := "ur-store-" + store.networkId.String() + ".resume"
	unfinished := "ur-store-" + store.networkId.String() + "-" + strings.TrimSuffix(storageExportTestTree(t, root)[resume], "\n")
	inside, err := store.export(t, filepath.Join(root, unfinished), 0)
	if err != nil {
		t.Fatal(err)
	}
	beside, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if beside.Directory == unfinished {
		t.Fatalf("the next export went on in %s, where another stands", unfinished)
	}
	storageExportTestWhole(t, filepath.Join(root, unfinished), inside.Directory, want)
	storageExportTestWhole(t, root, beside.Directory, want)
	if _, err := os.Stat(filepath.Join(root, resume)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the resume file after the export: %v", err)
	}
}

// A log that does not replay to the tip its objects list, as one caught half written, has no export: an import would
// refuse it.
func TestStorageExportRefusesALogThatDoesNotReplay(t *testing.T) {
	ctx := context.Background()
	for name, entry := range map[string]func(tip []byte) []byte{
		"an entry that is no entry":        func(tip []byte) []byte { return []byte("not an entry") },
		"an entry that chains to no entry": func(tip []byte) []byte { return tip },
	} {
		store := newStorageExportTestStore(t)
		cluster, err := store.backend.BlobStore().FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		object, err := cluster.Get(ctx, sidecar.ConfigEntryKey(store.networkId, store.tip.GetVersion()))
		if err != nil {
			t.Fatal(err)
		}
		tip, err := io.ReadAll(object.Body)
		object.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		// past the tip, leaving a position out
		storageExportTestPut(t, store.backend, sidecar.ConfigEntryKey(store.networkId, store.tip.GetVersion()+2), entry(tip))
		hold, err := store.backend.HoldExport(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, err = sidecar.NewStorageExportSnapshot(ctx, store.networkId, hold, nil)
		hold.Release()
		if !errors.Is(err, sidecar.ErrStorageExportInvalid) {
			t.Fatalf("a snapshot of a log with %s: %v", name, err)
		}
	}
}

// A store with no log has no export, and a Sidecar with no identity to sign one fails closed; so does one that holds no
// store (TestStorageExportOfNoHeldStore).
func TestStorageExportFailsClosed(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	backend := newStorageExportTestBackend(t, clock, nil)
	storageExportTestPut(t, backend, "a/1", []byte("one"))
	hold, err := backend.HoldExport(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Release()
	if _, err := sidecar.NewStorageExportSnapshot(context.Background(), sidecar.NewId(), hold, nil); !errors.Is(err, sidecar.ErrStorageExportInvalid) {
		t.Fatalf("a snapshot of a store with no log: %v", err)
	}
	folder, _ := sidecar.NewStorageDirFolder(t.TempDir())
	// one that is enrolled and holds none asks its holder (TestRemoteExportIsAnOwnersAct)
	if _, err := (&sidecar.Sidecar{}).StorageExport(context.Background(), folder, nil); !errors.Is(err, sidecar.ErrSidecarNoIdentity) {
		t.Fatalf("an export by a device that is in no network: %v", err)
	}
}

// A directory as a folder: made at its first file, a file there whole or not at all, a name that would leave it refused,
// and a removal that takes the directories it empties.
func TestStorageExportFolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out")
	folder, err := sidecar.NewStorageDirFolder(path)
	if err != nil {
		t.Fatal(err)
	}
	listed := func() map[string]int64 {
		t.Helper()
		files := map[string]int64{}
		if err := folder.ListFiles("", func(name string, byteCount int64) error {
			files[name] = byteCount
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return files
	}
	read := func(name string) string {
		t.Helper()
		file, byteCount, err := folder.OpenFile(name)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		content, err := io.ReadAll(file)
		if err != nil || int64(len(content)) != byteCount {
			t.Fatalf("%s reads %d bytes of %d: %v", name, len(content), byteCount, err)
		}
		return string(content)
	}
	if files := listed(); len(files) != 0 {
		t.Fatalf("a folder not yet made lists %v", files)
	}
	if _, _, err := folder.OpenFile("a/b/c"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a file of a folder not yet made: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("reading the folder made it")
	}
	write := func(name string, content string, commit bool) {
		t.Helper()
		writer, err := folder.CreateFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		if !commit {
			writer.Abort()
			return
		}
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte("more")); !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("a write after the commit: %v", err)
		}
		if err := writer.Commit(); !errors.Is(err, fs.ErrClosed) {
			t.Fatalf("a second commit: %v", err)
		}
		writer.Abort()
	}
	write("a/b/c", "aborted", false)
	if files := listed(); len(files) != 0 {
		t.Fatalf("an aborted file left %v", files)
	}
	write("a/b/c", "one", true)
	write("a/d", "four", true)
	write("a/b/c", "two!", true)
	if files := listed(); len(files) != 2 || files["a/b/c"] != 4 || files["a/d"] != 4 {
		t.Fatalf("the folder lists %v", files)
	}
	if got := read("a/b/c"); got != "two!" {
		t.Fatalf("a/b/c reads %q, not the later commit's", got)
	}
	under := map[string]bool{}
	if err := folder.ListFiles("a/b", func(name string, byteCount int64) error {
		under[name] = true
		return nil
	}); err != nil || len(under) != 1 || !under["a/b/c"] {
		t.Fatalf("a/b lists %v: %v", under, err)
	}
	for _, name := range []string{"", "/a", "a/", "a//b", "../a", "a/../b", "a/./b", "a\\b", "a\x00b"} {
		if _, err := folder.CreateFile(name); !errors.Is(err, sidecar.ErrStorageFolderName) {
			t.Fatalf("create %q: %v", name, err)
		}
		if _, _, err := folder.OpenFile(name); !errors.Is(err, sidecar.ErrStorageFolderName) {
			t.Fatalf("open %q: %v", name, err)
		}
		if name != "" {
			if err := folder.ListFiles(name, func(string, int64) error { return nil }); !errors.Is(err, sidecar.ErrStorageFolderName) {
				t.Fatalf("list %q: %v", name, err)
			}
		}
	}
	remover, ok := folder.(sidecar.StorageFolderRemover)
	if !ok {
		t.Fatal("a directory's folder removes")
	}
	for _, name := range []string{"a/b/c", "a/b/c", "a/none"} {
		if err := remover.RemoveFile(name); err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(path, "a", "b")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the directory a removal emptied stays")
	}
	if files := listed(); len(files) != 1 || files["a/d"] != 4 {
		t.Fatalf("after the removals the folder lists %v", files)
	}
}

// An export's own directory takes no other export: an import of it reads the one its manifest signs, whose list names none
// of the other's files, and would refuse it for them. The folder that holds the directory takes the next one.
func TestStorageExportIntoAnExportIsRefused(t *testing.T) {
	store := newStorageExportTestStore(t)
	root := t.TempDir()
	first, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	before := storageExportTestTree(t, root)
	refusal := (*sidecar.StorageRefusalError)(nil)
	if _, err := store.export(t, filepath.Join(root, first.Directory), 0); !errors.As(err, &refusal) || refusal.Code != sidecar.StorageRefusalFolder {
		t.Fatalf("an export into %s: %v", first.Directory, err)
	}
	if after := storageExportTestTree(t, root); !maps.Equal(after, before) {
		t.Fatalf("a refused export left %d files where %d were", len(after), len(before))
	}
	if second, err := store.export(t, root, 0); err != nil || second.Directory == first.Directory {
		t.Fatalf("an export beside it: %v", err)
	}
	storageExportTestWhole(t, root, first.Directory, storageExportTestLive(t, store.backend))
}

// Changes one byte of the file in directory whose object is body: in its header, or in its bytes.
func storageExportTestDamage(t *testing.T, directory string, body []byte, inHeader bool) {
	t.Helper()
	damaged := 0
	if err := filepath.WalkDir(directory, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() || runtime.GOOS == "windows" && entry.Name() == "lock" {
			// Windows lets nobody read the lock file of a store that is open, which says nothing
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil || !bytes.HasSuffix(content, body) || bytes.HasSuffix(content[:len(content)-len(body)], body[:1]) {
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

// An object whose header or whose bytes the disk doesn't give is left out by name, and everything else is in the export, which
// an import takes. A log that doesn't read still ends it.
func TestStorageExportLeavesOutWhatDoesNotRead(t *testing.T) {
	store := newStorageExportTestStore(t)
	want := storageExportTestLive(t, store.backend)
	storageExportTestDamage(t, store.directory, []byte(want[store.objectKey(1)]), true)
	storageExportTestDamage(t, store.directory, []byte(want[store.objectKey(3)]), false)
	delete(want, store.objectKey(1))
	delete(want, store.objectKey(3))
	root := t.TempDir()
	result, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	storageExportTestAlone(t, root, result.Directory, want)
	if len(result.LeftOut) != 1 || result.LeftOut[0].Kind != sidecar.StorageLeftOutContent || result.LeftOut[0].Count != 2 ||
		result.LeftOut[0].RepoId == nil || *result.LeftOut[0].RepoId != store.repoId {
		t.Fatalf("left out: %+v", result.LeftOut)
	}
	if manifest := result.Manifest; manifest.GetLeftOutCount() != 2 || !slices.Equal(manifest.GetLeftOutKeys(), []string{store.objectKey(1), store.objectKey(3)}) {
		t.Fatalf("the manifest names %d: %q", manifest.GetLeftOutCount(), manifest.GetLeftOutKeys())
	}
	folder, err := sidecar.NewStorageDirFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := sidecar.OpenStorageExportReadOnly(folder, result.Directory, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	count := 0
	if err := reader.Objects(context.Background(), func(object *sidecar.StorageObject) error { count += 1; return nil }); err != nil || uint64(count) != result.Manifest.GetObjectCount() {
		t.Fatalf("the export has %d objects of %d: %v", count, result.Manifest.GetObjectCount(), err)
	}

	storageExportTestDamage(t, store.directory, store.world.SignedGenesis(), true)
	if _, err := store.export(t, t.TempDir(), 0); !errors.Is(err, sidecar.ErrStorageDamaged) && !errors.Is(err, sidecar.ErrStorageExportInvalid) {
		t.Fatalf("a log that doesn't read: %v", err)
	}
}

// What pidx/ says of a pack that doesn't read isn't in the export either: a store that is made of it would believe that the pack
// holds those records, and delete the ones that it was made of.
func TestStorageExportLeavesOutWhatIsSaidOfAPackThatDoesNotRead(t *testing.T) {
	store := newStorageExportTestStore(t)
	repo, ref, pack, parcel := sidecar.EvsKeyId(store.repoId), sidecar.EvsKeyId(store.refId), sidecar.EvsKeyId(sidecar.NewId()), sidecar.EvsKeyId(sidecar.NewId())
	entryKey := func(container string) string { return fmt.Sprintf("pidx/%s/%s/%020d-%s", repo, ref, 1, container) }
	packBody := bytes.Repeat([]byte("p"), 2500)
	storageExportTestPut(t, store.backend, "pack/"+repo+"/"+pack, packBody)
	storageExportTestPut(t, store.backend, entryKey(pack), []byte("what the pack holds"))
	storageExportTestPut(t, store.backend, "hp/"+repo+"/"+parcel, []byte("what the pack was made of"))
	storageExportTestPut(t, store.backend, entryKey(parcel), []byte("what the parcel holds"))
	want := storageExportTestLive(t, store.backend)
	storageExportTestDamage(t, store.directory, packBody, false)
	delete(want, "pack/"+repo+"/"+pack)
	delete(want, entryKey(pack))
	root := t.TempDir()
	result, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	storageExportTestAlone(t, root, result.Directory, want)
	if manifest := result.Manifest; !slices.Equal(manifest.GetLeftOutKeys(), []string{"pack/" + repo + "/" + pack, entryKey(pack)}) {
		t.Fatalf("the manifest names %d: %q", manifest.GetLeftOutCount(), manifest.GetLeftOutKeys())
	}
}
