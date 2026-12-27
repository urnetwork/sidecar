//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// `ur storage import` (storage_import.go, storage_import_residual.go): an export checked whole before any write, each
// damage refused, the export never changed, restored whole into a new holder's empty store, which continues its log,
// and the residual's ERASEs sent again. Synthetic values only.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A finished export of a small store in a directory: the store, the directory's root and the export's directory.
func storageImportTestExport(t *testing.T) (*storageExportTestStore, string, string) {
	t.Helper()
	store := newStorageExportTestStore(t)
	root := t.TempDir()
	result, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	return store, root, result.Directory
}

func storageImportTestCheck(t *testing.T, root string, check *sidecar.StorageExportCheck) (*sidecar.StorageImportOffer, error) {
	t.Helper()
	folder, err := sidecar.NewStorageDirFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := sidecar.ImportStorageCheck(context.Background(), folder, check, &sidecar.StorageExportSettings{PageCount: 3, CopyByteCount: 1024})
	if err == nil {
		t.Cleanup(offer.Reader.Close)
	}
	return offer, err
}

func TestStorageImportChecksWholeAndRestores(t *testing.T) {
	ctx := context.Background()
	store, root, directory := storageImportTestExport(t)
	before := storageExportTestTree(t, root)
	exported := storageExportTestLive(t, store.backend)
	// the store moves on after its export, and is then lost
	store.putHead(t, 9)
	storageExportTestDelete(t, store.backend, store.objectKey(0))

	genesis := &bridge.Genesis{}
	signedGenesis := &bridge.Signed{}
	if err := proto.Unmarshal(store.world.SignedGenesis(), signedGenesis); err != nil || proto.Unmarshal(signedGenesis.GetBody(), genesis) != nil {
		t.Fatal("the fixture's Genesis does not parse")
	}
	anchor := sha256.Sum256(store.world.SignedGenesis())
	offer, err := storageImportTestCheck(t, root, &sidecar.StorageExportCheck{NetworkId: store.networkId, Genesis: genesis, AnchorGenesisSha256: anchor[:]})
	if err != nil {
		t.Fatal(err)
	}
	if offer.Reader.Directory() != directory || offer.Reader.NetworkId() != store.networkId || offer.Residual.ExportId == (sidecar.Id{}) {
		t.Fatalf("the offer is of %s", offer.Reader.Directory())
	}
	if got := storageExportTestObjects(t, offer.Reader); !mapsEqual(got, exported) {
		t.Fatal("the export does not read as the store stood")
	}
	// a new holder's empty store, restored twice: the rerun writes nothing it has
	destination := newStorageExportTestBackend(t, store.clock, nil)
	written, err := offer.RestoreInto(ctx, destination)
	if err != nil || written != int64(len(exported)) {
		t.Fatalf("the restore wrote %d of %d objects: %v", written, len(exported), err)
	}
	if written, err := offer.RestoreInto(ctx, destination); err != nil || written != 0 {
		t.Fatalf("the rerun wrote %d objects: %v", written, err)
	}
	if got := storageExportTestLive(t, destination); !mapsEqual(got, exported) {
		t.Fatal("the restored store is not the export's")
	}
	// the new holder continues the export's log
	cluster, _ := destination.BlobStore().FirstCluster()
	tip, err := sidecar.NewConfigSequencer(cluster, &sidecar.ConfigSequencerSettings{Clock: store.clock}, nil).Tip(ctx, store.networkId)
	if err != nil || !proto.Equal(tip, offer.Reader.Manifest().GetTip()) {
		t.Fatalf("the restored log is at %v: %v", tip, err)
	}
	// a store with content of its own takes no restore, which refuses before any write
	other := newStorageExportTestBackend(t, store.clock, nil)
	storageExportTestPut(t, other, "seg/own/1", []byte("its own"))
	if _, err := offer.RestoreInto(ctx, other); !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) {
		t.Fatalf("a restore into a store with content of its own: %v", err)
	}
	changed := newStorageExportTestBackend(t, store.clock, nil)
	storageExportTestPut(t, changed, store.objectKey(1), []byte("another's"))
	if _, err := offer.RestoreInto(ctx, changed); !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) {
		t.Fatalf("a restore over another object: %v", err)
	}
	for name, backend := range map[string]*sidecar.StorageBackend{"its own": other, "another's": changed} {
		if got := storageExportTestLive(t, backend); len(got) != 1 {
			t.Fatalf("the refused restore into the store with %s wrote: %d objects", name, len(got))
		}
	}
	// an import never changes the export it reads
	if after := storageExportTestTree(t, root); !mapsEqual(before, after) {
		t.Fatal("the import changed the export")
	}
}

// Gives the store's ref a head in path epoch 2 that lists epoch 1 as a source, and answers its entry's key at path in
// epoch.
func storageImportTestSources(t *testing.T, store *storageExportTestStore) func(epoch uint64, path string) string {
	t.Helper()
	head, err := proto.Marshal(&protocol.EvsHead{
		Version: 4, Chain: bytes.Repeat([]byte{4}, 32),
		PathEpoch: &protocol.EvsPathEpoch{Current: 2, Sources: []*protocol.EvsEpochSource{{Epoch: 1, MapSha256: bytes.Repeat([]byte{1}, 32)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	storageExportTestPut(t, store.backend, store.headKey(), head)
	return func(epoch uint64, path string) string {
		return fmt.Sprintf("idx/%s/%s/%020d%s.e", sidecar.EvsKeyId(store.repoId), sidecar.EvsKeyId(store.refId), epoch, path)
	}
}

// An export taken while a head lists path-epoch sources, as after a removed device's last read, restores whole: each
// index entry comes back with its state, by which a removed path does not read again from its source epoch.
func TestStorageImportRestoresEntryStates(t *testing.T) {
	ctx := context.Background()
	store := newStorageExportTestStore(t)
	entryKey := storageImportTestSources(t, store)
	cluster, err := store.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{
		entryKey(1, "/aa"): "", entryKey(2, ""): "carried:1", entryKey(2, "/aa"): "removed", entryKey(2, "/bb"): "fresh",
	}
	for key, state := range states {
		var options *sidecar.BlobPutOptions
		if state != "" {
			options = &sidecar.BlobPutOptions{Metadata: map[string]string{sidecar.EvsEntryStateMetadataKey: state}}
		}
		if _, err := cluster.PutIfNoneMatch(ctx, key, []byte("entry "+key), options); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	if _, err := store.export(t, root, 0); err != nil {
		t.Fatal(err)
	}
	offer, err := storageImportTestCheck(t, root, &sidecar.StorageExportCheck{NetworkId: store.networkId})
	if err != nil {
		t.Fatal(err)
	}
	destination := newStorageExportTestBackend(t, store.clock, nil)
	exported := storageExportTestLive(t, store.backend)
	if written, err := offer.RestoreInto(ctx, destination); err != nil || written != int64(len(exported)) {
		t.Fatalf("the restore wrote %d of %d objects: %v", written, len(exported), err)
	}
	if got := storageExportTestLive(t, destination); !mapsEqual(got, exported) {
		t.Fatal("the restored store is not the export's")
	}
	restored, err := destination.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	for key, state := range states {
		info, err := restored.Head(ctx, key)
		if err != nil || info.Metadata[sidecar.EvsEntryStateMetadataKey] != state {
			t.Fatalf("%s came back with %+v, not the state %q: %v", key, info, state, err)
		}
	}
	if written, err := offer.RestoreInto(ctx, destination); err != nil || written != 0 {
		t.Fatalf("the rerun wrote %d objects: %v", written, err)
	}
	// the same bytes with another state are not the export's entry
	other := newStorageExportTestBackend(t, store.clock, nil)
	storageExportTestPut(t, other, entryKey(2, "/aa"), []byte("entry "+entryKey(2, "/aa")))
	if written, err := offer.RestoreInto(ctx, other); !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) || written != 0 {
		t.Fatalf("a restore over an entry with no state wrote %d objects: %v", written, err)
	}
}

// An export's folder that runs opened before each file it opens.
type storageImportTestFolder struct {
	sidecar.StorageFolder
	opened func()
}

func (self *storageImportTestFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	self.opened()
	return self.StorageFolder.OpenFile(name)
}

// An entry with the export's bytes and another state that comes to the destination once the restore writes ends it, as one
// that stood there before does.
func TestStorageImportStopsAtAnotherEntryStateMadeMeanwhile(t *testing.T) {
	ctx := t.Context()
	store := newStorageExportTestStore(t)
	entryKey := storageImportTestSources(t, store)
	cluster, err := store.backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	key := entryKey(2, "/aa")
	content := []byte("entry " + key)
	options := &sidecar.BlobPutOptions{Metadata: map[string]string{sidecar.EvsEntryStateMetadataKey: "removed"}}
	if _, err := cluster.PutIfNoneMatch(ctx, key, content, options); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if _, err := store.export(t, root, 0); err != nil {
		t.Fatal(err)
	}
	directory, err := sidecar.NewStorageDirFolder(root)
	if err != nil {
		t.Fatal(err)
	}
	folder := &storageImportTestFolder{StorageFolder: directory, opened: func() {}}
	offer, err := sidecar.ImportStorageCheck(ctx, folder, &sidecar.StorageExportCheck{NetworkId: store.networkId},
		&sidecar.StorageExportSettings{PageCount: 3, CopyByteCount: 1024})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(offer.Reader.Close)
	destination := newStorageExportTestBackend(t, store.clock, nil)
	madeCount := 0
	folder.opened = func() {
		if madeCount == 0 {
			storageExportTestPut(t, destination, key, content)
		}
		madeCount += 1
	}
	if _, err := offer.RestoreInto(ctx, destination); !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) || madeCount == 0 {
		t.Fatalf("a restore beside an entry with no state, %d files opened: %v", madeCount, err)
	}
}

// What a restore refuses before any write, though the export checks: one with an index entry that lacks the state its
// head's path-epoch sources call for, and a reader not checked whole.
func TestStorageImportRestoreRefusals(t *testing.T) {
	ctx := context.Background()
	store := newStorageExportTestStore(t)
	entryKey := storageImportTestSources(t, store)
	storageExportTestPut(t, store.backend, entryKey(2, "/aa"), []byte("an entry with no state"))
	root := t.TempDir()
	result, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := storageImportTestCheck(t, root, &sidecar.StorageExportCheck{NetworkId: store.networkId})
	if err != nil {
		t.Fatal(err)
	}
	destination := newStorageExportTestBackend(t, store.clock, nil)
	if written, err := offer.RestoreInto(ctx, destination); !errors.Is(err, sidecar.ErrStorageMigrationIncomplete) || written != 0 {
		t.Fatalf("a restore of an entry without its state wrote %d objects: %v", written, err)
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
	unchecked := &sidecar.StorageImportOffer{Reader: reader, Residual: sidecar.NewStorageImportResidual(reader.Manifest())}
	if written, err := unchecked.RestoreInto(ctx, destination); !errors.Is(err, sidecar.ErrStorageExportInvalid) || written != 0 {
		t.Fatalf("a restore of an export not checked wrote %d objects: %v", written, err)
	}
	if got := storageExportTestLive(t, destination); len(got) != 0 {
		t.Fatalf("the refused restores wrote %d objects", len(got))
	}
}

func TestStorageImportRefusesBeforeAnyWrite(t *testing.T) {
	store, root, directory := storageImportTestExport(t)
	path := func(name string) string {
		return filepath.Join(root, directory, filepath.FromSlash(name))
	}
	rewrite := func(name string, change func(content []byte) []byte) func(t *testing.T) {
		return func(t *testing.T) {
			content, err := os.ReadFile(path(name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path(name), change(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	// the manifest signed again, by key, after change
	resign := func(key *bridge.SigningSeamKey, signerId sidecar.Id, change func(manifest *protocol.EvsStoreManifest)) func(t *testing.T) {
		return rewrite("manifest", func(content []byte) []byte {
			_, manifest, err := sidecar.ParseStorageExportManifest(content)
			if err != nil {
				panic(err)
			}
			change(manifest)
			body, _ := sidecar.MarshalStorageExportManifest(manifest)
			signedBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(storageExportTestSign(key, signerId, body))
			return signedBytes
		})
	}
	owner, ownerId := storageExportTestOwnerKey(), store.world.OwnerSidecarId()
	segment := store.objectKey(2)
	check := &sidecar.StorageExportCheck{NetworkId: store.networkId}
	cases := map[string]struct {
		damage func(t *testing.T)
		check  *sidecar.StorageExportCheck
	}{
		"a changed byte": {damage: rewrite(segment, func(content []byte) []byte {
			content[len(content)/2] ^= 1
			return content
		})},
		"a changed size": {damage: rewrite(segment, func(content []byte) []byte { return content[:len(content)-1] })},
		"a missing object": {damage: func(t *testing.T) {
			if err := os.Remove(path(segment)); err != nil {
				t.Fatal(err)
			}
		}},
		"an added object": {damage: func(t *testing.T) {
			if err := os.WriteFile(path(segment+"-added"), []byte("an object no list names"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		"a list naming an object the export lacks": {damage: rewrite("objects", func(content []byte) []byte {
			return append(content, []byte("zzz/absent 3 "+strings.Repeat("ab", 32)+"\n")...)
		})},
		"a manifest naming an object the export lacks": {damage: func(t *testing.T) {
			added := []byte("zzz/absent 3 " + strings.Repeat("ab", 32) + "\n")
			rewrite("objects", func(content []byte) []byte { return append(content, added...) })(t)
			list, _ := os.ReadFile(path("objects"))
			resign(owner, ownerId, func(manifest *protocol.EvsStoreManifest) {
				sum := sha256Of(list)
				manifest.ObjectsSha256, manifest.ObjectCount = sum, manifest.GetObjectCount()+1
			})(t)
		}},
		"a list short of a line": {damage: rewrite("objects", func(content []byte) []byte {
			return content[:bytes.LastIndexByte(content[:len(content)-1], '\n')+1]
		})},
		"no list": {damage: func(t *testing.T) {
			if err := os.Remove(path("objects")); err != nil {
				t.Fatal(err)
			}
		}},
		"another network's export": {check: &sidecar.StorageExportCheck{NetworkId: sidecar.NewId()}},
		"another Genesis than this device's": {check: &sidecar.StorageExportCheck{
			NetworkId: store.networkId, Genesis: &bridge.Genesis{NetworkId: store.networkId.Bytes()},
		}},
		"another Genesis than this device anchors on": {check: &sidecar.StorageExportCheck{
			NetworkId: store.networkId, AnchorGenesisSha256: bytes.Repeat([]byte{7}, 32),
		}},
		"a manifest another key signed":                 {damage: resign(bridge.TestSigningKey("not the owner"), ownerId, func(manifest *protocol.EvsStoreManifest) {})},
		"a manifest by a signer the log does not admit": {damage: resign(owner, sidecar.NewId(), func(manifest *protocol.EvsStoreManifest) {})},
		"a manifest changed after its signature": {damage: rewrite("manifest", func(content []byte) []byte {
			signed := &bridge.Signed{}
			proto.Unmarshal(content, signed)
			manifest := &protocol.EvsStoreManifest{}
			proto.Unmarshal(signed.GetBody(), manifest)
			manifest.TimeMs += 1
			signed.Body, _ = sidecar.MarshalStorageExportManifest(manifest)
			changed, _ := proto.Marshal(signed)
			return changed
		})},
		"a manifest at another tip": {damage: resign(owner, ownerId, func(manifest *protocol.EvsStoreManifest) { manifest.Tip.Version += 1 })},
		"a manifest of another Genesis": {damage: resign(owner, ownerId, func(manifest *protocol.EvsStoreManifest) {
			manifest.GenesisSha256 = bytes.Repeat([]byte{7}, 32)
		})},
		"a manifest naming another head": {damage: resign(owner, ownerId, func(manifest *protocol.EvsStoreManifest) {
			manifest.Repos[0].Refs[0].Version += 1
		})},
		"a manifest of another export": {damage: resign(owner, ownerId, func(manifest *protocol.EvsStoreManifest) {
			manifest.ExportId = sidecar.NewId().Bytes()
		})},
		"no manifest that parses": {damage: rewrite("manifest", func(content []byte) []byte { return []byte("not a manifest") })},
	}
	whole := storageExportTestTree(t, root)
	// the export as it was written
	restore := func() {
		if err := os.RemoveAll(filepath.Join(root, directory)); err != nil {
			t.Fatal(err)
		}
		for file, content := range whole {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root, file)), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, file), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, damaged := range cases {
		restore()
		if damaged.damage != nil {
			damaged.damage(t)
		}
		caseCheck := check
		if damaged.check != nil {
			caseCheck = damaged.check
		}
		before := storageExportTestTree(t, root)
		offer, err := storageImportTestCheck(t, root, caseCheck)
		if !errors.Is(err, sidecar.ErrStorageExportInvalid) || offer != nil {
			t.Fatalf("%s: checked as %v", name, err)
		}
		if after := storageExportTestTree(t, root); !mapsEqual(before, after) {
			t.Fatalf("%s: the refused import changed the export", name)
		}
	}
	// and with no damage it checks, beside what an operating system leaves on a disk
	restore()
	for _, name := range []string{".DS_Store", "._manifest"} {
		if err := os.WriteFile(path(name), []byte("not the export's"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := storageImportTestCheck(t, root, check); err != nil {
		t.Fatal(err)
	}
}

func sha256Of(content []byte) []byte {
	sum := sha256.Sum256(content)
	return sum[:]
}

// The newest of a folder's exports of the network is the one an import takes; another network's alone is refused.
func TestStorageImportFindsTheNewestExport(t *testing.T) {
	store, root, first := storageImportTestExport(t)
	store.clock.Advance(time.Second)
	second, err := store.export(t, root, 0)
	if err != nil {
		t.Fatal(err)
	}
	folder, _ := sidecar.NewStorageDirFolder(root)
	found, err := sidecar.FindStorageExport(folder, store.networkId, nil)
	if err != nil || found != second.Directory || found == first {
		t.Fatalf("found %s of %s and %s: %v", found, first, second.Directory, err)
	}
	if _, err := sidecar.FindStorageExport(folder, sidecar.NewId(), nil); !errors.Is(err, sidecar.ErrStorageExportInvalid) {
		t.Fatalf("another network's exports alone: %v", err)
	}
	empty, _ := sidecar.NewStorageDirFolder(filepath.Join(root, "absent"))
	if _, err := sidecar.FindStorageExport(empty, store.networkId, nil); !errors.Is(err, sidecar.ErrStorageExportInvalid) {
		t.Fatalf("a folder that is not there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "absent")); err == nil {
		t.Fatal("reading a folder made it")
	}
}

func TestStorageImportTakesOnlyAConfirmedAct(t *testing.T) {
	folder, _ := sidecar.NewStorageDirFolder(t.TempDir())
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActMcp, sidecar.SidecarActHook, sidecar.SidecarActUnconfirmed, 0} {
		if _, err := (&sidecar.Sidecar{}).StorageImport(context.Background(), folder, origin); !errors.Is(err, sidecar.ErrStorageRefused) {
			t.Fatalf("origin %d: %v", origin, err)
		}
	}
	if _, err := (&sidecar.Sidecar{}).StorageImport(context.Background(), folder, sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrSidecarNoIdentity) {
		t.Fatalf("a confirmed import before enrollment: %v", err)
	}
}

// A repo that records the ERASEs sent to it, each committing unless its keys are gone.
type storageImportTestRepo struct {
	repoId   sidecar.Id
	standing []*sidecar.EvsErasure
	sent     []*sidecar.EvsEraseArgs
	gone     map[sidecar.EvsErasedKey]bool
}

func (self *storageImportTestRepo) RepoId() sidecar.Id {
	return self.repoId
}

func (self *storageImportTestRepo) ReadErasures(ctx context.Context, afterVersion uint64) ([]*sidecar.EvsErasure, error) {
	return self.standing, nil
}

func (self *storageImportTestRepo) Erase(ctx context.Context, args *sidecar.EvsEraseArgs) (*sidecar.EvsEraseResult, error) {
	self.sent = append(self.sent, args)
	if !args.Completion {
		destroyed := false
		for _, key := range args.Keys {
			destroyed = destroyed || !self.gone[*key]
			self.gone[*key] = true
		}
		if !destroyed {
			// NOTHING_TO_ERASE
			return &sidecar.EvsEraseResult{}, nil
		}
	}
	version := uint64(len(self.standing) + 1)
	self.standing = append(self.standing, &sidecar.EvsErasure{Version: version, ErasureId: args.ErasureId, Keys: args.Keys, Complete: args.Complete, Completion: args.Completion})
	return &sidecar.EvsEraseResult{Version: version}, nil
}

func TestStorageImportResidualSendsErasesAgain(t *testing.T) {
	repoId, erasureId, otherErasureId := sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	key := func(index uint16) *sidecar.EvsErasedKey {
		return &sidecar.EvsErasedKey{SlotId: sidecar.Id{1}, KeyIndex: index}
	}
	// what the device read of the erasure ref before the store was lost
	held := []*sidecar.EvsErasure{
		{Version: 1, ErasureId: otherErasureId, Keys: []*sidecar.EvsErasedKey{key(1)}, Complete: true},
		{Version: 2, ErasureId: erasureId, Keys: []*sidecar.EvsErasedKey{key(2)}, Note: []byte("note")},
		{Version: 5, ErasureId: erasureId, Keys: []*sidecar.EvsErasedKey{key(4)}},
		{Version: 4, ErasureId: erasureId, Keys: []*sidecar.EvsErasedKey{key(3)}},
		{Version: 6, ErasureId: erasureId, Keys: []*sidecar.EvsErasedKey{key(2)}, Complete: true, Completion: true},
	}
	// the export copied the erasure ref up to version 3
	manifest := &protocol.EvsStoreManifest{
		ExportId: sidecar.NewId().Bytes(), TimeMs: 1_800_000_000_000,
		Repos: []*protocol.EvsStoreManifestRepo{{RepoId: repoId.Bytes(), Refs: []*protocol.EvsStoreManifestRef{
			{RefId: sidecar.EvsErasureRefId(repoId).Bytes(), Version: 3},
		}}},
	}
	residual := sidecar.NewStorageImportResidual(manifest)
	if residual.ErasureVersion(repoId) != 3 || residual.Predates(repoId, held[1]) || !residual.Predates(repoId, held[2]) || residual.ErasureVersion(sidecar.NewId()) != 0 {
		t.Fatal("the residual misreads what the export predates")
	}
	repo := &storageImportTestRepo{
		repoId: repoId, standing: held[:2:2], gone: map[sidecar.EvsErasedKey]bool{*key(1): true, *key(2): true},
	}
	committed, err := residual.Reapply(context.Background(), repo, held)
	if err != nil {
		t.Fatal(err)
	}
	// versions 4 and 5 in their order, then the completion, its key picked anew from what the ref now holds
	if committed != 3 || len(repo.sent) != 3 || *repo.sent[0].Keys[0] != *key(3) || *repo.sent[1].Keys[0] != *key(4) ||
		!repo.sent[2].Completion || !repo.sent[2].Complete || len(repo.sent[2].Keys) != 1 || *repo.sent[2].Keys[0] != *key(2) {
		t.Fatalf("sent %d ERASEs, %d committed", len(repo.sent), committed)
	}
	// sent again by a second device, or after a kill: nothing is destroyed twice
	again, err := residual.Reapply(context.Background(), repo, held)
	if err != nil || 1 < again || len(repo.gone) != 4 {
		t.Fatalf("the rerun committed %d: %v", again, err)
	}
	for _, erasure := range repo.standing[5:] {
		if !erasure.Completion {
			t.Fatal("the rerun destroyed a key twice")
		}
	}
	// an export that holds no erasure ref of the repo predates every ERASE of it
	bare := sidecar.NewStorageImportResidual(&protocol.EvsStoreManifest{ExportId: sidecar.NewId().Bytes()})
	if due := bare.Due(repoId, held); len(due) != len(held) || due[0].Version != 1 || due[4].Version != 6 {
		t.Fatalf("%d ERASEs due of a repo the export lacks", len(due))
	}
}

// An ERASE nobody here can vouch for is not sent again on a restored store: the device's own signature would make it
// one that counts.
func TestStorageImportResidualLeavesAnEraseNobodyVouchesFor(t *testing.T) {
	repoId := sidecar.NewId()
	key := &sidecar.EvsErasedKey{SlotId: sidecar.Id{1}, KeyIndex: 1}
	held := []*sidecar.EvsErasure{{Version: 4, ErasureId: sidecar.NewId(), Keys: []*sidecar.EvsErasedKey{key}, Complete: true, Unchecked: true}}
	residual := sidecar.NewStorageImportResidual(&protocol.EvsStoreManifest{ExportId: sidecar.NewId().Bytes()})
	repo := &storageImportTestRepo{repoId: repoId, gone: map[sidecar.EvsErasedKey]bool{}}
	if committed, err := residual.Reapply(t.Context(), repo, held); err != nil || committed != 0 || len(repo.sent) != 0 {
		t.Fatalf("sent %d ERASEs, %d committed: %v", len(repo.sent), committed, err)
	}
	held[0].Unchecked = false
	if committed, err := residual.Reapply(t.Context(), repo, held); err != nil || committed != 1 {
		t.Fatalf("one that counts: %d committed, %v", committed, err)
	}
}
