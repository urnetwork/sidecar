//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-138 (§11.13.1's export and import, §11.12's export and residual rows, D-EVS-79, D-PHASE-7; owner decision 816;
// STORAGE-814 T22) on T2, the desktop case: one Community device holding its island, a real storage service over
// sidecartest's FakeFs whose log holds the network's Genesis and base 1, and a store of sealed objects:
//
//   - an export killed part way and run again, the store having moved between, finishes in the same directory, and
//     every file of the directory is its list, its manifest or an object the new snapshot lists, byte for byte: no
//     stale object;
//   - CC5's scan of the export's directory (the harness's capture, PrivacyClassExport) finds neither the canary the
//     writer sealed nor the device's key;
//   - the import replays the export's own log for its signer's key and refuses, before any write and leaving the
//     export as it was, a changed byte, a missing object, a manifest naming an object the export lacks, and another
//     network's export;
//   - its twin, Fs138ExportRestores, the lost holder: the store's service closed and its device gone, the whole export
//     checked and restored into a new device's empty store, whose every object and log are the export's: the same
//     Genesis, tip and owner key, every repo with its id and the head the manifest names, and every object byte-equal
//     to the export's.
//
// Readings and gaps: the evs and gkm engines are inert here, so the store's objects are written to its Blobs directly
// in evs's key families and gkm's recovery family; that the sealed bytes open with the keys a recovery code recovers is
// §10.8's (FS-89's), not this row's. The restore is the import's own whole move (StorageImportOffer.RestoreInto),
// outside the migration engine's records, so the bar and the wizard (FS-132), a merge's clashes (FS-133) and
// Storage().Export and Import through a Sidecar are not driven here; the network store's case is M5's. FI-31's oracle
// judges the Net's own store on the local backend (the evs world's holder; fi31.go) and FI-33's the migration engine's
// records through its witness (fi33.go); this world's store is a service over a FakeFs of its own, which FI-31 does not
// read, and its restore writes no migration record, so the schedule names neither (FS-128's reading) and checks its own
// invariant after every step: the finished export stays as it was written. Exhaustive schedules are the review phase's.

package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

var Fs138 = Register("FS-138", "", []Tier{TierT2}, Twin(Fs138ImportRefusesDamage, Fs138ExportRestores))

// The replay world's owner key (sidecartest.NewConfigLogReplayWorld), a public fixture seed.
func fs138OwnerKey() *bridge.SigningSeamKey {
	seed := sha256.Sum256([]byte("sidecartest authorization-log replay fixture"))
	key, err := bridge.SigningKeyFromSeed(seed[:])
	if err != nil {
		panic(err)
	}
	return key
}

type fs138World struct {
	world   *sidecartest.ConfigLogSuiteWorld
	service *sidecar.StorageService
	repoIds []sidecar.Id
	heads   map[sidecar.Id]uint64
	// a member's RecoveryWrap as gkm keeps it in the store
	wrapKey   string
	canary    string
	root      string
	folder    sidecar.StorageFolder
	directory string
	tip       *bridge.AuthPin
	// every file of the finished export and its hash, nil until it is finished
	written map[string][32]byte
}

func newFs138World() *fs138World {
	return &fs138World{heads: map[sidecar.Id]uint64{}}
}

// A store's service on a disk of its own, its exports paged small so a kill lands part way through one.
func fs138OpenService(net *Net, networkId sidecar.Id) (*sidecar.StorageService, error) {
	tuning := sidecar.DefaultStorageServiceTuning()
	tuning.Export = &sidecar.StorageExportSettings{PageCount: 2, CopyByteCount: 4096, StaleCount: 1}
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: networkId,
		Fs:        sidecartest.NewFakeFs(net.Faults(), nil),
		Engines: func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return fs128Engine{}, fs128Engine{}, nil
		},
		Clock:   net.Clock(),
		OsClock: fs128OsClock{clock: net.Clock()},
		Tuning:  tuning,
	})
	if err != nil {
		return nil, err
	}
	context.AfterFunc(net.Context(), func() { _ = service.Close() })
	return service, nil
}

// The device, its island's service with the log's base 1, and a store of two repos whose objects are sealed.
func (self *fs138World) setup(ctx context.Context, net *Net) error {
	cluster, err := sidecartest.NewFakeBlobs(net.Clock(), nil, nil, nil).FirstCluster()
	if err != nil {
		return err
	}
	self.world = sidecartest.NewConfigLogReplayWorld(ctx, cluster)
	if self.service, err = fs138OpenService(net, self.world.NetworkId()); err != nil {
		return err
	}
	self.canary = net.Capture().CanaryText("fs138 sealed plaintext")
	net.Capture().AddSecret("fs138 device identity key", fs138OwnerKey().Seed())
	holderId := self.world.OwnerSidecarId()
	peer := &sidecar.StoragePeer{NetworkId: self.world.NetworkId(), ClientId: sidecar.NewId(), SidecarId: holderId, InProcess: true}
	handle := sidecar.NewStorageInProcessStoreHandle(sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId, Name: "desktop"}, self.service, peer)
	logClient, err := handle.LogClient()
	if err != nil {
		return err
	}
	header, rows, genesis, pushes := self.world.BaseOne()
	if self.tip, err = logClient.PostConfigProjection(ctx, &sidecar.ConfigBasePublish{SignedHeader: header, Rows: rows, Genesis: genesis, ConfigPushes: pushes}); err != nil {
		return err
	}
	store, err := self.service.Backend().BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	sealKey := sha256.Sum256([]byte("fs138 writer's key"))
	for i, kind := range []protocol.RepoKind{protocol.RepoKind_REPO_KIND_RECORD, protocol.RepoKind_REPO_KIND_GENERAL} {
		repoId, refId := sidecar.NewId(), sidecar.NewId()
		self.repoIds = append(self.repoIds, repoId)
		self.heads[repoId] = uint64(2 + i)
		repoObject, err := sidecar.MarshalEvsRepoObject(&protocol.EvsRepoObject{
			RepoId: repoId.Bytes(), Kind: kind, State: protocol.EvsRepoState_EVS_REPO_ACTIVE, Format: sidecar.EvsRepoFormat1,
			NetworkId: self.world.NetworkId().Bytes(),
		})
		if err != nil {
			return err
		}
		head, _ := proto.Marshal(&protocol.EvsHead{Version: uint64(2 + i), Chain: bytes.Repeat([]byte{byte(i + 1)}, 32)})
		// a writer's sealed history: its plaintext holds the canary, the store sees only the sealed bytes
		plain := bytes.Repeat([]byte(self.canary+" "), 400)
		sealed := make([]byte, len(plain))
		for j := range plain {
			sealed[j] = plain[j] ^ sealKey[j%len(sealKey)] ^ byte(j>>5)
		}
		objects := map[string][]byte{
			sidecar.EvsRepoObjectKey(repoId):                                                            repoObject,
			"head/" + sidecar.EvsKeyId(repoId) + "/" + sidecar.EvsKeyId(refId):                          head,
			"log/" + sidecar.EvsKeyId(repoId) + "/" + sidecar.EvsKeyId(refId) + "/00000000000000000000": sealed,
		}
		if i == 0 {
			// the repo's key as a member's recovery code opens it (§10.8), sealed to the binding: gkm's object, which
			// travels in the export as the store holds it
			digest := sha256.Sum256(sealed)
			if self.wrapKey, err = sidecar.GkmRecoveryWrapPath(sidecar.NewId(), sidecar.NewId(), 1, digest[:], digest[:]); err != nil {
				return err
			}
			objects[self.wrapKey] = sealed[:512]
		}
		for key, body := range objects {
			if _, err := store.PutIfNoneMatch(ctx, key, body, nil); err != nil {
				return err
			}
		}
	}
	net.Clock().Advance(time.Second)
	if self.root, err = os.MkdirTemp("", "fs138-"); err != nil {
		return err
	}
	// a schedule that ends early leaves its folder to the Net's end, which removes it on a goroutine of its own
	root := self.root
	context.AfterFunc(net.Context(), func() { os.RemoveAll(root) })
	self.folder, err = sidecar.NewStorageDirFolder(self.root)
	return err
}

// The schedule's last step: the export's folder removed, the finished export with it, so no run leaves a directory
// behind once its process exits.
func (self *fs138World) removeFolder(ctx context.Context, net *Net) error {
	self.written = nil
	return os.RemoveAll(self.root)
}

func (self *fs138World) sign(body []byte) (*bridge.Signed, error) {
	signature := fs138OwnerKey().Sign(sidecar.StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body)
	return &bridge.Signed{Body: body, SignerId: self.world.OwnerSidecarId().Bytes(), Signature: signature, Type: uint32(bridge.SignedType_SIGNED_EVS_STORE_MANIFEST)}, nil
}

func (self *fs138World) export(ctx context.Context, stopAfter int64) (*sidecar.StorageExportResult, error) {
	snapshot, err := self.service.ExportSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer snapshot.Release()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	return sidecar.ExportStorage(runCtx, &sidecar.StorageExportArgs{
		Source: snapshot, Folder: self.folder, Sign: self.sign,
		Progress: func(progress sidecar.StorageExportProgress) {
			if 0 < stopAfter && stopAfter <= progress.ObjectCount {
				cancel()
			}
		},
		Settings: self.service.ExportSettings(),
	})
}

// A killed export, run again after the store moved: the same directory, finished, with no stale object.
func (self *fs138World) exportKilledAndRerun(ctx context.Context, net *Net) error {
	// killed past the recovery wrap, both heads and the first sealed object, in the snapshot's key order
	if _, err := self.export(ctx, 4); !errors.Is(err, context.Canceled) {
		return fmt.Errorf("the killed export: %v", err)
	}
	unfinished := ""
	written := []string{}
	err := self.folder.ListFiles("", func(name string, byteCount int64) error {
		if top, key, found := strings.Cut(name, "/"); found {
			unfinished = top
			written = append(written, key)
		}
		return nil
	})
	if err != nil {
		return err
	}
	// since the kill the store moved: a sealed object the killed run wrote is gone from it
	store, err := self.service.Backend().BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	gone := ""
	for _, key := range written {
		if strings.HasPrefix(key, "log/") {
			gone = key
		}
	}
	if gone == "" {
		return fmt.Errorf("the killed export wrote no sealed object: %v", written)
	}
	if err := store.Delete(ctx, gone); err != nil {
		return err
	}
	result, err := self.export(ctx, 0)
	if err != nil {
		return err
	}
	if result.Directory != unfinished || result.KeptByteCount == 0 {
		return fmt.Errorf("the rerun wrote %s keeping %d bytes, the killed run %s", result.Directory, result.KeptByteCount, unfinished)
	}
	self.directory = result.Directory
	if result.Manifest.GetTip().GetVersion() != self.tip.GetVersion() || len(result.Manifest.GetRepos()) != len(self.repoIds) {
		return fmt.Errorf("the manifest names tip %v and %d repos", result.Manifest.GetTip(), len(result.Manifest.GetRepos()))
	}
	if _, err := os.Stat(filepath.Join(self.root, self.directory, filepath.FromSlash(gone))); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the object the store dropped is still in the export: %v", err)
	}
	if err := self.noStaleObject(ctx); err != nil {
		return err
	}
	self.written, err = self.tree()
	return err
}

// The finished export stays as it was written: no import, refused or taken, and no later step changes a file of it.
func (self *fs138World) exportUnchanged() Invariant {
	return NewInvariant("FS-138 export unchanged", func(ctx context.Context, oracle *Oracle) error {
		if self.written == nil {
			return nil
		}
		tree, err := self.tree()
		if err != nil {
			return err
		}
		if len(tree) != len(self.written) {
			return fmt.Errorf("the export holds %d files, and %d as written", len(tree), len(self.written))
		}
		for path, sum := range self.written {
			if tree[path] != sum {
				return fmt.Errorf("the export's %s changed", path)
			}
		}
		return nil
	})
}

// Every file of the export's directory is its list, its manifest or an object the list names, with its bytes.
func (self *fs138World) noStaleObject(ctx context.Context) error {
	reader, err := sidecar.OpenStorageExportReadOnly(self.folder, self.directory, nil)
	if err != nil {
		return err
	}
	defer reader.Close()
	// the fixture's keys spell themselves as file names
	listed := map[string]bool{
		self.directory + "/" + sidecar.StorageExportListName:     true,
		self.directory + "/" + sidecar.StorageExportManifestName: true,
	}
	err = reader.Objects(ctx, func(object *sidecar.StorageObject) error {
		listed[self.directory+"/"+object.Key] = true
		body, err := reader.Open(ctx, object)
		if err != nil {
			return err
		}
		defer body.Close()
		_, err = io.Copy(io.Discard, body)
		return err
	})
	if err != nil {
		return err
	}
	return filepath.WalkDir(self.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, _ := filepath.Rel(self.root, path)
		if !listed[filepath.ToSlash(relative)] {
			return fmt.Errorf("a stale file %s", relative)
		}
		return nil
	})
}

// CC5's scan of the export's directory: no canary and no key in any file of it.
func (self *fs138World) noCanaryOrKey(ctx context.Context, net *Net) error {
	net.Capture().AddDirectory(sidecartest.PrivacyClassExport, self.root)
	if net.Capture().ItemCount(sidecartest.PrivacyClassExport) == 0 {
		return errors.New("CC5: the scan read nothing of the export")
	}
	if findings := net.Capture().Scan(); len(findings) != 0 {
		return fmt.Errorf("CC5: %d findings, the first %s (%s) in %s", len(findings), findings[0].Needle, findings[0].NeedleKind, findings[0].Source)
	}
	return nil
}

// Every file of the export and its hash.
func (self *fs138World) tree() (map[string][32]byte, error) {
	tree := map[string][32]byte{}
	err := filepath.WalkDir(self.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		tree[path] = sha256.Sum256(content)
		return err
	})
	return tree, err
}

// A damage done to the export, the import refused before any write, and the export put back.
func (self *fs138World) refused(name string, networkId func() sidecar.Id, damage func() (undo func(), err error)) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		undo, err := damage()
		if err != nil {
			return err
		}
		defer undo()
		before, err := self.tree()
		if err != nil {
			return err
		}
		offer, err := sidecar.ImportStorageCheck(ctx, self.folder, &sidecar.StorageExportCheck{NetworkId: networkId()}, nil)
		if !errors.Is(err, sidecar.ErrStorageExportInvalid) || offer != nil {
			return fmt.Errorf("%s: the import took it: %v", name, err)
		}
		after, err := self.tree()
		if err != nil {
			return err
		}
		if len(before) != len(after) {
			return fmt.Errorf("%s: a refused import changed the export", name)
		}
		for path, sum := range before {
			if after[path] != sum {
				return fmt.Errorf("%s: a refused import changed %s", name, path)
			}
		}
		return nil
	}
}

// The largest object file's path.
func (self *fs138World) largest() string {
	largest, size := "", int64(-1)
	directory := filepath.Join(self.root, self.directory)
	filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && filepath.Dir(path) != directory {
			if info, _ := entry.Info(); info != nil && size < info.Size() {
				largest, size = path, info.Size()
			}
		}
		return nil
	})
	return largest
}

func fs138Rewrite(path string, change func([]byte) []byte) (func(), error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, change(bytes.Clone(content)), 0o600); err != nil {
		return nil, err
	}
	return func() { os.WriteFile(path, content, 0o600) }, nil
}

func (self *fs138World) refusals() []*Step {
	own := func() sidecar.Id { return self.world.NetworkId() }
	return []*Step{
		{Actor: "desktop", Action: self.refused("a changed byte", own, func() (func(), error) {
			return fs138Rewrite(self.largest(), func(content []byte) []byte { content[len(content)/2] ^= 1; return content })
		})},
		{Actor: "desktop", Action: self.refused("a missing object", own, func() (func(), error) {
			path := self.largest()
			content, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			return func() { os.WriteFile(path, content, 0o600) }, os.Remove(path)
		})},
		{Actor: "desktop", Action: self.refused("a manifest naming an object it lacks", own, func() (func(), error) {
			// the list names one more object, and the device signs a manifest of that list
			listPath := filepath.Join(self.root, self.directory, sidecar.StorageExportListName)
			manifestPath := filepath.Join(self.root, self.directory, sidecar.StorageExportManifestName)
			undoList, err := fs138Rewrite(listPath, func(content []byte) []byte {
				return append(content, []byte("zz/none 1 "+strings.Repeat("ab", 32)+"\n")...)
			})
			if err != nil {
				return nil, err
			}
			list, err := os.ReadFile(listPath)
			if err != nil {
				return undoList, err
			}
			var signErr error
			undoManifest, err := fs138Rewrite(manifestPath, func(content []byte) []byte {
				_, manifest, err := sidecar.ParseStorageExportManifest(content)
				if err != nil {
					signErr = err
					return content
				}
				listSha256 := sha256.Sum256(list)
				manifest.ObjectsSha256, manifest.ObjectCount = listSha256[:], manifest.GetObjectCount()+1
				body, _ := sidecar.MarshalStorageExportManifest(manifest)
				signed, _ := self.sign(body)
				signedBytes, _ := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
				return signedBytes
			})
			if err == nil {
				err = signErr
			}
			return func() {
				if undoManifest != nil {
					undoManifest()
				}
				undoList()
			}, err
		})},
		{Actor: "desktop", Action: self.refused("a list the manifest does not sign", own, func() (func(), error) {
			return fs138Rewrite(filepath.Join(self.root, self.directory, sidecar.StorageExportListName), func(content []byte) []byte {
				return append(content, []byte("zz/none 1 "+strings.Repeat("ab", 32)+"\n")...)
			})
		})},
		{Actor: "desktop", Action: self.refused("another network's export", sidecar.NewId, func() (func(), error) { return func() {}, nil })},
	}
}

// The lost holder: the store's service closed and its device gone, then a new device's empty store restored whole
// from the export: every object byte-equal to the export's, the log's Genesis, tip and owner key, and every repo with
// its id and head.
func (self *fs138World) restore(ctx context.Context, net *Net) error {
	if err := self.service.Close(); err != nil {
		return err
	}
	offer, err := sidecar.ImportStorageCheck(ctx, self.folder, &sidecar.StorageExportCheck{NetworkId: self.world.NetworkId()}, nil)
	if err != nil {
		return err
	}
	defer offer.Reader.Close()
	service, err := fs138OpenService(net, self.world.NetworkId())
	if err != nil {
		return err
	}
	written, err := offer.RestoreInto(ctx, service.Backend())
	if err != nil {
		return err
	}
	if uint64(written) != offer.Reader.Manifest().GetObjectCount() {
		return fmt.Errorf("the restore wrote %d of %d objects", written, offer.Reader.Manifest().GetObjectCount())
	}
	if again, err := offer.RestoreInto(ctx, service.Backend()); err != nil || again != 0 {
		return fmt.Errorf("the restore run again wrote %d objects: %v", again, err)
	}
	store := mustFirstCluster(service)
	err = offer.Reader.Objects(ctx, func(object *sidecar.StorageObject) error {
		restored, err := store.Get(ctx, object.Key)
		if err != nil {
			return fmt.Errorf("%s not restored: %w", object.Key, err)
		}
		defer restored.Body.Close()
		hash := sha256.New()
		if count, err := io.Copy(hash, restored.Body); err != nil || count != object.ByteCount || !bytes.Equal(hash.Sum(nil), object.Sha256) {
			return fmt.Errorf("%s restored as other bytes: %v", object.Key, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	sequencer := service.ConfigSequencer()
	tip, err := sequencer.Tip(ctx, self.world.NetworkId())
	if err != nil {
		return err
	}
	if !proto.Equal(tip, self.tip) {
		return fmt.Errorf("the restored log stands at %v, the export's at %v", tip, self.tip)
	}
	state, err := sequencer.State(ctx, self.world.NetworkId())
	if err != nil || state == nil {
		return fmt.Errorf("the restored log's state: %v", err)
	}
	if !bytes.Equal(state.IdentityKey(self.world.OwnerSidecarId()), self.world.OwnerIdentityPublicKey()) {
		return errors.New("the restored log names another owner key")
	}
	for _, repo := range offer.Reader.Manifest().GetRepos() {
		repoId, _ := sidecar.IdFromBytes(repo.GetRepoId())
		if len(repo.GetRefs()) != 1 || self.heads[repoId] != repo.GetRefs()[0].GetVersion() {
			return fmt.Errorf("repo %s's refs are %v", repoId, repo.GetRefs())
		}
		if _, err := store.Head(ctx, sidecar.EvsRepoObjectKey(repoId)); err != nil {
			return fmt.Errorf("repo %s not restored: %w", repoId, err)
		}
	}
	if len(offer.Reader.Manifest().GetRepos()) != len(self.repoIds) {
		return fmt.Errorf("%d repos restored of %d", len(offer.Reader.Manifest().GetRepos()), len(self.repoIds))
	}
	// and its keys: the member's RecoveryWrap, which the loop above held to the export's bytes
	if _, err := store.Head(ctx, self.wrapKey); err != nil {
		return fmt.Errorf("the recovery wrap not restored: %w", err)
	}
	return nil
}

func mustFirstCluster(service *sidecar.StorageService) sidecar.BlobCluster {
	cluster, err := service.Backend().BlobStore().FirstCluster()
	if err != nil {
		panic(err)
	}
	return cluster
}

// See the file header.
func Fs138ImportRefusesDamage(net *Net) *Schedule {
	world := newFs138World()
	steps := []*Step{
		{Actor: "desktop", Action: world.setup},
		{Actor: "desktop", Action: world.exportKilledAndRerun},
		{Actor: "check", Action: world.noCanaryOrKey},
	}
	steps = append(steps, world.refusals()...)
	steps = append(steps, &Step{Actor: "desktop", Action: world.removeFolder})
	return &Schedule{
		Id: "FS-138", Steps: steps, Check: []Invariant{world.exportUnchanged()}, Tiers: []Tier{TierT2},
		Refuses: "an import of a damaged export or another network's, before any write",
	}
}

// See the file header.
func Fs138ExportRestores(net *Net) *Schedule {
	world := newFs138World()
	steps := []*Step{
		{Actor: "desktop", Action: world.setup},
		{Actor: "desktop", Action: world.exportKilledAndRerun},
		{Actor: "newDevice", Action: world.restore},
		{Actor: "desktop", Action: world.removeFolder},
	}
	return &Schedule{Id: "FS-138", Steps: steps, Check: []Invariant{world.exportUnchanged()}, Tiers: []Tier{TierT2}}
}
