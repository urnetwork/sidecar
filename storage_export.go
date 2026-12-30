//go:build !sidecar_http && !ios_extension

// `ur storage export` (D-EVS-79; §11.13.1's export; §11.12's export row; owner decision 816): a store's objects as they
// are, sealed by their writers, under <dir>/ur-store-<network_id>-<export_id>/, then the object list, then the
// manifest this device signs (storage_export_manifest.go's layout).
//
//	snapshot  one consistent snapshot: the store's hold is taken (StorageService.ExportSnapshot,
//	          StorageBackend.HoldExport), and the log's tip, every repo/ and every ref's head/ are read from what the
//	          hold froze, as every page of its listing is. GC, purge, drop and shred go on, the hold keeping aside
//	          what they remove until the export is done
//	resume    an export killed before its manifest leaves <dir>/ur-store-<network_id>.<sidecar_id>.resume naming its
//	          directory; that device's next export to that folder, and no other device's, whose export may be running
//	          still, writes into the same directory, only what it lacks: an object
//	          whose file has the snapshot's size and SHA-256 is kept, any other written again whole, and a name the
//	          new snapshot lacks removed first, a killed write's leavings among them, so no stale object stays. A
//	          folder that cannot remove (StorageFolderRemover) gets a new directory each run, and so does one whose
//	          unfinished export somebody exported into since, whose files are not this export's to remove
//	no seal   nothing is sealed again: whoever holds the export sees what §11.5 says a hosted server sees, and the
//	          members' RecoveryWraps travel in it as the store holds them
//	streams   every object is copied a chunk of CopyByteCount at a time, the snapshot is read a page at a time, and the
//	          list hashed as it is written (owner decision 814). The manifest's repos are held whole, within
//	          ManifestMaxByteCount
//	left out  an object that this store's disk doesn't give any more, its header or its bytes, ends no export: it is in neither
//	          the folder nor the list, the manifest names it, and whoever exports hears what it was and of which repository
//	          (storage_unreadable.go). One that an earlier run of the same export wrote whole stays in it. The log's own
//	          objects are needed, and so end the export
//	log       the snapshot's log is replayed whole before anything is written, as an import will replay it, and held
//	          to the tip the manifest names: a log caught half written (an adoption's objects landing) has no export,
//	          and the export run again takes a new snapshot
//	inside    the folder is never an export's own directory, which an import reads as that export and nothing else
//	          (openStorageImportFolder): refused before anything is written there
//	limits    StorageExportSettings, which a holder's service carries in its tuning (StorageServiceTuning.Export), and
//	          the hold's bound in the backend's settings (StorageBackendSettings.ExportHoldMaxCount)
//
// A device whose store another holds, one of its own from before a move being open or not, reads the same snapshot through
// the holder's store routes (storage_export_remote.go):
// an Owner's consented device alone. A hosted store, and an island another device holds, have no export here
// (ErrStorageExportIncomplete). The log's replayed state is held whole, as the log's sequencer holds it
// (storage-log-sequencer's TEAM-M2-22).

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A store this device cannot export from here: a hosted one, another device's island, or one whose holder keeps no
// snapshot for it.
var ErrStorageExportIncomplete = errors.New("storage: this device doesn't hold your network's storage, and the device that holds it gave no copy to export")

// One set of a store's objects that does not change while it is read: a store's snapshot, or an export.
type StorageExportObjects interface {
	// The objects under keyPrefix after the key after, in key order: at most a page of them, the key the next page
	// starts after, and whether more may follow. A page may hold none while more follow.
	List(ctx context.Context, keyPrefix string, after string, limit int) (objects []*StorageObject, next string, more bool, err error)
	// The object at key, nil for none.
	Stat(ctx context.Context, key string) (*StorageObject, error)
	// The object's bytes, checked against its SHA-256 by their end. ErrBlobNotFound for none.
	Open(ctx context.Context, object *StorageObject) (io.ReadCloser, error)
}

// What an export reads: one consistent snapshot of a store.
type StorageExportSource interface {
	StorageExportObjects
	// The store's network.
	NetworkId() Id
	// The SHA-256 of the store's Signed Genesis, which names its log.
	GenesisSha256() []byte
	// The log's tip in the snapshot.
	Tip() *bridge.AuthPin
	// When the snapshot was taken.
	Time() time.Time
}

// An export under way, as the storage screen shows it.
type StorageExportProgress struct {
	ExportId Id
	// What the snapshot has listed so far.
	ObjectCount int64
	ByteCount   int64
	// What this run wrote, the rest already in the folder.
	WrittenByteCount int64
	Done             bool
}

// What ExportStorage is given.
type StorageExportArgs struct {
	Source StorageExportSource
	Folder StorageFolder
	// Signs the manifest's body: the exporting device's identity key, purpose store-export.
	Sign func(body []byte) (*bridge.Signed, error)
	// The exporting device, whose own unfinished export a run goes on with: two devices that write to one folder share
	// no directory there. The zero id names none, for a folder one device alone writes to.
	ExporterId Id
	// Called as the export goes; nil for none.
	Progress func(progress StorageExportProgress)
	// nil for the defaults.
	Settings *StorageExportSettings
}

// A finished export.
type StorageExportResult struct {
	// The export's directory in the folder.
	Directory string
	ExportId  Id
	Manifest  *protocol.EvsStoreManifest
	// The bytes this run wrote, and those the folder already held.
	WrittenByteCount int64
	KeptByteCount    int64
	// What this store's disk didn't give, and isn't in the export; none for an export that has everything.
	LeftOut []*StorageLeftOut
	// The keys of LeftOut's objects, in order.
	LeftOutKeys []string
}

// Writes args.Source to args.Folder: see the file header.
func ExportStorage(ctx context.Context, args *StorageExportArgs) (*StorageExportResult, error) {
	if args == nil || args.Source == nil || args.Folder == nil || args.Sign == nil {
		return nil, errors.New("storage export: a source, a folder and a signer are required")
	}
	settings := storageExportSettingsOrDefault(args.Settings)
	source := args.Source
	networkId := source.NetworkId()
	tip := source.Tip()
	if tip == nil || len(source.GenesisSha256()) != sha256.Size {
		return nil, fmt.Errorf("%w: a store with no log", ErrStorageExportInvalid)
	}
	if _, _, err := readStorageExportManifest(args.Folder, StorageExportManifestName, settings); err == nil {
		// an import holds that export to its own files alone, and the names of this one's would read as objects added to it
		return nil, &StorageRefusalError{Code: StorageRefusalFolder, Message: storageRefusedInsideExport}
	}
	resumeName := storageExportResumeName(networkId, args.ExporterId)
	exportId, resumed, err := storageExportBegin(args.Folder, networkId, resumeName)
	if err != nil {
		return nil, err
	}
	run := &storageExportRun{
		lacked: newStorageCopyUnreadKeys(nil),
		ctx:    ctx, args: args, settings: settings,
		directory: StorageExportDirectoryName(networkId, exportId),
		progress:  StorageExportProgress{ExportId: exportId},
		repos:     newStorageExportRepos(settings),
		chunk:     make([]byte, settings.CopyByteCount),
	}
	if resumed {
		err := run.removeStale()
		if errors.Is(err, errStorageExportHoldsAnother) {
			exportId, err = storageExportNew(args.Folder, resumeName)
			run.directory, run.progress.ExportId = StorageExportDirectoryName(networkId, exportId), exportId
		}
		if err != nil {
			return nil, err
		}
	}
	objectsSha256, objectCount, err := run.objects()
	if err != nil {
		return nil, err
	}
	manifest := &protocol.EvsStoreManifest{
		Format:        StorageExportManifestFormat,
		NetworkId:     networkId.Bytes(),
		GenesisSha256: bytes.Clone(source.GenesisSha256()),
		ExportId:      exportId.Bytes(),
		TimeMs:        source.Time().UnixMilli(),
		Tip:           proto.Clone(tip).(*bridge.AuthPin),
		Repos:         run.repos.sorted(),
		ObjectsSha256: objectsSha256,
		ObjectCount:   objectCount,
		LeftOutKeys:   run.leftOut[:min(len(run.leftOut), storageUnreadNamedMaxCount)],
		LeftOutCount:  uint64(len(run.leftOut)),
	}
	body, err := MarshalStorageExportManifest(manifest)
	if err != nil {
		return nil, err
	}
	signed, err := args.Sign(body)
	if err != nil {
		return nil, err
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, err
	}
	if settings.ManifestMaxByteCount < len(signedBytes) {
		return nil, fmt.Errorf("storage export: a manifest of %d bytes", len(signedBytes))
	}
	if err := storageFolderWrite(args.Folder, run.directory+"/"+StorageExportManifestName, signedBytes); err != nil {
		return nil, err
	}
	if remover, ok := args.Folder.(StorageFolderRemover); ok {
		// one left behind names a finished export, which the next run reads as none to resume
		remover.RemoveFile(resumeName)
	}
	run.progress.Done = true
	run.report()
	return &StorageExportResult{
		Directory: run.directory, ExportId: exportId, Manifest: manifest,
		WrittenByteCount: run.progress.WrittenByteCount, KeptByteCount: run.kept, LeftOut: storageLeftOutOf(run.leftOut),
		LeftOutKeys: run.leftOut,
	}, nil
}

// <dir>/ur-store-<network_id>.<sidecar_id>.resume: the id of the export exporterId has under way in a folder; with no
// exporterId, <dir>/ur-store-<network_id>.resume.
func storageExportResumeName(networkId Id, exporterId Id) string {
	name := StorageExportDirectoryPrefix + networkId.String()
	if exporterId != (Id{}) {
		name += "." + exporterId.String()
	}
	return name + ".resume"
}

// Writes content at name, whole.
func storageFolderWrite(folder StorageFolder, name string, content []byte) error {
	file, err := folder.CreateFile(name)
	if err != nil {
		return err
	}
	defer file.Abort()
	if _, err := file.Write(content); err != nil {
		return err
	}
	return file.Commit()
}

// The export to write: the unfinished one the folder's file resumeName names, resumed, else a new one, which that file
// names from here on where the folder can remove what a resume must.
func storageExportBegin(folder StorageFolder, networkId Id, resumeName string) (exportId Id, resumed bool, err error) {
	if _, removes := folder.(StorageFolderRemover); removes {
		exportId, resumed, err = storageExportUnfinished(folder, networkId, resumeName)
		if err != nil || resumed {
			return exportId, resumed, err
		}
	}
	exportId, err = storageExportNew(folder, resumeName)
	return exportId, false, err
}

// A new export's id, which the folder's file resumeName names where the folder can remove what a resume must.
func storageExportNew(folder StorageFolder, resumeName string) (Id, error) {
	var exportId Id
	if _, err := rand.Read(exportId[:]); err != nil {
		return Id{}, err
	}
	if _, removes := folder.(StorageFolderRemover); removes {
		if err := storageFolderWrite(folder, resumeName, []byte(exportId.String()+"\n")); err != nil {
			return Id{}, err
		}
	}
	return exportId, nil
}

// The unfinished export the folder's resume file names, false for none.
func storageExportUnfinished(folder StorageFolder, networkId Id, resumeName string) (Id, bool, error) {
	file, _, err := folder.OpenFile(resumeName)
	if errors.Is(err, fs.ErrNotExist) {
		return Id{}, false, nil
	}
	if err != nil {
		return Id{}, false, err
	}
	// an id and its line feed
	content, err := io.ReadAll(io.LimitReader(file, 64))
	file.Close()
	if err != nil {
		return Id{}, false, err
	}
	exportId, err := ParseId(strings.TrimSuffix(string(content), "\n"))
	if err != nil {
		// not a resume file of this build's: a new export replaces it
		return Id{}, false, nil
	}
	manifest, _, err := folder.OpenFile(StorageExportDirectoryName(networkId, exportId) + "/" + StorageExportManifestName)
	switch {
	case err == nil:
		// finished, its resume file left by a kill
		manifest.Close()
		return Id{}, false, nil
	case errors.Is(err, fs.ErrNotExist):
		return exportId, true, nil
	}
	return Id{}, false, err
}

// One export's run.
type storageExportRun struct {
	ctx       context.Context
	args      *StorageExportArgs
	settings  *StorageExportSettings
	directory string
	progress  StorageExportProgress
	kept      int64
	repos     *storageExportRepos
	chunk     []byte
	// the keys of the objects that the source's disk didn't give, in order, and what goes with them
	leftOut []string
	lacked  *storageCopyUnreadKeys
}

// Tells the caller where the export stands.
func (self *storageExportRun) report() {
	workProgressed(self.ctx)()
	if self.args.Progress != nil {
		self.args.Progress(self.progress)
	}
}

// Every object of the snapshot into the folder, then the list: its SHA-256 and its lines.
func (self *storageExportRun) objects() ([]byte, uint64, error) {
	source := self.args.Source
	listFile, err := self.args.Folder.CreateFile(self.directory + "/" + StorageExportListName)
	if err != nil {
		return nil, 0, err
	}
	defer listFile.Abort()
	list := NewStorageExportListWriter(listFile)
	for after, more := "", true; more; {
		var objects []*StorageObject
		var next string
		objects, next, more, err = storageListWithUnreadable(self.ctx, source, "", after, self.settings.PageCount)
		if err != nil {
			return nil, 0, err
		}
		for _, object := range objects {
			if !EvsStoreObjectExportable(object.Key) {
				continue
			}
			has, err := self.object(object)
			if err != nil {
				return nil, 0, err
			}
			if !has {
				continue
			}
			if err := list.Add(object); err != nil {
				return nil, 0, err
			}
		}
		if more && next <= after {
			return nil, 0, errors.New("storage export: a listing that does not advance")
		}
		after = next
	}
	if err := listFile.Commit(); err != nil {
		return nil, 0, err
	}
	objectsSha256, objectCount := list.Sum()
	return objectsSha256, objectCount, nil
}

// One object of the snapshot into the folder, unless the folder has it already; and a repo/ or head/ object into the
// manifest's repos. Whether the export has it: false for one that was left out.
func (self *storageExportRun) object(object *StorageObject) (bool, error) {
	name, err := storageExportObjectName(self.directory, object.Key)
	if err != nil {
		return false, err
	}
	if object.Damaged || self.lacked.saysOfLacked(object.Key) {
		// a store believes that a container holds what pidx/ says of it, so that goes with the container
		return false, self.leaveOut(name, object, ErrStorageDamaged)
	}
	has, err := self.folderHas(name, object)
	if err != nil {
		return false, err
	}
	if !has {
		unread, err := self.write(name, object)
		if unread && storageObjectUnreadable(self.ctx, self.args.Source, object, err) {
			return false, self.leaveOut(name, object, err)
		}
		if err != nil {
			return false, err
		}
	}
	err = self.repos.note(self.ctx, self.args.Source, object)
	if storageObjectUnreadable(self.ctx, self.args.Source, object, err) {
		// the export has it whole, and it doesn't read again where it came from
		err = self.repos.note(self.ctx, &storageExportFolderObject{StorageExportObjects: self.args.Source, folder: self.args.Folder, name: name}, object)
	}
	if err != nil {
		return false, err
	}
	self.progress.ObjectCount += 1
	self.progress.ByteCount += object.ByteCount
	if has {
		self.kept += object.ByteCount
	}
	self.report()
	return true, nil
}

// Goes on without object, which the source's disk doesn't give: err, where nothing is made of a store without it. An earlier
// run's file at its name is another object's, and goes.
func (self *storageExportRun) leaveOut(name string, object *StorageObject, err error) error {
	if storageObjectNeeded(self.args.Source.NetworkId(), object.Key) {
		return fmt.Errorf("%w: the log: %w", ErrStorageExportInvalid, err)
	}
	if remover, ok := self.args.Folder.(StorageFolderRemover); ok {
		if file, _, err := self.args.Folder.OpenFile(name); err == nil {
			file.Close()
			if err := remover.RemoveFile(name); err != nil {
				return err
			}
		}
	}
	self.leftOut = append(self.leftOut, object.Key)
	self.lacked.lack(object.Key)
	self.report()
	return nil
}

// One object as the export's folder has it.
type storageExportFolderObject struct {
	StorageExportObjects
	folder StorageFolder
	name   string
}

// The object's file, held to its bytes' digest.
func (self *storageExportFolderObject) Open(ctx context.Context, object *StorageObject) (io.ReadCloser, error) {
	file, _, err := self.folder.OpenFile(self.name)
	if err != nil {
		return nil, err
	}
	return &storageExportRemoteBody{body: file, object: object, hash: sha256.New()}, nil
}

// Whether the folder's file at name is object's, by size and SHA-256.
func (self *storageExportRun) folderHas(name string, object *StorageObject) (bool, error) {
	file, byteCount, err := self.args.Folder.OpenFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer file.Close()
	if byteCount != object.ByteCount {
		return false, nil
	}
	hash := sha256.New()
	if _, err := io.CopyBuffer(struct{ io.Writer }{Writer: hash}, struct{ io.Reader }{Reader: io.LimitReader(file, byteCount+1)}, self.chunk); errors.Is(err, ErrStorageDamaged) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	return bytes.Equal(hash.Sum(nil), object.Sha256), nil
}

// A file's writer, each of its writes told as progress.
type storageExportWriter struct {
	io.Writer
	progressed func()
}

// Writes through and reports progress when bytes went out.
func (self *storageExportWriter) Write(data []byte) (int, error) {
	count, err := self.Writer.Write(data)
	if 0 < count {
		self.progressed()
	}
	return count, err
}

// A reader that keeps the error that ended it.
type storageExportBodyReader struct {
	body io.Reader
	err  error
}

// Reads through.
func (self *storageExportBodyReader) Read(p []byte) (int, error) {
	count, err := self.body.Read(p)
	if err != nil && err != io.EOF {
		self.err = err
	}
	return count, err
}

// Copies object from the snapshot to name, whole or not at all. unread: it was the snapshot that didn't give it, and not the
// folder that didn't take it.
func (self *storageExportRun) write(name string, object *StorageObject) (unread bool, err error) {
	body, err := self.args.Source.Open(self.ctx, object)
	if err != nil {
		return true, err
	}
	defer body.Close()
	file, err := self.args.Folder.CreateFile(name)
	if errors.Is(err, ErrStorageExportReadOnly) {
		// the folder is the store's own objects (storage_copy_back.go), and this one was no object there
		if _, readErr := io.Copy(io.Discard, body); readErr != nil {
			return true, readErr
		}
	}
	if err != nil {
		return false, err
	}
	defer file.Abort()
	reader := &storageExportBodyReader{body: body}
	count, err := io.CopyBuffer(&storageExportWriter{Writer: file, progressed: workProgressed(self.ctx)}, reader, self.chunk)
	if err != nil {
		return reader.err != nil, err
	}
	if count != object.ByteCount {
		return true, fmt.Errorf("%w: %s cut short", ErrStorageDamaged, storageCopyFamily(object.Key))
	}
	if err := file.Commit(); err != nil {
		return false, err
	}
	self.progress.WrittenByteCount += count
	return false, nil
}

// Ends a pass over the folder once it has gathered its names.
var errStorageExportStalePage = errors.New("storage export: a page of stale names")

// The unfinished export's directory holds an export of its own, which is no leaving of this one's.
var errStorageExportHoldsAnother = errors.New("storage export: another export stands in the unfinished one's directory")

// Removes every file of the export's directory the snapshot has no object for: one a killed earlier run wrote of a key
// since gone, or left half written. The list and the manifest stay. StaleCount names a pass, until a pass finds none.
// errStorageExportHoldsAnother where another export stands there, none of whose files is removed.
func (self *storageExportRun) removeStale() error {
	remover, ok := self.args.Folder.(StorageFolderRemover)
	if !ok {
		return errors.New("storage export: a resume in a folder that cannot remove")
	}
	for {
		stale := []string{}
		err := self.args.Folder.ListFiles(self.directory, func(name string, byteCount int64) error {
			if err := self.ctx.Err(); err != nil {
				return err
			}
			if name == self.directory+"/"+StorageExportListName || name == self.directory+"/"+StorageExportManifestName {
				return nil
			}
			if strings.HasPrefix(name, self.directory+"/"+StorageExportDirectoryPrefix) {
				return errStorageExportHoldsAnother
			}
			if key, ok := storageExportObjectKey(self.directory, name); ok && EvsStoreObjectExportable(key) {
				object, err := self.args.Source.Stat(self.ctx, key)
				var unreadable *storageUnreadableError
				if err != nil && !errors.As(err, &unreadable) {
					return err
				}
				if object != nil {
					return nil
				}
			}
			stale = append(stale, name)
			if self.settings.StaleCount <= len(stale) {
				return errStorageExportStalePage
			}
			return nil
		})
		if err != nil && !errors.Is(err, errStorageExportStalePage) {
			return err
		}
		for _, name := range stale {
			if err := remover.RemoveFile(name); err != nil {
				return err
			}
		}
		if err == nil {
			return nil
		}
	}
}

// head/<repo>/<ref>, each id as §11.8's keys write it.
const storageExportHeadKeyPrefix = "head/"

// idx/<repo>/<ref>/<epoch>/<tokens>.e, and the root's idx/<repo>/<ref>/<epoch>.e, the epoch in decimal with leading
// zeros (§11.7's keys row).
const storageExportEntryKeyPrefix = "idx/"

// What a manifest's ref costs it at most: its id, version and chain with their tags.
const storageExportRefMaxByteCount = 64

// A store's repos and each ref's head, gathered from its repo/ and head/ objects as they pass: what an export's
// manifest names, and what an import holds the manifest to.
type storageExportRepos struct {
	settings *StorageExportSettings
	repos    map[Id]*protocol.EvsStoreManifestRepo
	refCount int
	// The current epoch of each ref whose head lists path-epoch sources, by "<repo>/<ref>" as the keys write them.
	// Every entry of that epoch has a state (evsservice's entry.go).
	sourcedEpochs map[string]uint64
	// How many entries lack the state their head's sources call for, which no store writes: an export with one was
	// made without the states.
	unstatedCount int
}

// An empty gathering.
func newStorageExportRepos(settings *StorageExportSettings) *storageExportRepos {
	return &storageExportRepos{settings: settings, repos: map[Id]*protocol.EvsStoreManifestRepo{}, sourcedEpochs: map[string]uint64{}}
}

// Reads object where it is a repo/ or a head/: the repo's kind, or a ref's (version, C_v). An index entry is held to its
// head, which comes before it in the keys' order. Any other key is nothing here.
func (self *storageExportRepos) note(ctx context.Context, objects StorageExportObjects, object *StorageObject) error {
	repoKey, isRepo := strings.CutPrefix(object.Key, EvsRepoObjectKeyPrefix)
	headKey, isHead := strings.CutPrefix(object.Key, storageExportHeadKeyPrefix)
	if entryKey, isEntry := strings.CutPrefix(object.Key, storageExportEntryKeyPrefix); isEntry {
		if object.EntryState == "" && self.entrySourced(entryKey) {
			self.unstatedCount += 1
		}
		return nil
	}
	var repoId, refId Id
	var ok bool
	switch {
	case isRepo:
		repoId, ok = parseStorageExportKeyId(repoKey)
	case isHead:
		repoPart, refPart, found := strings.Cut(headKey, "/")
		if found {
			repoId, ok = parseStorageExportKeyId(repoPart)
		}
		if ok {
			refId, ok = parseStorageExportKeyId(refPart)
		}
	}
	if !ok {
		return nil
	}
	if int64(self.settings.HeadMaxByteCount) < object.ByteCount {
		return fmt.Errorf("%w: %s of %d bytes", ErrStorageExportInvalid, object.Key, object.ByteCount)
	}
	body, err := objects.Open(ctx, object)
	if err != nil {
		return err
	}
	content, err := io.ReadAll(io.LimitReader(body, object.ByteCount+1))
	body.Close()
	if err != nil {
		return err
	}
	if isRepo {
		repoObject, err := ParseEvsRepoObject(repoId, content)
		if err != nil {
			return fmt.Errorf("%w: %s: %w", ErrStorageExportInvalid, object.Key, err)
		}
		self.repo(repoId).Kind = repoObject.GetKind()
		return nil
	}
	head := &protocol.EvsHead{}
	if err := proto.Unmarshal(content, head); err != nil {
		return fmt.Errorf("%w: %s does not parse", ErrStorageExportInvalid, object.Key)
	}
	self.refCount += 1
	if 0 < len(head.GetPathEpoch().GetSources()) {
		self.sourcedEpochs[headKey] = head.GetPathEpoch().GetCurrent()
	}
	if self.settings.ManifestMaxByteCount < self.refCount*storageExportRefMaxByteCount {
		return fmt.Errorf("%w: more refs than a format %d manifest holds", ErrStorageExportInvalid, StorageExportManifestFormat)
	}
	repo := self.repo(repoId)
	repo.Refs = append(repo.Refs, &protocol.EvsStoreManifestRef{
		RefId: refId.Bytes(), Version: head.GetVersion(), Chain: bytes.Clone(head.GetChain()),
	})
	return nil
}

// Whether the entry at idx/<entryKey> is of the current epoch of a ref whose head lists sources.
func (self *storageExportRepos) entrySourced(entryKey string) bool {
	parts := strings.SplitN(entryKey, "/", 4)
	if len(parts) < 3 {
		return false
	}
	current, ok := self.sourcedEpochs[parts[0]+"/"+parts[1]]
	if !ok {
		return false
	}
	epoch, err := strconv.ParseUint(strings.TrimSuffix(parts[2], ".e"), 10, 64)
	return err == nil && epoch == current
}

// repoId's entry, made at its first object.
func (self *storageExportRepos) repo(repoId Id) *protocol.EvsStoreManifestRepo {
	repo := self.repos[repoId]
	if repo == nil {
		repo = &protocol.EvsStoreManifestRepo{RepoId: repoId.Bytes()}
		self.repos[repoId] = repo
	}
	return repo
}

// Every repo by repo_id ascending, each ref by ref_id ascending.
func (self *storageExportRepos) sorted() []*protocol.EvsStoreManifestRepo {
	repos := []*protocol.EvsStoreManifestRepo{}
	for _, repo := range self.repos {
		slices.SortFunc(repo.Refs, func(a *protocol.EvsStoreManifestRef, b *protocol.EvsStoreManifestRef) int {
			return bytes.Compare(a.GetRefId(), b.GetRefId())
		})
		repos = append(repos, repo)
	}
	slices.SortFunc(repos, func(a *protocol.EvsStoreManifestRepo, b *protocol.EvsStoreManifestRepo) int {
		return bytes.Compare(a.GetRepoId(), b.GetRepoId())
	})
	return repos
}

// The id a key part spells as EvsKeyId writes it, false for any other part.
func parseStorageExportKeyId(part string) (Id, bool) {
	var id Id
	if len(part) != 2*len(id) || strings.ToLower(part) != part {
		return Id{}, false
	}
	if _, err := hex.Decode(id[:], []byte(part)); err != nil {
		return Id{}, false
	}
	return id, true
}

// A set of objects as a cluster no call changes: what the log's own reader replays an export's or a snapshot's log
// from. Every write is refused.
type storageExportCluster struct {
	objects  StorageExportObjects
	settings *StorageExportSettings
	time     time.Time
}

var _ BlobCluster = (*storageExportCluster)(nil)

// A write to a snapshot or to an export, which are read only.
var ErrStorageExportReadOnly = errors.New("storage: an export is read only")

// objects as a read-only cluster, its objects stamped at.
func newStorageExportCluster(objects StorageExportObjects, settings *StorageExportSettings, at time.Time) BlobCluster {
	return &storageExportCluster{objects: objects, settings: storageExportSettingsOrDefault(settings), time: at}
}

// "export".
func (self *storageExportCluster) ClusterId() string {
	return "export"
}

// A local store's request deadline.
func (self *storageExportCluster) RequestTimeout() time.Duration {
	return DefaultStorageBackendSettings().RequestTimeout
}

// False: nothing is collected from an export.
func (self *storageExportCluster) SettlePassed() bool {
	return false
}

// Refused.
func (self *storageExportCluster) PutIfNoneMatch(ctx context.Context, key string, body []byte, options *BlobPutOptions) (string, error) {
	return "", ErrStorageExportReadOnly
}

// Refused.
func (self *storageExportCluster) PutIfMatch(ctx context.Context, key string, etag string, body []byte, options *BlobPutOptions) (string, error) {
	return "", ErrStorageExportReadOnly
}

// Refused.
func (self *storageExportCluster) PutStream(ctx context.Context, key string, body io.Reader, byteCount int64, checksumSha256 []byte) (string, error) {
	return "", ErrStorageExportReadOnly
}

// Refused.
func (self *storageExportCluster) Delete(ctx context.Context, key string) error {
	return ErrStorageExportReadOnly
}

// An object as a cluster describes it, its SHA-256 its ETag.
func (self *storageExportCluster) info(object *StorageObject) BlobInfo {
	return BlobInfo{Key: object.Key, ByteCount: object.ByteCount, Etag: hex.EncodeToString(object.Sha256), LastModified: self.time}
}

// The object at key, ErrBlobNotFound for none.
func (self *storageExportCluster) stat(ctx context.Context, key string) (*StorageObject, error) {
	object, err := self.objects.Stat(ctx, key)
	if err != nil {
		return nil, err
	}
	if object == nil {
		return nil, ErrBlobNotFound
	}
	return object, nil
}

// Describes the object at key.
func (self *storageExportCluster) Head(ctx context.Context, key string) (*BlobInfo, error) {
	object, err := self.stat(ctx, key)
	if err != nil {
		return nil, err
	}
	info := self.info(object)
	return &info, nil
}

// Opens the whole object at key.
func (self *storageExportCluster) Get(ctx context.Context, key string) (*BlobObject, error) {
	object, err := self.stat(ctx, key)
	if err != nil {
		return nil, err
	}
	body, err := self.objects.Open(ctx, object)
	if err != nil {
		return nil, err
	}
	return &BlobObject{BlobInfo: self.info(object), Body: body}, nil
}

// Opens byteCount bytes of the object at key from offset, fewer where it ends.
func (self *storageExportCluster) GetRange(ctx context.Context, key string, offset int64, byteCount int64) (*BlobObject, error) {
	object, err := self.stat(ctx, key)
	if err != nil {
		return nil, err
	}
	if offset < 0 || byteCount <= 0 || object.ByteCount <= offset {
		return nil, ErrBlobRange
	}
	body, err := self.objects.Open(ctx, object)
	if err != nil {
		return nil, err
	}
	if _, err := io.CopyBuffer(io.Discard, struct{ io.Reader }{Reader: io.LimitReader(body, offset)}, make([]byte, self.settings.CopyByteCount)); err != nil {
		body.Close()
		return nil, err
	}
	part := &storageExportPart{Reader: io.LimitReader(body, min(byteCount, object.ByteCount-offset)), body: body}
	return &BlobObject{BlobInfo: self.info(object), Body: part}, nil
}

// A part of an object's body.
type storageExportPart struct {
	io.Reader
	body io.Closer
}

// Closes the object.
func (self *storageExportPart) Close() error {
	return self.body.Close()
}

// Keys under keyPrefix after startAfter, at most limit of them, and whether more follow.
func (self *storageExportCluster) List(ctx context.Context, keyPrefix string, startAfter string, limit int) ([]*BlobInfo, bool, error) {
	if limit <= 0 {
		return nil, false, fmt.Errorf("a list limit of %d", limit)
	}
	for after := startAfter; ; {
		objects, next, more, err := self.objects.List(ctx, keyPrefix, after, limit)
		if err != nil {
			return nil, false, err
		}
		if limit < len(objects) {
			objects, more = objects[:limit], true
		}
		if 0 < len(objects) || !more {
			infos := make([]*BlobInfo, len(objects))
			for i, object := range objects {
				info := self.info(object)
				infos[i] = &info
			}
			return infos, more, nil
		}
		if next <= after {
			return nil, false, errors.New("storage export: a listing that does not advance")
		}
		after = next
	}
}

// A store's frozen objects while an export reads them: the backend's own hold (StorageExportHold), or the one another
// device's store keeps for this device (storage_export_remote.go).
type StorageExportFrozen interface {
	StorageExportObjects
	// When it was taken, by the holder's clock.
	Time() time.Time
	// Ends it.
	Release()
}

// One store's snapshot as an export reads it: its frozen objects, and the store's Genesis and its log's tip as they
// froze. Release it once the export is done.
type StorageExportSnapshot struct {
	StorageExportFrozen
	networkId Id
	genesis   []byte
	tip       *bridge.AuthPin
	// the verified state at the tip
	state *ConfigState
}

// The snapshot a hold on networkId's store froze: its Genesis's SHA-256 from the log's entry 0, which holds the Signed
// Genesis as received, and the tip by the log's own reader over the frozen objects, which must replay whole to that
// tip, as an import replays them (the file header's log). A store with no log has no export. settings nil is the
// defaults.
func NewStorageExportSnapshot(ctx context.Context, networkId Id, hold StorageExportFrozen, settings *StorageExportSettings) (*StorageExportSnapshot, error) {
	genesis, err := hold.Stat(ctx, ConfigEntryKey(networkId, 0))
	if err != nil {
		return nil, err
	}
	if genesis == nil {
		return nil, fmt.Errorf("%w: a store whose log has no Genesis", ErrStorageExportInvalid)
	}
	tip, state, err := storageExportLog(ctx, networkId, newStorageExportCluster(hold, settings, hold.Time()))
	if err != nil {
		return nil, err
	}
	return &StorageExportSnapshot{StorageExportFrozen: hold, networkId: networkId, genesis: genesis.Sha256, tip: tip, state: state}, nil
}

// The log a set of objects holds for networkId, replayed by the log's own reader under this build's keyless rules:
// the tip the objects list and the verified state at it. ErrStorageExportInvalid for no log, one that does not replay,
// and one that replays short of the tip its objects list.
func storageExportLog(ctx context.Context, networkId Id, cluster BlobCluster) (*bridge.AuthPin, *ConfigState, error) {
	settings := DefaultConfigSequencerSettings()
	settings.Verifier = ConfigLogSettingsWithSpendCheck(settings.Verifier)
	sequencer := NewConfigSequencer(cluster, settings, nil)
	fail := func(err error) (*bridge.AuthPin, *ConfigState, error) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		}
		if errors.Is(err, ErrStorageExportHoldLost) {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: the log: %w", ErrStorageExportInvalid, err)
	}
	tip, err := sequencer.Tip(ctx, networkId)
	if err != nil {
		return fail(err)
	}
	if tip == nil {
		return nil, nil, fmt.Errorf("%w: a log that holds nothing", ErrStorageExportInvalid)
	}
	state, err := sequencer.State(ctx, networkId)
	if err != nil {
		return fail(err)
	}
	if state == nil {
		return nil, nil, fmt.Errorf("%w: no log", ErrStorageExportInvalid)
	}
	if pin := state.Pin(); pin.GetVersion() != tip.GetVersion() || !bytes.Equal(pin.GetChain(), tip.GetChain()) {
		return nil, nil, fmt.Errorf("%w: the log replays to %d and its objects list %d", ErrStorageExportInvalid, pin.GetVersion(), tip.GetVersion())
	}
	return tip, state, nil
}

// The store's network.
func (self *StorageExportSnapshot) NetworkId() Id {
	return self.networkId
}

// The SHA-256 of the store's Signed Genesis.
func (self *StorageExportSnapshot) GenesisSha256() []byte {
	return self.genesis
}

// The log's tip in the snapshot.
func (self *StorageExportSnapshot) Tip() *bridge.AuthPin {
	return self.tip
}

// Whether another device holds the network's store in use. A store may be open here all the same, and is no export of the
// network's then: the one this device held before a move, whose files are freed since the other device has them, or the one
// that files still arrive in.
func (self *Sidecar) storageHeldByAnother() bool {
	identity, ref := self.currentIdentity(), self.CurrentStore().Ref()
	return identity != nil && ref.Mode == StorageModeNetwork && ref.HolderId != nil && *ref.HolderId != identity.SidecarId
}

// `ur storage export` and the storage screen's export (a plain act: it changes no store): the network's store in use, this
// device's own or on an Owner's consented device the one another holds, into folder, its manifest signed by this device's
// identity key. See the file header.
func (self *Sidecar) StorageExport(ctx context.Context, folder StorageFolder, progress func(StorageExportProgress)) (*StorageExportResult, error) {
	if folder == nil {
		return nil, errors.New("storage export: a folder is required")
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	sign := func(body []byte) (*bridge.Signed, error) {
		return self.Sign(StorageExportManifestPurpose, bridge.SignedType_SIGNED_EVS_STORE_MANIFEST, body, nil)
	}
	ctx, release := self.holdOpen(ctx)
	defer release()
	if storage := self.storageComponent(); storage != nil && !self.storageHeldByAnother() {
		service, err := storage.heldSettled(ctx)
		if err != nil {
			return nil, err
		}
		for again := true; service != nil; again = false {
			result, err := service.Export(ctx, &StorageHeldExportArgs{
				Folder: folder, ExporterId: identity.SidecarId, Sign: sign, Progress: progress,
			})
			if err == nil {
				self.nameStorageLeftOut(result.LeftOut)
				return result, nil
			}
			if !again || ctx.Err() != nil || storage.held() == service || self.storageHeldByAnother() {
				return nil, err
			}
			// the store closed under the export to open again, as it does where this device is named the network's holder:
			// the one open now goes on in the same directory
			next, settledErr := storage.heldSettled(ctx)
			if settledErr != nil || next == nil {
				return nil, err
			}
			service = next
		}
	}
	snapshot, err := self.remoteExportSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer snapshot.Release()
	result, err := ExportStorage(ctx, &StorageExportArgs{
		Source: snapshot, Folder: folder, ExporterId: identity.SidecarId, Sign: sign, Progress: progress,
	})
	if err == nil {
		self.nameStorageLeftOut(result.LeftOut)
	}
	return result, err
}
