//go:build !sidecar_http && !ios_extension

// `ur storage import` (D-EVS-79; §11.13.1's import; owner decision 816): an export checked whole before any write, then
// offered as a migration source.
//
//	check     the manifest's format and network id (another network's export is refused); every object the list
//	          names read whole and held to its size and SHA-256 (a changed byte, a missing object, a list naming an
//	          object the export lacks); no object beside them that the list does not name, a file no key spells, as an
//	          operating system leaves on a disk, aside; the list's own SHA-256 and line count against the manifest's;
//	          the manifest's
//	          repos and refs against the export's repo/ and head/ objects; then the export's own log, replayed by the
//	          log's reader over the export: its Genesis the one the manifest names, the one this device anchors on
//	          (SidecarAnchor) and this device's log's where it holds either, its tip the manifest's, and the
//	          manifest's signature under the identity key that log admits for its signer, who isn't parked there, and
//	          may be removed: it exports what it kept. Any failure is ErrStorageExportInvalid, and nothing has been written
//	folder    the folder that holds the export, the newest of the network's where it holds several, or the export's own
//	          directory, which is what an export names as it ends and the way to an older one (openStorageImportFolder)
//	read-only OpenStorageExportReadOnly opens and lists and calls nothing else of its folder: no lock file, nothing
//	          written, so an import never changes the export it reads
//	offer     a checked export is a migration source. A whole move into a new holder, which continues its log, is
//	          StorageImportOffer.RestoreInto: every object at its key, create-once and held to its SHA-256, into a
//	          store that holds nothing else, so a rerun after a kill writes what it lacks. The repos of a store
//	          restored so move into one with a log of its own by the migration engine (storage_restore_merge.go)
//	raw       what lands so has the day of the restoring and pidx/ before the segments it names, so the store is marked
//	          from before the first object to the end of the run that brings the last (MarkRaw, storage_backend_raw.go):
//	          no nightly job judges any of it by its date. A recovery goes on with it while devices bring the rest
//	picked    what the person picks may be the folder around the export, the export's own directory or the parts a browser
//	          saves it as (storage_import_folder.go)
//	progress  a check and a restore say how many of the export's bytes they are through (StorageImportProgress)
//	erasures  an export keeps the keys an erasure after it destroyed, so every device sends again each ERASE it holds
//	          that the export predates (storage_import_residual.go)
//
// Only a person's confirmed act imports (storage.import is a Confirm method; never hook or mcp mode).
//
// Where the export comes back: storage_restore.go, on a device that keeps an island of its own,
// storage_restore_merge.go, on one that uses the network's store, and storage_recover_alone_run.go, on one that takes the
// network's store alone.
//
// An index entry's state, which decides what a path reads as while its head lists path-epoch sources, comes back with
// the entry. An object's other metadata is the holder's and no part of an export, so a restored slot has no origin: no
// statement takes such a slot over and evacuation never deletes it, the closed direction (evsservice's slot_origin.go).
//
// The restore itself raises no migration's bar, since it runs before any move of the engine's is recorded: it shows its
// own progress.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An export opened read-only: see the file header. Close it once done. Safe for concurrent use.
type StorageExportReader struct {
	folder    StorageFolder
	directory string
	signed    *bridge.Signed
	manifest  *protocol.EvsStoreManifest
	settings  *StorageExportSettings
	networkId Id
	// Whether the whole check passed (VerifyStorageExport), and how many index entries it found without the state
	// their head's path-epoch sources call for. Set before the reader is handed out.
	isChecked     bool
	unstatedCount int
	// The export's log at its tip, once checked. Read-only.
	state *ConfigState
	// what the list says its objects hold, once checked
	byteCount int64

	cursorLock sync.Mutex
	// the list, open where the last page ended, for the page after it
	cursor *storageExportCursor
}

var _ StorageExportObjects = (*StorageExportReader)(nil)

// The list of an export, read up to a key.
type storageExportCursor struct {
	keyPrefix string
	after     string
	file      io.Closer
	list      *StorageExportListReader
	// an object read past a page's end
	pending *StorageObject
}

// Opens the export in directory of folder: its manifest parsed and held to the directory's name, and nothing else
// checked. Nothing is written.
func OpenStorageExportReadOnly(folder StorageFolder, directory string, settings *StorageExportSettings) (*StorageExportReader, error) {
	if folder == nil {
		return nil, errors.New("storage import: a folder is required")
	}
	settings = storageExportSettingsOrDefault(settings)
	networkId, exportId, ok := ParseStorageExportDirectoryName(directory)
	if !ok {
		return nil, fmt.Errorf("%w: %q is no export's directory", ErrStorageExportInvalid, directory)
	}
	signed, manifest, err := readStorageExportManifest(folder, directory+"/"+StorageExportManifestName, settings)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(manifest.GetNetworkId(), networkId[:]) || !bytes.Equal(manifest.GetExportId(), exportId[:]) {
		return nil, fmt.Errorf("%w: a manifest of another export than its directory names", ErrStorageExportInvalid)
	}
	return &StorageExportReader{
		folder: folder, directory: directory, signed: signed, manifest: manifest, settings: settings, networkId: networkId,
	}, nil
}

// The manifest at name in folder, parsed and nothing more.
func readStorageExportManifest(folder StorageFolder, name string, settings *StorageExportSettings) (*bridge.Signed, *protocol.EvsStoreManifest, error) {
	file, byteCount, err := folder.OpenFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: no manifest", ErrStorageExportInvalid)
	}
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	if int64(settings.ManifestMaxByteCount) < byteCount {
		return nil, nil, fmt.Errorf("%w: a manifest of %d bytes", ErrStorageExportInvalid, byteCount)
	}
	signedBytes, err := io.ReadAll(io.LimitReader(file, int64(settings.ManifestMaxByteCount)+1))
	if err != nil {
		return nil, nil, err
	}
	return ParseStorageExportManifest(signedBytes)
}

// Whether the folder an import was given is the export's own directory (openStorageImportFolder).
func (self *StorageExportReader) IsItsFolder() bool {
	_, itself := self.folder.(*storageImportItself)
	return itself
}

// The export's directory in its folder.
func (self *StorageExportReader) Directory() string {
	return self.directory
}

// The manifest's body. The caller must not change it.
func (self *StorageExportReader) Manifest() *protocol.EvsStoreManifest {
	return self.manifest
}

// The Signed manifest. The caller must not change it.
func (self *StorageExportReader) Signed() *bridge.Signed {
	return self.signed
}

// The export's network.
func (self *StorageExportReader) NetworkId() Id {
	return self.networkId
}

// When the export's snapshot was taken, by its manifest.
func (self *StorageExportReader) Time() time.Time {
	return time.UnixMilli(self.manifest.GetTimeMs()).UTC()
}

// What the export's objects hold together, 0 before the whole check.
func (self *StorageExportReader) ByteCount() int64 {
	return self.byteCount
}

// Closes what the reader holds open of the export.
func (self *StorageExportReader) Close() {
	self.cursorLock.Lock()
	cursor := self.cursor
	self.cursor = nil
	self.cursorLock.Unlock()
	if cursor != nil {
		cursor.file.Close()
	}
}

// The list, opened at its start.
func (self *StorageExportReader) openList() (io.ReadCloser, *StorageExportListReader, error) {
	file, _, err := self.folder.OpenFile(self.directory + "/" + StorageExportListName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: no object list", ErrStorageExportInvalid)
	}
	if err != nil {
		return nil, nil, err
	}
	return file, NewStorageExportListReader(file, self.settings), nil
}

// Visits every object the list names, in key order, then holds the list to the manifest: its SHA-256 and line count.
func (self *StorageExportReader) Objects(ctx context.Context, visit func(object *StorageObject) error) error {
	file, list, err := self.openList()
	if err != nil {
		return err
	}
	defer file.Close()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		object, err := list.Next()
		if err == io.EOF {
			return list.Check(self.manifest)
		}
		if err != nil {
			return err
		}
		if err := visit(object); err != nil {
			return err
		}
	}
}

// The objects the list names under keyPrefix after the key after: see StorageExportObjects. Each page reads on where
// the page before it ended, so paging through the list reads it once. The page that reaches the list's end holds the
// whole list to the manifest, as Objects does.
func (self *StorageExportReader) List(ctx context.Context, keyPrefix string, after string, limit int) (objects []*StorageObject, next string, more bool, err error) {
	if limit <= 0 {
		return nil, "", false, fmt.Errorf("a list limit of %d", limit)
	}
	self.cursorLock.Lock()
	cursor := self.cursor
	self.cursor = nil
	self.cursorLock.Unlock()
	if cursor != nil && (cursor.keyPrefix != keyPrefix || cursor.after != after) {
		cursor.file.Close()
		cursor = nil
	}
	if cursor == nil {
		file, list, err := self.openList()
		if err != nil {
			return nil, "", false, err
		}
		cursor = &storageExportCursor{keyPrefix: keyPrefix, file: file, list: list}
	}
	objects = []*StorageObject{}
	next = after
	for {
		if err := ctx.Err(); err != nil {
			cursor.file.Close()
			return nil, "", false, err
		}
		object := cursor.pending
		cursor.pending = nil
		if object == nil {
			object, err = cursor.list.Next()
			if err == io.EOF {
				// a list changed since the whole check: what a restore wrote by it is never marked restored
				if err := cursor.list.Check(self.manifest); err != nil {
					cursor.file.Close()
					return nil, "", false, err
				}
				break
			}
			if err != nil {
				cursor.file.Close()
				return nil, "", false, err
			}
		}
		if !strings.HasPrefix(object.Key, keyPrefix) {
			if keyPrefix < object.Key {
				// sorted: past every key under the prefix
				break
			}
			continue
		}
		if object.Key <= after {
			continue
		}
		if len(objects) == limit {
			cursor.pending, more = object, true
			break
		}
		objects = append(objects, object)
		next = object.Key
	}
	if !more {
		cursor.file.Close()
		return objects, next, false, nil
	}
	cursor.after = next
	self.cursorLock.Lock()
	replaced := self.cursor
	self.cursor = cursor
	self.cursorLock.Unlock()
	if replaced != nil {
		replaced.file.Close()
	}
	return objects, next, true, nil
}

// The object the export has a file for at key, nil for none: its size alone, and no SHA-256, which only the list names
// and the whole check holds each file to.
func (self *StorageExportReader) Stat(ctx context.Context, key string) (*StorageObject, error) {
	name, err := storageExportObjectName(self.directory, key)
	if err != nil {
		return nil, nil
	}
	file, byteCount, err := self.folder.OpenFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	file.Close()
	return &StorageObject{Key: key, ByteCount: byteCount}, nil
}

// The object's bytes from its file, held to object's size at once and to its SHA-256, where it names one, by their end:
// ErrStorageExportInvalid for a file that is missing, of another size or of other bytes.
func (self *StorageExportReader) Open(ctx context.Context, object *StorageObject) (io.ReadCloser, error) {
	name, err := storageExportObjectName(self.directory, object.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStorageExportInvalid, err)
	}
	file, byteCount, err := self.folder.OpenFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s is missing", ErrStorageExportInvalid, object.Key)
	}
	if err != nil {
		return nil, err
	}
	if byteCount != object.ByteCount {
		file.Close()
		return nil, fmt.Errorf("%w: %s is %d bytes, not %d", ErrStorageExportInvalid, object.Key, byteCount, object.ByteCount)
	}
	return &storageExportBody{ctx: ctx, file: file, key: object.Key, remaining: byteCount, hash: sha256.New(), sha256: object.Sha256}, nil
}

// An export's object being read: its bytes, hashed as they go.
type storageExportBody struct {
	ctx       context.Context
	file      io.ReadCloser
	key       string
	remaining int64
	hash      hash.Hash
	// what the bytes must hash to, nil where nothing names it
	sha256 []byte
}

// Reads on, the object's end only once its bytes are the ones the list names.
func (self *storageExportBody) Read(p []byte) (int, error) {
	if err := self.ctx.Err(); err != nil {
		return 0, err
	}
	if self.remaining == 0 {
		if self.sha256 != nil && !bytes.Equal(self.hash.Sum(nil), self.sha256) {
			return 0, fmt.Errorf("%w: %s is not the bytes its list names", ErrStorageExportInvalid, self.key)
		}
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	count, err := self.file.Read(p[:min(int64(len(p)), self.remaining)])
	self.hash.Write(p[:count])
	self.remaining -= int64(count)
	switch {
	case 0 < count:
		workProgressed(self.ctx)()
		// an error after some bytes comes back at the next read
		return count, nil
	case err == io.EOF || err == nil:
		return 0, fmt.Errorf("%w: %s is cut short", ErrStorageExportInvalid, self.key)
	}
	return 0, err
}

// Closes the object's file.
func (self *storageExportBody) Close() error {
	return self.file.Close()
}

// What an import holds an export to.
type StorageExportCheck struct {
	// The importing device's network. Required.
	NetworkId Id
	// The Genesis this device's own log starts at; nil where it holds none yet.
	Genesis *bridge.Genesis
	// That Genesis's A_0, which its Genesis alone does not give; nil where Genesis is.
	GenesisSha256 []byte
	// A_0, the SHA-256 of the Signed Genesis this device anchors on (SidecarAnchor), which a device that enrolled or
	// recovered holds before it has read any log; nil for none. With neither, the export's own log is the only one
	// there is.
	AnchorGenesisSha256 []byte
	// Called as the check goes, from its goroutine; nil for none.
	Progress func(progress StorageImportProgress)
}

// How far a check, or a restore, is through an export's objects.
type StorageImportProgress struct {
	DoneByteCount  int64
	TotalByteCount int64
}

// Checks the export in directory of folder whole, writing nothing: see the file header. The reader it answers is the
// checked export, opened read-only; the caller closes it.
func VerifyStorageExport(ctx context.Context, folder StorageFolder, directory string, check *StorageExportCheck, settings *StorageExportSettings) (*StorageExportReader, error) {
	if check == nil || check.NetworkId == (Id{}) {
		return nil, errors.New("storage import: a network to check against is required")
	}
	reader, err := OpenStorageExportReadOnly(folder, directory, settings)
	if err != nil {
		return nil, err
	}
	if err := reader.verify(ctx, check); err != nil {
		reader.Close()
		return nil, err
	}
	return reader, nil
}

// The whole check of an opened export.
func (self *StorageExportReader) verify(ctx context.Context, check *StorageExportCheck) error {
	manifest := self.manifest
	if self.networkId != check.NetworkId {
		return fmt.Errorf("%w: another network's export", ErrStorageExportInvalid)
	}
	if check.AnchorGenesisSha256 != nil && !bytes.Equal(check.AnchorGenesisSha256, manifest.GetGenesisSha256()) {
		return fmt.Errorf("%w: the export's log starts at another Genesis than this device anchors on", ErrStorageExportInvalid)
	}
	// the list first, which says how much there is to read
	total := int64(0)
	if err := self.Objects(ctx, func(object *StorageObject) error {
		if math.MaxInt64-total < object.ByteCount {
			return fmt.Errorf("%w: a list of more bytes than a disk holds", ErrStorageExportInvalid)
		}
		total += object.ByteCount
		return nil
	}); err != nil {
		return err
	}
	progress := StorageImportProgress{TotalByteCount: total}
	// every object, read whole
	repos := newStorageExportRepos(self.settings)
	genesisKey := ConfigEntryKey(self.networkId, 0)
	var genesisSha256 []byte
	chunk := make([]byte, self.settings.CopyByteCount)
	listedCount := int64(0)
	err := self.Objects(ctx, func(object *StorageObject) error {
		listedCount += 1
		body, err := self.Open(ctx, object)
		if err != nil {
			return err
		}
		_, err = io.CopyBuffer(io.Discard, struct{ io.Reader }{Reader: body}, chunk)
		body.Close()
		if err != nil {
			return err
		}
		if object.Key == genesisKey {
			genesisSha256 = object.Sha256
		}
		progress.DoneByteCount += object.ByteCount
		if check.Progress != nil {
			check.Progress(progress)
		}
		return repos.note(ctx, self, object)
	})
	if err != nil {
		return err
	}
	if err := self.verifyNoneAdded(ctx, listedCount); err != nil {
		return err
	}
	listed := repos.sorted()
	if len(listed) != len(manifest.GetRepos()) {
		return fmt.Errorf("%w: the manifest names %d repos and the export holds %d", ErrStorageExportInvalid, len(manifest.GetRepos()), len(listed))
	}
	for i, repo := range listed {
		if !proto.Equal(repo, manifest.GetRepos()[i]) {
			return fmt.Errorf("%w: the manifest's repo %x is not the export's", ErrStorageExportInvalid, repo.GetRepoId())
		}
	}
	if !bytes.Equal(genesisSha256, manifest.GetGenesisSha256()) {
		return fmt.Errorf("%w: the export's log does not start at the manifest's Genesis", ErrStorageExportInvalid)
	}
	// the export's own log
	tip, state, err := storageExportLog(ctx, self.networkId, newStorageExportCluster(self, self.settings, self.Time()))
	if err != nil {
		return err
	}
	if check.Genesis != nil && !proto.Equal(check.Genesis, state.Genesis()) {
		return fmt.Errorf("%w: the export's log starts at another Genesis than this device's", ErrStorageExportInvalid)
	}
	if tip.GetVersion() != manifest.GetTip().GetVersion() || !bytes.Equal(tip.GetChain(), manifest.GetTip().GetChain()) {
		return fmt.Errorf("%w: the export's log is at %d, not the manifest's tip %d", ErrStorageExportInvalid, tip.GetVersion(), manifest.GetTip().GetVersion())
	}
	signerId, err := IdFromBytes(self.signed.GetSignerId())
	if err != nil {
		return fmt.Errorf("%w: no signer", ErrStorageExportInvalid)
	}
	// A signer that the log removed held this storage and exports what stayed on it (owner decision 1655). Whoever has such a
	// device has the storage before its removal too, whose export no log refuses, so a refusal here would stop nobody.
	if row := state.SidecarRow(signerId); row != nil && row.GetRevokedAt() == 0 && row.GetParkedAt() != 0 {
		return fmt.Errorf("%w: the export's log parked its signer", ErrStorageExportInvalid)
	}
	if err := VerifyStorageExportManifest(self.signed, state.IdentityKey(signerId)); err != nil {
		return err
	}
	self.isChecked, self.unstatedCount, self.state, self.byteCount = true, repos.unstatedCount, state, total
	return nil
}

// Refuses an export holding an object beside the listedCount its list names. Each of those was read, and a key has one
// name, so any object more was added. The folder lists its files in no order, so only their count is held.
func (self *StorageExportReader) verifyNoneAdded(ctx context.Context, listedCount int64) error {
	heldCount := int64(0)
	err := self.folder.ListFiles(self.directory, func(name string, byteCount int64) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, ok := storageExportObjectKey(self.directory, name); ok {
			heldCount += 1
		}
		return nil
	})
	if err != nil {
		return err
	}
	if heldCount != listedCount {
		return fmt.Errorf("%w: its list names %d objects and the export holds %d", ErrStorageExportInvalid, listedCount, heldCount)
	}
	return nil
}

// The finished export of networkId in folder, the newest by its manifest's time where the folder holds several:
// ErrStorageExportInvalid, naming another network's where the folder holds only those.
func FindStorageExport(folder StorageFolder, networkId Id, settings *StorageExportSettings) (string, error) {
	if folder == nil {
		return "", errors.New("storage import: a folder is required")
	}
	ours, others := []string{}, 0
	err := folder.ListFiles("", func(name string, byteCount int64) error {
		top, rest, _ := strings.Cut(name, "/")
		if rest != StorageExportManifestName {
			return nil
		}
		exportNetworkId, _, ok := ParseStorageExportDirectoryName(top)
		switch {
		case !ok:
		case exportNetworkId == networkId:
			ours = append(ours, top)
		default:
			others += 1
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if len(ours) == 0 {
		if 0 < others {
			return "", fmt.Errorf("%w: another network's export", ErrStorageExportInvalid)
		}
		return "", fmt.Errorf("%w: no export in the folder", ErrStorageExportInvalid)
	}
	newest, newestMs := "", int64(0)
	var newestErr error
	for _, directory := range ours {
		reader, err := OpenStorageExportReadOnly(folder, directory, settings)
		if err != nil {
			// one that does not open is no candidate while another does
			newestErr = err
			continue
		}
		timeMs := reader.Manifest().GetTimeMs()
		reader.Close()
		if newest == "" || newestMs < timeMs || newestMs == timeMs && newest < directory {
			newest, newestMs = directory, timeMs
		}
	}
	if newest == "" {
		return "", newestErr
	}
	return newest, nil
}

// A checked export, offered as a migration source. Close its Reader once done.
type StorageImportOffer struct {
	Reader *StorageExportReader
	// The export's log is another one than this device follows, which uses an island of its own: the store of devices
	// that are gone, which comes back beside the island and is read only under the member's 12 words
	// (storage_restore.go). False: a copy of the store in use.
	AnotherLog bool
	// What every device does once the export is restored.
	Residual *StorageImportResidual
	// Called as RestoreInto goes, from its goroutine; nil for none.
	Progress func(progress StorageImportProgress)
}

// One listing read an object at a time.
type storageObjectPager struct {
	ctx   context.Context
	page  func(ctx context.Context, after string) (objects []*StorageObject, next string, more bool, err error)
	held  []*StorageObject
	after string
	more  bool
}

// A pager from the listing's start.
func newStorageObjectPager(ctx context.Context, page func(ctx context.Context, after string) ([]*StorageObject, string, bool, error)) *storageObjectPager {
	return &storageObjectPager{ctx: ctx, page: page, more: true}
}

// The next object, nil after the last.
func (self *storageObjectPager) next() (*StorageObject, error) {
	for len(self.held) == 0 {
		if !self.more {
			return nil, nil
		}
		objects, next, more, err := self.page(self.ctx, self.after)
		if err != nil {
			return nil, err
		}
		if more && next <= self.after {
			return nil, errors.New("storage import: a listing that does not advance")
		}
		self.held, self.after, self.more = objects, next, more
	}
	object := self.held[0]
	self.held = self.held[1:]
	return object, nil
}

// A whole move of the export into a new holder's store, which then continues the export's log: every object the list
// names at its key in destination, create-once and held to its SHA-256. destination holds nothing but objects of this
// export, as an empty store does and one a killed restore left, or the call refuses before any write with
// ErrStorageMigrationIncomplete, since a store with content of its own takes a merge. So does an export whose index
// entries lack the states their head's path-epoch sources call for, as one made before exports carried them does:
// without them a removed directory's paths would read again from a source epoch (evsservice's sources.go). The count is
// of the objects it wrote.
func (self *StorageImportOffer) RestoreInto(ctx context.Context, destination *StorageBackend) (int64, error) {
	if destination == nil {
		return 0, errors.New("storage import: a destination store is required")
	}
	reader := self.Reader
	if reader == nil || !reader.isChecked {
		return 0, fmt.Errorf("%w: an export not checked whole is not restored", ErrStorageExportInvalid)
	}
	if 0 < reader.unstatedCount {
		return 0, fmt.Errorf("%w: %d of the export's index entries lack the state their head's path-epoch sources call for", ErrStorageMigrationIncomplete, reader.unstatedCount)
	}
	settings := reader.settings
	exportPage := func(ctx context.Context, after string) ([]*StorageObject, string, bool, error) {
		return reader.List(ctx, "", after, settings.PageCount)
	}
	destinationPage := func(ctx context.Context, after string) ([]*StorageObject, string, bool, error) {
		objects, more, err := destination.ListObjects(ctx, after, settings.PageCount)
		next := after
		if 0 < len(objects) {
			next = objects[len(objects)-1].Key
		}
		return objects, next, more, err
	}
	// before any write: what the destination holds is this export's
	exported := newStorageObjectPager(ctx, exportPage)
	held := newStorageObjectPager(ctx, destinationPage)
	for {
		object, err := held.next()
		if err != nil {
			return 0, err
		}
		if object == nil {
			break
		}
		var match *StorageObject
		for {
			if match, err = exported.next(); err != nil {
				return 0, err
			}
			if match == nil || object.Key <= match.Key {
				break
			}
		}
		if match == nil || match.Key != object.Key || match.ByteCount != object.ByteCount || !bytes.Equal(match.Sha256, object.Sha256) ||
			match.EntryState != object.EntryState {
			return 0, fmt.Errorf("%w: the destination holds %s, which is not the export's; a store with content of its own takes a merge", ErrStorageMigrationIncomplete, object.Key)
		}
	}
	cluster, err := destination.BlobStore().FirstCluster()
	if err != nil {
		return 0, err
	}
	// before the first object: none that comes in here has a date of its own, and a night in the middle judges none
	if err := destination.MarkRaw(ctx, true); err != nil {
		return 0, err
	}
	written := int64(0)
	progress := StorageImportProgress{TotalByteCount: reader.byteCount}
	exported = newStorageObjectPager(ctx, exportPage)
	for {
		object, err := exported.next()
		if err != nil {
			return written, err
		}
		if object == nil {
			return written, destination.MarkRaw(ctx, false)
		}
		wrote, err := self.restore(ctx, cluster, object)
		if err != nil {
			return written, err
		}
		workProgressed(ctx)()
		if wrote {
			written += 1
		}
		progress.DoneByteCount += object.ByteCount
		if self.Progress != nil {
			self.Progress(progress)
		}
	}
}

// One object into the destination, unless it stands there already with the export's bytes.
func (self *StorageImportOffer) restore(ctx context.Context, cluster BlobCluster, object *StorageObject) (bool, error) {
	etag := hex.EncodeToString(object.Sha256)
	stands := func() (bool, error) {
		info, err := cluster.Head(ctx, object.Key)
		if errors.Is(err, ErrBlobNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if info.ByteCount != object.ByteCount || info.Etag != etag || info.Metadata[EvsEntryStateMetadataKey] != object.EntryState {
			return false, fmt.Errorf("%w: the destination holds another %s", ErrStorageMigrationIncomplete, object.Key)
		}
		return true, nil
	}
	if has, err := stands(); err != nil || has {
		return false, err
	}
	body, err := self.Reader.Open(ctx, object)
	if err != nil {
		return false, err
	}
	defer body.Close()
	if object.EntryState == "" {
		_, err = cluster.PutStream(ctx, object.Key, body, object.ByteCount, object.Sha256)
	} else {
		// in one write with its entry, so a kill never leaves an entry without its state
		if int64(self.Reader.settings.EntryMaxByteCount) < object.ByteCount {
			return false, fmt.Errorf("%w: an index entry of %d bytes", ErrStorageExportInvalid, object.ByteCount)
		}
		var content []byte
		if content, err = io.ReadAll(body); err != nil {
			return false, err
		}
		_, err = cluster.PutIfNoneMatch(ctx, object.Key, content, &BlobPutOptions{Metadata: map[string]string{EvsEntryStateMetadataKey: object.EntryState}})
	}
	if errors.Is(err, ErrBlobPrecondition) {
		// created meanwhile: the export's bytes, or the restore stops
		_, err := stands()
		return false, err
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// `ur storage import` and the storage screen's import: checks the network's export in folder whole, writing nothing,
// and offers it as a migration source. Only a person's confirmed act (ErrStorageRefused otherwise). See the file
// header.
func (self *Sidecar) StorageImport(ctx context.Context, folder StorageFolder, origin SidecarActOrigin) (*StorageImportOffer, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	ctx, release := self.holdOpen(ctx)
	defer release()
	check, err := self.storageImportCheck()
	if err != nil {
		return nil, err
	}
	if folder != nil {
		if folder, err = openStorageImportFolder(ctx, folder, nil); err != nil {
			return nil, err
		}
	}
	// A device that keeps a store of its own, or uses the network's, takes another log's export too, held to its own
	// Genesis alone here and to the words' genesis_sig before it is used; one whose store has no log yet knows no other.
	// Every other device takes its own log's.
	another := self.storageJoinHoldsIsland() || self.storageImportsIntoUse()
	if another && folder != nil && (check.Genesis != nil || check.AnchorGenesisSha256 != nil) {
		if another, err = storageImportOfAnotherLog(folder, check); err != nil {
			return nil, err
		}
	}
	if another {
		check = &StorageExportCheck{NetworkId: check.NetworkId}
	}
	offer, err := ImportStorageCheck(ctx, folder, check, nil)
	if err != nil {
		return nil, err
	}
	offer.AnotherLog = another
	return offer, nil
}

// Whether the manifest of the export the import takes names another Genesis than check's, before anything of the export
// is believed.
func storageImportOfAnotherLog(folder StorageFolder, check *StorageExportCheck) (bool, error) {
	directory, err := findStorageImport(folder, check.NetworkId, nil)
	if err != nil {
		return false, err
	}
	reader, err := OpenStorageExportReadOnly(folder, directory, nil)
	if err != nil {
		return false, err
	}
	defer reader.Close()
	genesisSha256 := reader.Manifest().GetGenesisSha256()
	if check.AnchorGenesisSha256 != nil {
		return !bytes.Equal(check.AnchorGenesisSha256, genesisSha256), nil
	}
	return !bytes.Equal(check.GenesisSha256, genesisSha256), nil
}

// StorageImport by what keeps this device's stores, for the store it takes alone (storage_recover_alone_run.go), telling
// progress how far it is; nil for nobody.
func (self *Sidecar) checkStorageExport(ctx context.Context, folder StorageFolder, origin SidecarActOrigin, progress func(progress StorageImportProgress)) (StorageAloneOffer, error) {
	if err := storageMigrateConfirmed(origin); err != nil {
		return nil, err
	}
	storage := self.storageComponent()
	if storage == nil {
		return nil, ErrStorageStoreUnreachable
	}
	keeper := storage.keeper()
	if keeper == nil {
		return nil, errStorageNoEngines
	}
	ctx, release := self.holdOpen(ctx)
	defer release()
	check, err := self.storageImportCheck()
	if err != nil {
		return nil, err
	}
	check.Progress = progress
	return keeper.CheckExport(ctx, folder, check)
}

// What this device holds an export of its network to: the log it follows now, which for a device that joined a store is
// that store's and not its own old island's.
func (self *Sidecar) storageImportCheck() (*StorageExportCheck, error) {
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return nil, ErrSidecarNoIdentity
	}
	check := &StorageExportCheck{NetworkId: *networkId}
	if state, err := self.configState(); err == nil {
		check.Genesis, check.GenesisSha256 = state.Genesis(), bytes.Clone(state.genesisChain[:])
	}
	switch anchor, err := self.LogAnchor(); {
	case err == nil && anchor != nil:
		check.AnchorGenesisSha256 = anchor.GenesisSha256
	case err != nil && !errors.Is(err, ErrSidecarStoreAbsent):
		// an anchor that cannot be read checks nothing, so nothing is imported under it
		return nil, err
	}
	return check, nil
}

// Finds the export of check's network in what the person picked and checks it whole: the offer, or ErrStorageExportInvalid
// with nothing written.
func ImportStorageCheck(ctx context.Context, folder StorageFolder, check *StorageExportCheck, settings *StorageExportSettings) (*StorageImportOffer, error) {
	if check == nil || check.NetworkId == (Id{}) {
		return nil, errors.New("storage import: a network to check against is required")
	}
	if folder == nil {
		return nil, errors.New("storage import: a folder is required")
	}
	folder, err := openStorageImportFolder(ctx, folder, settings)
	if err != nil {
		return nil, err
	}
	directory, err := findStorageImport(folder, check.NetworkId, settings)
	if err != nil {
		return nil, err
	}
	reader, err := VerifyStorageExport(ctx, folder, directory, check, settings)
	if err != nil {
		return nil, err
	}
	return &StorageImportOffer{Reader: reader, Residual: NewStorageImportResidual(reader.Manifest())}, nil
}

// FindStorageExport in what openStorageImportFolder opened: where none is found and a part of it was not read, that is why.
func findStorageImport(folder StorageFolder, networkId Id, settings *StorageExportSettings) (string, error) {
	directory, err := FindStorageExport(folder, networkId, settings)
	if parts, ok := folder.(*storageImportParts); err != nil && ok && parts.unread != nil {
		return "", parts.unread
	}
	return directory, err
}
