//go:build !sidecar_http && !ios_extension

// A full copy of the network's store on another device's disk (§11.13's durability rows; owner decision 1593): a store of
// the same objects in a directory of its own, brought to the holder's newest snapshot by passes (storage_copy_keep.go), and
// opened as the network's store where it lies once the holder is lost (storage_take_over.go).
//
//	what     every object of the holder's store as its snapshot has it (storage_export_remote.go), sealed by its writer.
//	         Nothing is left out and nothing is opened: the copy holds what this device may not read as it holds the rest
//	pass     the snapshot's list and the copy's own are walked together, in key order. An object the copy has is not asked
//	         for again. The first pass writes straight into the copy, which is none before its end
//	whole    a later pass never leaves a mixture. New large objects go in at once, since nothing names them yet; everything
//	         else that is new, changed or gone is written to a journal first (migrate/copy-journal-<n>), and the journal's
//	         end (migrate/copy-commit) is what makes the pass count. Only then is it applied, from this disk alone. A kill
//	         before the end leaves the copy as it was, one after it is applied at the next open
//	erased   what the holder has no more goes from the copy in the same pass
//	ahead    but a pass that would take away a repo that stands, or pushes of one, changes nothing (storage_copy_ahead.go)
//	record   migrate/copy-state: the log's Genesis and tip, when the snapshot was taken, the objects' count, bytes and the
//	         digest of their list, and the repos it holds. No name and no key of a person's
//	check    every object is read again and held to its SHA-256. One that doesn't read is named in the record, its repo isn't
//	         held whole from then on, and the next pass fetches it
//
// Nothing here logs a name, an id or a digest (I-13).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	storageCopyVersion       = 1
	storageCopyStateName     = storageMigratePrefix + "copy-state"
	storageCopyReposName     = storageMigratePrefix + "copy-repos"
	storageCopyCommitName    = storageMigratePrefix + "copy-commit"
	storageCopyJournalPrefix = storageMigratePrefix + "copy-journal-"
)

var (
	// The directory holds a copy of another log, or no copy at all.
	errStorageCopyOther = errors.New("storage: another store's copy stands there")
	// The copy never got to its end, so nothing opens it.
	ErrStorageCopyUnfinished = errors.New("storage: the copy was never finished")
)

// How a copy is written.
type StorageCopySettings struct {
	// A new object at least this long goes in at once, a shorter one by the journal: 64 KiB, over any head's length.
	DirectMinByteCount int64
	// The longest object that a journal replaces in one write, 8 MiB. A longer one is removed first and written again.
	ReplaceMaxByteCount int64
	// One control file of the journal: 768 KiB, under the backend's limit.
	JournalPageByteCount int
	// How many objects of a list are held at a time.
	PageCount int
	// What the disk keeps free: the pass stops before it takes this too.
	FreeMinByteCount int64
}

// The defaults.
func DefaultStorageCopySettings() *StorageCopySettings {
	return &StorageCopySettings{
		DirectMinByteCount: 64 << 10, ReplaceMaxByteCount: 8 << 20, JournalPageByteCount: 768 << 10, PageCount: 512, FreeMinByteCount: 1 << 30,
	}
}

// The record of a copy that got to its end once (migrate/copy-state).
type storageCopyState struct {
	Version       int              `json:"version"`
	NetworkId     Id               `json:"network_id"`
	GenesisSha256 []byte           `json:"genesis_sha256"`
	Tip           *storageStatePin `json:"tip"`
	// when the holder took the snapshot, by its clock, and when this device had all of it, by its own
	TakenMs     int64  `json:"taken_ms"`
	DoneMs      int64  `json:"done_ms"`
	ObjectCount int64  `json:"object_count"`
	ByteCount   int64  `json:"byte_count"`
	ListSha256  []byte `json:"list_sha256"`
	// when everything was last read again, and the keys that didn't read then
	CheckedMs int64    `json:"checked_ms,omitempty"`
	Damaged   []string `json:"damaged,omitempty"`
	// the last pass found that the holder doesn't have all of this, and left it as it is
	Ahead bool `json:"ahead,omitempty"`
}

// What the end of a pass's journal says (migrate/copy-commit).
type storageCopyCommit struct {
	PageCount int               `json:"page_count"`
	Sha256    []byte            `json:"sha256"`
	State     *storageCopyState `json:"state"`
	// the repos the copy holds from then on, in migrate/copy-repos' form
	RepoIds []byte `json:"repo_ids"`
}

// One object in the journal, its bytes right after it.
type storageCopyEntry struct {
	Key        string `json:"k"`
	Gone       bool   `json:"g,omitempty"`
	ByteCount  int64  `json:"n,omitempty"`
	Sha256     []byte `json:"s,omitempty"`
	EntryState string `json:"e,omitempty"`
	// What the copy has at the key didn't read at the last check. Its header still says what it was, so only its bytes tell
	// whether it is mended.
	Mends bool `json:"m,omitempty"`
}

// How far a pass is.
type storageCopyProgress struct {
	DoneByteCount int64
	ByteCount     int64
}

// One copy, open. One caller at a time.
type storageCopy struct {
	backend  *StorageBackend
	clock    Clock
	settings *StorageCopySettings
	// a test's kill, nil in production
	barrier func(at string) error
}

// The copy in directory, made there where there is none. What a pass committed and a kill kept from being applied is applied
// first, and what no pass committed is thrown away.
func openStorageCopy(ctx context.Context, storageFs StorageFs, directory string, clock Clock, settings *StorageCopySettings) (*storageCopy, error) {
	backend, err := OpenStorageBackend(storageFs, directory, clock, nil)
	if err != nil {
		return nil, err
	}
	if settings == nil {
		settings = DefaultStorageCopySettings()
	}
	copy := &storageCopy{backend: backend, clock: clock, settings: settings}
	if err := copy.recover(ctx); err != nil {
		return nil, errors.Join(err, backend.Close())
	}
	return copy, nil
}

// Closes the copy's store.
func (self *storageCopy) Close() error {
	return self.backend.Close()
}

// Stops at a named barrier where a test set one.
func (self *storageCopy) at(barrier string) error {
	if self.barrier == nil {
		return nil
	}
	return self.barrier(barrier)
}

// Applies a committed journal, and removes any other.
func (self *storageCopy) recover(ctx context.Context) error {
	commit, err := self.readCommit(ctx)
	if err != nil {
		return err
	}
	if commit != nil {
		return self.apply(ctx, commit)
	}
	return self.dropJournal(ctx)
}

// The copy's record of where its journal ends, nil before the first, and an error where it is damaged.
func (self *storageCopy) readCommit(ctx context.Context) (*storageCopyCommit, error) {
	content, err := self.backend.ReadControl(ctx, storageCopyCommitName)
	if errors.Is(err, ErrBlobNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	commit := &storageCopyCommit{}
	if json.Unmarshal(content, commit) != nil || commit.State == nil || !commit.State.valid() || commit.PageCount < 0 {
		return nil, fmt.Errorf("%w: a copy's journal end", ErrStorageDamaged)
	}
	return commit, nil
}

// Whether a copy's saved state is of this format and names the network, its tip and its list.
func (self *storageCopyState) valid() bool {
	return self.Version == storageCopyVersion && len(self.GenesisSha256) == sha256.Size && self.Tip != nil && len(self.ListSha256) == sha256.Size
}

// The record, nil for a copy that never got to its end.
func (self *storageCopy) state(ctx context.Context) (*storageCopyState, error) {
	content, err := self.backend.ReadControl(ctx, storageCopyStateName)
	if errors.Is(err, ErrBlobNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	state := &storageCopyState{}
	if json.Unmarshal(content, state) != nil || !state.valid() {
		return nil, fmt.Errorf("%w: a copy's record", ErrStorageDamaged)
	}
	return state, nil
}

// Saves the copy's state.
func (self *storageCopy) writeState(ctx context.Context, state *storageCopyState) error {
	content, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return self.backend.WriteControl(ctx, storageCopyStateName, content)
}

// The repos the copy holds whole, sorted: those whose objects all read at the last check.
func (self *storageCopy) repoIds(ctx context.Context) ([]Id, error) {
	state, err := self.state(ctx)
	if err != nil || state == nil {
		return nil, err
	}
	content, err := self.backend.ReadControl(ctx, storageCopyReposName)
	if err != nil {
		return nil, err
	}
	repoIds, err := parseStorageCopyRepos(content)
	if err != nil {
		return nil, err
	}
	damaged := map[Id]bool{}
	for _, key := range state.Damaged {
		if repoId, ok := storageCopyKeyRepo(key); ok {
			damaged[repoId] = true
		}
	}
	return slices.DeleteFunc(repoIds, func(repoId Id) bool { return damaged[repoId] }), nil
}

// Reads the list of a copy's repo ids, which must be whole ids.
func parseStorageCopyRepos(content []byte) ([]Id, error) {
	if len(content)%len(Id{}) != 0 {
		return nil, fmt.Errorf("%w: a copy's repos", ErrStorageDamaged)
	}
	repoIds := []Id{}
	for chunk := range slices.Chunk(content, len(Id{})) {
		repoIds = append(repoIds, Id(chunk))
	}
	return repoIds, nil
}

// The repo that a key of a store belongs to: its first part that spells an id, after the family's name.
func storageCopyKeyRepo(key string) (Id, bool) {
	parts := strings.Split(key, "/")
	for _, part := range parts[1:] {
		if repoId, ok := parseStorageExportKeyId(part); ok {
			return repoId, true
		}
	}
	return Id{}, false
}

// Brings the copy to source, the holder's newest snapshot (the file header's pass row). A source of another log than the
// copy's is refused before anything is written, and so is one that doesn't have all that the copy has (ErrStorageCopyAhead).
// stands says which repos the log at source counts.
func (self *storageCopy) pass(ctx context.Context, source StorageExportSource, stands func(repoId Id) bool, progress func(progress storageCopyProgress)) (*storageCopyState, error) {
	if err := self.recover(ctx); err != nil {
		return nil, err
	}
	last, err := self.state(ctx)
	if err != nil {
		return nil, err
	}
	if last != nil {
		switch {
		case last.NetworkId != source.NetworkId() || !bytes.Equal(last.GenesisSha256, source.GenesisSha256()):
			return nil, errStorageCopyOther
		case source.Tip().GetVersion() < last.Tip.Version ||
			source.Tip().GetVersion() == last.Tip.Version && !bytes.Equal(source.Tip().GetChain(), last.Tip.Chain):
			// a holder put back to an earlier day: the copy stays what it is, and the person sees until when
			return nil, self.noteAhead(ctx, last, fmt.Errorf("%w: %w: the holder's log is behind its copy's", ErrStorageExportInvalid, ErrStorageCopyAhead))
		}
	}
	total, err := self.missing(ctx, source, last, stands)
	if err != nil {
		return nil, self.noteAhead(ctx, last, err)
	}
	space, err := self.backend.DiskSpace()
	if err != nil {
		return nil, err
	}
	if space.FreeByteCount < total+self.settings.FreeMinByteCount {
		return nil, fmt.Errorf("%w: a copy needs %d bytes", ErrStorageCopyRoom, total)
	}
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		return nil, err
	}
	journal := &storageCopyJournal{copy: self, ctx: ctx, hash: sha256.New()}
	state := &storageCopyState{
		Version: storageCopyVersion, NetworkId: source.NetworkId(), GenesisSha256: bytes.Clone(source.GenesisSha256()),
		Tip: newStorageStatePin(source.Tip()), TakenMs: source.Time().UnixMilli(),
	}
	list, repos, done := sha256.New(), []byte{}, int64(0)
	err = self.walk(ctx, source, last, func(object *StorageObject, held *StorageObject) error {
		if object == nil {
			if last == nil {
				return cluster.Delete(ctx, held.Key)
			}
			return journal.add(&storageCopyEntry{Key: held.Key, Gone: true}, nil)
		}
		line, err := StorageExportListLine(object)
		if err != nil {
			return err
		}
		io.WriteString(list, line)
		state.ObjectCount += 1
		state.ByteCount += object.ByteCount
		if repoId, isRepo := parseStorageExportKeyId(strings.TrimPrefix(object.Key, EvsRepoObjectKeyPrefix)); isRepo && strings.HasPrefix(object.Key, EvsRepoObjectKeyPrefix) {
			repos = append(repos, repoId.Bytes()...)
		}
		if storageCopySame(object, held) {
			return nil
		}
		body, err := source.Open(ctx, object)
		if err != nil {
			return err
		}
		defer body.Close()
		if last == nil || held == nil && self.settings.DirectMinByteCount <= object.ByteCount {
			err = self.put(ctx, cluster, object, body)
		} else {
			err = journal.add(&storageCopyEntry{
				Key: object.Key, ByteCount: object.ByteCount, Sha256: object.Sha256, EntryState: object.EntryState,
				Mends: held != nil && held.Sha256 == nil,
			}, body)
		}
		if err != nil {
			return err
		}
		done += object.ByteCount
		if progress != nil {
			progress(storageCopyProgress{DoneByteCount: done, ByteCount: total})
		}
		return self.at("object")
	})
	if err != nil {
		return nil, err
	}
	pageCount, sum, err := journal.end()
	if err != nil {
		return nil, err
	}
	state.ListSha256, state.DoneMs = list.Sum(nil), self.clock.Now().UnixMilli()
	if last != nil {
		state.CheckedMs = last.CheckedMs
	}
	if err := self.at("journal"); err != nil {
		return nil, err
	}
	commit := &storageCopyCommit{PageCount: pageCount, Sha256: sum, State: state, RepoIds: repos}
	content, err := json.Marshal(commit)
	if err != nil {
		return nil, err
	}
	if err := self.backend.WriteControl(ctx, storageCopyCommitName, content); err != nil {
		return nil, err
	}
	if err := self.at("commit"); err != nil {
		return nil, err
	}
	if err := self.apply(ctx, commit); err != nil {
		return nil, err
	}
	return state, nil
}

// err, with the copy's record saying so where the holder doesn't have what the copy has. The next pass that ends takes it back.
func (self *storageCopy) noteAhead(ctx context.Context, last *storageCopyState, err error) error {
	if !errors.Is(err, ErrStorageCopyAhead) || last == nil || last.Ahead {
		return err
	}
	last.Ahead = true
	return errors.Join(err, self.writeState(ctx, last))
}

// The copy has no room on this device's disk.
var ErrStorageCopyRoom = errors.New("storage: no room for the copy")

// Whether held is object as the store in use has it.
func storageCopySame(object *StorageObject, held *StorageObject) bool {
	return held != nil && held.ByteCount == object.ByteCount && bytes.Equal(held.Sha256, object.Sha256) && held.EntryState == object.EntryState
}

// The bytes of what the copy lacks of source. ErrStorageCopyAhead where source lacks something of a copy that got to its end
// before (storage_copy_ahead.go).
func (self *storageCopy) missing(ctx context.Context, source StorageExportObjects, last *storageCopyState, stands func(repoId Id) bool) (int64, error) {
	ahead, err := self.aheadVisit(ctx, source, stands)
	if err != nil {
		return 0, err
	}
	total := int64(0)
	err = self.walk(ctx, source, last, func(object *StorageObject, held *StorageObject) error {
		if last != nil {
			if err := ahead(object, held); err != nil {
				return err
			}
		}
		if object != nil && !storageCopySame(object, held) {
			total += object.ByteCount
		}
		return nil
	})
	return total, err
}

// Walks source and the copy together in key order: visit gets the object of the source and the one the copy holds at its
// key, one of them nil where the other has none. One that didn't read at the last check counts as another one.
func (self *storageCopy) walk(ctx context.Context, source StorageExportObjects, last *storageCopyState, visit func(object *StorageObject, held *StorageObject) error) error {
	theirs := newStorageObjectPager(ctx, func(ctx context.Context, after string) ([]*StorageObject, string, bool, error) {
		return source.List(ctx, "", after, self.settings.PageCount)
	})
	ours := newStorageObjectPager(ctx, self.page)
	object, err := theirs.next()
	if err != nil {
		return err
	}
	held, err := ours.next()
	if err != nil {
		return err
	}
	for object != nil || held != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		nextObject, nextHeld := object, held
		switch {
		case held == nil || object != nil && object.Key < held.Key:
			nextHeld = nil
		case object == nil || held.Key < object.Key:
			nextObject = nil
		}
		shown := nextHeld
		if last != nil && nextHeld != nil && slices.Contains(last.Damaged, nextHeld.Key) {
			damaged := *nextHeld
			damaged.Sha256 = nil
			shown = &damaged
		}
		if err := visit(nextObject, shown); err != nil {
			return err
		}
		if nextObject != nil {
			if object, err = theirs.next(); err != nil {
				return err
			}
		}
		if nextHeld != nil {
			if held, err = ours.next(); err != nil {
				return err
			}
		}
	}
	return nil
}

// One page of the copy's objects after a key, with the key that the next page starts after.
func (self *storageCopy) page(ctx context.Context, after string) ([]*StorageObject, string, bool, error) {
	objects, more, err := self.backend.ListObjects(ctx, after, self.settings.PageCount)
	next := after
	if 0 < len(objects) {
		next = objects[len(objects)-1].Key
	}
	return objects, next, more, err
}

// Puts one object in place of what the copy has at its key.
func (self *storageCopy) put(ctx context.Context, cluster BlobCluster, object *StorageObject, body io.Reader) error {
	info, err := cluster.Head(ctx, object.Key)
	switch {
	case errors.Is(err, ErrBlobNotFound):
		info = nil
	case errors.Is(err, ErrStorageDamaged):
		// it doesn't read: nothing of it is worth its place
		info = nil
		if err := cluster.Delete(ctx, object.Key); err != nil {
			return err
		}
	case err != nil:
		return err
	}
	options := &BlobPutOptions{}
	if object.EntryState != "" {
		options.Metadata = map[string]string{EvsEntryStateMetadataKey: object.EntryState}
	}
	if object.EntryState != "" || info != nil && object.ByteCount <= self.settings.ReplaceMaxByteCount {
		if self.settings.ReplaceMaxByteCount < object.ByteCount {
			return fmt.Errorf("%w: an index entry of %d bytes", ErrStorageExportInvalid, object.ByteCount)
		}
		content, err := io.ReadAll(io.LimitReader(body, object.ByteCount+1))
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(content); !bytes.Equal(sum[:], object.Sha256) {
			return fmt.Errorf("%w: %s came as other bytes", ErrStorageDamaged, storageCopyFamily(object.Key))
		}
		if info != nil {
			_, err = cluster.PutIfMatch(ctx, object.Key, info.Etag, content, options)
		} else {
			_, err = cluster.PutIfNoneMatch(ctx, object.Key, content, options)
		}
		return err
	}
	if info != nil {
		if err := cluster.Delete(ctx, object.Key); err != nil {
			return err
		}
	}
	_, err = cluster.PutStream(ctx, object.Key, body, object.ByteCount, object.Sha256)
	return err
}

// A key's family, which names nobody and nothing.
func storageCopyFamily(key string) string {
	family, _, _ := strings.Cut(key, "/")
	return family
}

// Applies a committed pass from this disk alone, and removes its journal at the end. A repeat writes the same.
func (self *storageCopy) apply(ctx context.Context, commit *storageCopyCommit) error {
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	if err := self.checkJournal(ctx, commit); err != nil {
		return err
	}
	reader := &storageCopyJournalReader{copy: self, ctx: ctx, pageCount: commit.PageCount}
	for {
		entry, err := reader.next()
		if err != nil {
			return err
		}
		if entry == nil {
			break
		}
		if entry.Gone {
			if err := cluster.Delete(ctx, entry.Key); err != nil && !errors.Is(err, ErrBlobNotFound) {
				return err
			}
		} else {
			object := &StorageObject{Key: entry.Key, ByteCount: entry.ByteCount, Sha256: entry.Sha256, EntryState: entry.EntryState}
			if entry.Mends && storageCopyReads(ctx, cluster, object) != nil {
				if err := cluster.Delete(ctx, entry.Key); err != nil && !errors.Is(err, ErrBlobNotFound) {
					return err
				}
			}
			info, err := cluster.Head(ctx, entry.Key)
			if err != nil || info.ByteCount != entry.ByteCount || info.Etag != hex.EncodeToString(entry.Sha256) || info.Metadata[EvsEntryStateMetadataKey] != entry.EntryState {
				if err := self.put(ctx, cluster, object, reader); err != nil {
					return err
				}
			}
		}
		if err := reader.skip(); err != nil {
			return err
		}
		if err := self.at("apply"); err != nil {
			return err
		}
	}
	if err := self.backend.WriteControl(ctx, storageCopyReposName, commit.RepoIds); err != nil {
		return err
	}
	if err := self.writeState(ctx, commit.State); err != nil {
		return err
	}
	if err := self.at("state"); err != nil {
		return err
	}
	if err := self.backend.DeleteControl(ctx, storageCopyCommitName); err != nil {
		return err
	}
	return self.dropJournal(ctx)
}

// Holds the journal to its end's digest before the first object is touched.
func (self *storageCopy) checkJournal(ctx context.Context, commit *storageCopyCommit) error {
	hash := sha256.New()
	for page := range commit.PageCount {
		content, err := self.backend.ReadControl(ctx, storageCopyJournalPrefix+strconv.Itoa(page))
		if errors.Is(err, ErrBlobNotFound) {
			return fmt.Errorf("%w: a copy's journal lacks a page", ErrStorageDamaged)
		}
		if err != nil {
			return err
		}
		hash.Write(content)
	}
	if !bytes.Equal(hash.Sum(nil), commit.Sha256) {
		return fmt.Errorf("%w: a copy's journal", ErrStorageDamaged)
	}
	return nil
}

// Removes the journal's pages. The commit is gone by then, or never was.
func (self *storageCopy) dropJournal(ctx context.Context) error {
	after := ""
	for {
		names, more, err := self.backend.MigrateControls(ctx, after, self.settings.PageCount)
		if err != nil {
			return err
		}
		for _, name := range names {
			if strings.HasPrefix(name, storageCopyJournalPrefix) {
				if err := self.backend.DeleteControl(ctx, name); err != nil {
					return err
				}
			}
			after = name
		}
		if !more || len(names) == 0 {
			return nil
		}
	}
}

// Reads everything again (the file header's check row), and answers whether all of it read.
func (self *storageCopy) check(ctx context.Context) (bool, error) {
	state, err := self.state(ctx)
	if err != nil || state == nil {
		return false, err
	}
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		return false, err
	}
	damaged := []string{}
	objects := newStorageObjectPager(ctx, self.page)
	for {
		object, err := objects.next()
		if err != nil {
			return false, err
		}
		if object == nil {
			break
		}
		if err := storageCopyReads(ctx, cluster, object); err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			damaged = append(damaged, object.Key)
		}
	}
	state.CheckedMs, state.Damaged = self.clock.Now().UnixMilli(), damaged
	return len(damaged) == 0, self.writeState(ctx, state)
}

// Reads one object back from disk and checks that its size and hash are as listed.
func storageCopyReads(ctx context.Context, cluster BlobCluster, object *StorageObject) error {
	opened, err := cluster.Get(ctx, object.Key)
	if err != nil {
		return err
	}
	defer opened.Body.Close()
	hash := sha256.New()
	byteCount, err := io.Copy(hash, opened.Body)
	if err != nil {
		return err
	}
	if byteCount != object.ByteCount || !bytes.Equal(hash.Sum(nil), object.Sha256) {
		return ErrStorageDamaged
	}
	return nil
}

// The copy as the store that is about to open from it: its log replayed whole from its own objects, which must end at the tip
// that the record names. What a taking over that was refused, or killed on its way there, wrote after that tip goes first.
func (self *storageCopy) release(ctx context.Context) (*storageCopyState, error) {
	state, err := self.state(ctx)
	if err != nil {
		return nil, err
	}
	if state == nil {
		return nil, ErrStorageCopyUnfinished
	}
	if err := self.cutLog(ctx, state); err != nil {
		return nil, err
	}
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		return nil, err
	}
	tip, _, err := storageExportLog(ctx, state.NetworkId, cluster)
	if err != nil {
		return nil, err
	}
	if !equalConfigAdoptionPin(tip, state.Tip.pin()) {
		return nil, fmt.Errorf("%w: a copy whose log ends elsewhere", ErrStorageDamaged)
	}
	return state, nil
}

// Takes away every entry of the log after the copy's own tip, which only a taking over writes there: the devices whose reading
// they came from still have them. The last one goes first, so that a kill leaves a whole log, only shorter.
func (self *storageCopy) cutLog(ctx context.Context, state *storageCopyState) error {
	cluster, err := self.backend.BlobStore().FirstCluster()
	if err != nil {
		return err
	}
	keys, after := []string{}, ConfigEntryKey(state.NetworkId, state.Tip.Version)
	for more := true; more; {
		var infos []*BlobInfo
		if infos, more, err = cluster.List(ctx, ConfigEntryKeyPrefix(state.NetworkId), after, self.settings.PageCount); err != nil {
			return err
		}
		for _, info := range infos {
			keys, after = append(keys, info.Key), info.Key
		}
		more = more && len(infos) != 0
	}
	// the checkpoint names an end that is no more
	if err := self.backend.DeleteControl(ctx, configSequencerControlName(state.NetworkId)); err != nil {
		return err
	}
	for _, key := range slices.Backward(keys) {
		if err := cluster.Delete(ctx, key); err != nil && !errors.Is(err, ErrBlobNotFound) {
			return err
		}
	}
	return nil
}

// Takes away what makes the directory a copy, for the store that opens from it: a store knows none of these controls.
func (self *storageCopy) clear(ctx context.Context) error {
	for _, name := range []string{storageCopyCommitName, storageCopyReposName, storageCopyStateName} {
		if err := self.backend.DeleteControl(ctx, name); err != nil {
			return err
		}
	}
	return nil
}

// The journal a pass writes, a stream cut into control files.
type storageCopyJournal struct {
	copy *storageCopy
	ctx  context.Context
	hash interface {
		io.Writer
		Sum(b []byte) []byte
	}
	held      bytes.Buffer
	pageCount int
}

// Takes journal bytes and writes them out in pages of one size.
func (self *storageCopyJournal) Write(content []byte) (int, error) {
	written := len(content)
	for 0 < len(content) {
		take := min(len(content), self.copy.settings.JournalPageByteCount-self.held.Len())
		self.held.Write(content[:take])
		content = content[take:]
		if self.held.Len() == self.copy.settings.JournalPageByteCount {
			if err := self.flush(); err != nil {
				return 0, err
			}
		}
	}
	return written, nil
}

// Writes the held bytes as the next journal page.
func (self *storageCopyJournal) flush() error {
	if self.held.Len() == 0 {
		return nil
	}
	if err := self.copy.backend.WriteControl(self.ctx, storageCopyJournalPrefix+strconv.Itoa(self.pageCount), self.held.Bytes()); err != nil {
		return err
	}
	self.hash.Write(self.held.Bytes())
	self.held.Reset()
	self.pageCount += 1
	return nil
}

// Adds one object, held to its length and digest as it passes.
func (self *storageCopyJournal) add(entry *storageCopyEntry, body io.Reader) error {
	header, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if _, err := self.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(header))), header...)); err != nil {
		return err
	}
	if entry.Gone {
		return nil
	}
	hash := sha256.New()
	byteCount, err := io.Copy(io.MultiWriter(self, hash), io.LimitReader(body, entry.ByteCount+1))
	if err != nil {
		return err
	}
	if byteCount != entry.ByteCount || !bytes.Equal(hash.Sum(nil), entry.Sha256) {
		return fmt.Errorf("%w: %s came as other bytes", ErrStorageDamaged, storageCopyFamily(entry.Key))
	}
	return nil
}

// Writes the last page and returns how many there are and the journal's hash.
func (self *storageCopyJournal) end() (pageCount int, sum []byte, err error) {
	if err := self.flush(); err != nil {
		return 0, nil, err
	}
	return self.pageCount, self.hash.Sum(nil), nil
}

// Reads a committed journal back: next gives an object's line, Read its bytes, skip what was left of them.
type storageCopyJournalReader struct {
	copy      *storageCopy
	ctx       context.Context
	pageCount int
	page      int
	held      []byte
	// what is left of the entry's bytes
	left int64
}

// The longest line of an object: a key and a state are far shorter.
const storageCopyEntryMaxByteCount = 64 << 10

// Reads the journal back page by page as one stream.
func (self *storageCopyJournalReader) read(content []byte) (int, error) {
	if len(self.held) == 0 {
		if self.page == self.pageCount {
			return 0, io.EOF
		}
		page, err := self.copy.backend.ReadControl(self.ctx, storageCopyJournalPrefix+strconv.Itoa(self.page))
		if err != nil {
			return 0, err
		}
		self.held = page
		self.page += 1
	}
	count := copy(content, self.held)
	self.held = self.held[count:]
	return count, nil
}

// A read function that is used as an io.Reader.
type storageCopyReadFunction func(content []byte) (int, error)

// Calls the function.
func (self storageCopyReadFunction) Read(content []byte) (int, error) {
	return self(content)
}

// The next entry of the journal, or nil at its end.
func (self *storageCopyJournalReader) next() (*storageCopyEntry, error) {
	length := [4]byte{}
	if _, err := io.ReadFull(storageCopyReadFunction(self.read), length[:]); errors.Is(err, io.EOF) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	byteCount := binary.BigEndian.Uint32(length[:])
	if storageCopyEntryMaxByteCount < byteCount {
		return nil, fmt.Errorf("%w: a copy's journal line", ErrStorageDamaged)
	}
	header := make([]byte, byteCount)
	if _, err := io.ReadFull(storageCopyReadFunction(self.read), header); err != nil {
		return nil, err
	}
	entry := &storageCopyEntry{}
	if json.Unmarshal(header, entry) != nil || entry.Key == "" || entry.ByteCount < 0 {
		return nil, fmt.Errorf("%w: a copy's journal line", ErrStorageDamaged)
	}
	self.left = entry.ByteCount
	return entry, nil
}

// The bytes of the entry next gave.
func (self *storageCopyJournalReader) Read(content []byte) (int, error) {
	if self.left == 0 {
		return 0, io.EOF
	}
	count, err := self.read(content[:min(int64(len(content)), self.left)])
	self.left -= int64(count)
	return count, err
}

// Reads over the rest of the journal's current content.
func (self *storageCopyJournalReader) skip() error {
	_, err := io.Copy(io.Discard, self)
	return err
}

// Removes a copy that no designation asks for, its directory whole.
func removeStorageCopy(ctx context.Context, storageFs StorageFs, directory string) error {
	return removeStorageStore(ctx, storageFs, directory)
}

// When the copy holds everything as of, by the holder's clock.
func (self *storageCopyState) takenAt() time.Time {
	return time.UnixMilli(self.TakenMs)
}

// The log's tip that the copy holds.
func (self *storageCopyState) pin() *bridge.AuthPin {
	return self.Tip.pin()
}
