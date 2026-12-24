//go:build !sidecar_http && !ios_extension

// What this device made for the store that left it (storage_leave.go) and its own island could not take in: the person's
// view of it, and its way out (§11.13.1's left row; QD-1682).
//
//	what     a change of a mailbox or another repo the network makes one of, a deposit, such as a message on its way to
//	         a colleague, a git push that evs_local_leave.go could not bring over, and the record entries sealed for a
//	         log of the store left, each of which its log orders and its reader checks, so no other log can take one
//	keeps    all of it stays on this device as it was made, and goes to that store should it be the network's again and
//	         take this device back
//	says     the review before the removal (StoreRemovalNotice), and afterwards the device's storage status, by count
//	         (SidecarStorageState.Left), and StorageLeft, item by item
//	export   ExportStorageLeft writes it into a new folder that any program reads: a file change's files, a deposit's
//	         bytes, a git bundle a repo, the record's canonical lines with their bodies (RECORD.md section 9), and
//	         index.jsonl, a line an item. It is the person's own act, since text leaves the sealed store, and it
//	         changes nothing here
//
// Everywhere but the http legs and the iOS extension; a git bundle on the desktop legs alone, whose mounts hold it.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
)

// What a StorageLeftItem is.
type StorageLeftKind string

const (
	StorageLeftKindFile    StorageLeftKind = "file"
	StorageLeftKindMessage StorageLeftKind = "message"
	StorageLeftKindGit     StorageLeftKind = "git"
	StorageLeftKindRecord  StorageLeftKind = "record"
)

// One change, or one log's record entries.
type StorageLeftItem struct {
	Kind StorageLeftKind
	// its repo in the store left, and the name it had there, "" for none
	RepoId Id
	Repo   string
	// a file change's paths, or the branch or tag a git push moved
	Names []string
	// a log's entries; 1 for every other kind
	Count int
	// when it was made, a log's oldest entry
	MadeMs int64
	// its content's bytes, 0 where it is not counted
	ByteCount int64
}

// What an export wrote.
type StorageLeftExport struct {
	// the folder made for it
	Dir   string
	Items []*StorageLeftItem
}

// The kind of a queued change the queue holds for the store left.
func storageLeftKindOf(kind EvsQueueKind) StorageLeftKind {
	switch kind {
	case EvsQueueKindDeposit:
		return StorageLeftKindMessage
	case EvsQueueKindGit:
		return StorageLeftKindGit
	}
	return StorageLeftKindFile
}

// A queued change as an item.
func storageLeftItemOf(record *evsQueueRecord, names map[string]string) *StorageLeftItem {
	item := &StorageLeftItem{
		Kind: storageLeftKindOf(record.Kind), RepoId: record.RepoId, Repo: names[record.RepoId.String()], Count: 1, MadeMs: record.MadeMs,
	}
	if record.Kind == EvsQueueKindGit {
		item.Names = []string{string(evsQueueRefName(record.RefName))}
	}
	if record.Body != nil {
		item.ByteCount += record.Body.Size
	}
	for _, write := range record.Writes {
		item.Names = append(item.Names, write.Path)
		if write.Content != nil {
			item.ByteCount += write.Content.Size
		}
	}
	return item
}

// The record entries this device sealed for logs of a store that left it, a log at a time.
type storageLeftLog struct {
	item    *StorageLeftItem
	entries []*RecordSealedEntry
}

// Clears every entry's key and salt.
func clearStorageLeftLogs(logs []*storageLeftLog) {
	for _, log := range logs {
		for _, entry := range log.entries {
			entry.Clear()
		}
	}
}

// The logs state does not know, with what waits for them. The caller clears them.
func (self *Sidecar) storageLeftLogs(state *ConfigState, names map[string]string) ([]*storageLeftLog, error) {
	record, err := self.Record()
	if err != nil || record == nil {
		return nil, err
	}
	logIds, err := record.writer.chain.PendingLogIds()
	if err != nil {
		return nil, err
	}
	logs := []*storageLeftLog{}
	for _, logId := range logIds {
		if state.Repo(logId) != nil {
			continue
		}
		entries, err := record.writer.chain.Pending(logId)
		if err != nil {
			clearStorageLeftLogs(logs)
			return nil, err
		}
		log := &storageLeftLog{entries: entries}
		logs = append(logs, log)
		if len(entries) == 0 {
			continue
		}
		oldest, err := entries[0].Header()
		if err != nil {
			clearStorageLeftLogs(logs)
			return nil, err
		}
		log.item = &StorageLeftItem{
			Kind: StorageLeftKindRecord, RepoId: logId, Repo: names[logId.String()], Count: len(entries), MadeMs: oldest.Header.GetTimeMillis(),
		}
		for _, entry := range entries {
			log.item.ByteCount += entry.sealedBodyByteCount()
		}
	}
	return slices.DeleteFunc(logs, func(log *storageLeftLog) bool { return log.item == nil }), nil
}

// The queue's changes and the record's logs that stay with a store that left this device; none where the store in use
// is not this device's own island.
func (self *Sidecar) storageLeft() ([]*evsQueueRecord, map[string]string, []*storageLeftLog, error) {
	client := self.EvsClient()
	if inUse, initialized := self.storageJoinInUse(); !initialized || inUse.Mode != StorageModeIsland || client == nil || self.StorageJoinRebinding() {
		return nil, nil, nil, nil
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, nil, nil, err
	}
	records, names, err := client.writeQueue().leftBehind(state.genesisChain)
	if err != nil {
		return nil, nil, nil, err
	}
	logs, err := self.storageLeftLogs(state, names)
	return records, names, logs, err
}

// What stays on this device for a store that left it, the queue's in the order made, then the record's logs.
func (self *Sidecar) StorageLeft() ([]*StorageLeftItem, error) {
	records, names, logs, err := self.storageLeft()
	if err != nil {
		return nil, err
	}
	defer clearStorageLeftLogs(logs)
	items := []*StorageLeftItem{}
	for _, record := range records {
		items = append(items, storageLeftItemOf(record, names))
	}
	for _, log := range logs {
		items = append(items, log.item)
	}
	return items, nil
}

// One line of an export's index.jsonl.
type storageLeftIndexLine struct {
	Kind   StorageLeftKind `json:"kind"`
	RepoId Id              `json:"repo_id"`
	Repo   string          `json:"repo,omitempty"`
	Name   string          `json:"name,omitempty"`
	MadeMs int64           `json:"made_ms"`
	// the file under the export's folder, "" for a removal and for what could not be read
	File    string `json:"file,omitempty"`
	Removed bool   `json:"removed,omitempty"`
	Count   int    `json:"count,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Writes what StorageLeft lists into a new folder under dir, an absolute one that exists. Only from the person's own
// act: ErrSidecarActRefused otherwise. A change whose content does not read is named in the index with why, and the rest
// is written.
func (self *Sidecar) ExportStorageLeft(ctx context.Context, dir string, origin SidecarActOrigin) (*StorageLeftExport, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	records, names, logs, err := self.storageLeft()
	if err != nil {
		return nil, err
	}
	defer clearStorageLeftLogs(logs)
	if len(records) == 0 && len(logs) == 0 {
		return &StorageLeftExport{Items: []*StorageLeftItem{}}, nil
	}
	out := &storageLeftExporter{sidecar: self, queue: self.EvsClient().writeQueue(), names: names, export: &StorageLeftExport{}}
	if out.export.Dir, err = storageLeftFolder(dir, "kept-"+self.clock.Now().UTC().Format("20060102-150405")); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(out.export.Dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	out.root = root
	return out.export, out.run(ctx, records, logs)
}

// Makes dir/name, or the first of its numbered names that is free.
func storageLeftFolder(dir string, name string) (string, error) {
	for i := 1; ; i += 1 {
		folder := filepath.Join(dir, name)
		if 1 < i {
			folder = fmt.Sprintf("%s-%d", folder, i)
		}
		if err := os.Mkdir(folder, 0o700); err == nil || !errors.Is(err, os.ErrExist) {
			return folder, err
		}
	}
}

// One export's run.
type storageLeftExporter struct {
	sidecar *Sidecar
	queue   *evsQueue
	names   map[string]string
	root    *os.Root
	export  *StorageLeftExport
	index   []*storageLeftIndexLine
}

// Writes what every record and log holds into the export's folder, then the index of it all. A change that cannot be read
// stops none of the others.
func (self *storageLeftExporter) run(ctx context.Context, records []*evsQueueRecord, logs []*storageLeftLog) error {
	pushes := map[Id][]*evsQueueRecord{}
	for i, record := range records {
		if err := ctx.Err(); err != nil {
			return err
		}
		self.export.Items = append(self.export.Items, storageLeftItemOf(record, self.names))
		if record.Kind == EvsQueueKindGit {
			pushes[record.RepoId] = append(pushes[record.RepoId], record)
			continue
		}
		if err := self.change(i+1, record); err != nil {
			return err
		}
	}
	for repoId, records := range pushes {
		if err := self.git(ctx, repoId, records); err != nil {
			return err
		}
	}
	for _, log := range logs {
		if err := ctx.Err(); err != nil {
			return err
		}
		self.export.Items = append(self.export.Items, log.item)
		if err := self.record(log); err != nil {
			return err
		}
	}
	return self.write("index.jsonl", func(w io.Writer) error {
		encoder := json.NewEncoder(w)
		for _, line := range self.index {
			if err := encoder.Encode(line); err != nil {
				return err
			}
		}
		return nil
	})
}

// Writes a new file under the folder.
func (self *storageLeftExporter) write(name string, fill func(w io.Writer) error) error {
	if err := self.root.MkdirAll(filepath.Dir(filepath.FromSlash(name)), 0o700); err != nil {
		return err
	}
	file, err := self.root.OpenFile(filepath.FromSlash(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return errors.Join(fill(file), file.Close())
}

// A change's or a deposit's content, the n-th of the queue's.
func (self *storageLeftExporter) change(n int, record *evsQueueRecord) error {
	add := func(name string, file string, content *evsQueueContent) error {
		line := &storageLeftIndexLine{
			Kind: storageLeftKindOf(record.Kind), RepoId: record.RepoId, Repo: self.names[record.RepoId.String()], Name: name, MadeMs: record.MadeMs,
		}
		self.index = append(self.index, line)
		if content == nil {
			line.Removed = true
			return nil
		}
		reader, err := self.queue.openContent(record.RepoId, record.QueueId, content)
		if err != nil {
			return err
		}
		defer reader.Close()
		err = self.write(file, func(w io.Writer) error {
			_, err := io.Copy(w, reader)
			return err
		})
		if errors.Is(err, ErrEvsQueueContent) {
			// not what was kept: nothing of it is passed off as the person's text
			line.Error = err.Error()
			return self.root.Remove(filepath.FromSlash(file))
		}
		line.File = file
		return err
	}
	if record.Kind == EvsQueueKindDeposit {
		return add("", fmt.Sprintf("messages/%04d.eml", n), record.Body)
	}
	for i, write := range record.Writes {
		file := path.Join("files", fmt.Sprintf("%04d", n), write.Path)
		if !filepath.IsLocal(filepath.FromSlash(write.Path)) {
			// a path this system has no file for: the index names it
			file = path.Join("files", fmt.Sprintf("%04d", n), fmt.Sprintf("unnamed-%d", i+1))
		}
		if err := add(write.Path, file, write.Content); err != nil {
			return err
		}
	}
	return nil
}

// A repo's git pushes, as one bundle.
func (self *storageLeftExporter) git(ctx context.Context, repoId Id, records []*evsQueueRecord) error {
	file := "git/" + repoId.String() + ".bundle"
	if err := self.root.MkdirAll("git", 0o700); err != nil {
		return err
	}
	bundler := func() interface {
		bundleGit(ctx context.Context, path string, records []*evsQueueRecord) (bool, error)
	} {
		self.queue.client.stateLock.Lock()
		defer self.queue.client.stateLock.Unlock()
		bundler, _ := self.queue.client.localTier.(interface {
			bundleGit(ctx context.Context, path string, records []*evsQueueRecord) (bool, error)
		})
		return bundler
	}()
	written, reason := false, "no mount of this device holds its commits"
	if bundler != nil {
		var err error
		if written, err = bundler.bundleGit(ctx, filepath.Join(self.export.Dir, filepath.FromSlash(file)), records); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			reason = err.Error()
		}
	}
	for _, record := range records {
		line := &storageLeftIndexLine{
			Kind: StorageLeftKindGit, RepoId: repoId, Repo: self.names[repoId.String()], Name: string(evsQueueRefName(record.RefName)), MadeMs: record.MadeMs,
		}
		switch {
		case record.Git.New == "":
			line.Removed = true
		case written:
			line.File = file
		default:
			line.Error = reason
		}
		self.index = append(self.index, line)
	}
	return nil
}

// A log's entries as the record's canonical lines with their bodies, as `ur record export` writes them. One whose body
// no export carries (its reader's rules, RECORD.md sections 6.4 and 9) goes as its header alone.
func (self *storageLeftExporter) record(log *storageLeftLog) error {
	record, err := self.sidecar.Record()
	if err != nil {
		return err
	}
	file := "record/" + log.item.RepoId.String() + ".jsonl"
	self.index = append(self.index, &storageLeftIndexLine{
		Kind: StorageLeftKindRecord, RepoId: log.item.RepoId, Repo: log.item.Repo, MadeMs: log.item.MadeMs, Count: log.item.Count, File: file,
	})
	return self.write(file, func(w io.Writer) error {
		for _, sealed := range log.entries {
			if err := record.writeJournaled(w, sealed); err != nil {
				return err
			}
		}
		return nil
	})
}

// Writes a journaled entry's canonical line, its body opened by the key the journal keeps until the entry is delivered.
func (self *SidecarRecord) writeJournaled(w io.Writer, sealed *RecordSealedEntry) error {
	header, err := sealed.Header()
	if err != nil {
		return err
	}
	row, err := RecordSlotRowJoin(sealed.Key, sealed.Salt)
	if err != nil {
		return err
	}
	defer clear(row)
	body := BlobOf(sealed.SealedBody)
	if sealed.bodyFile != nil {
		if body, err = recordReadFileBlob(self.writer.store, NewBlobBudget(int64(self.writer.settings.ReadBodyByteCount)), sealed.bodyFile); err != nil {
			return err
		}
	}
	defer body.Close()
	entry := &RecordReadEntry{
		LogId: sealed.LogId, EntryId: sealed.EntryId, Header: header, SignedBytes: sealed.Signed, Leaf: sealed.Leaf,
		State: RecordEntryLive, Version: sealed.Version,
	}
	if err := self.reader.openBody(sealed.LogId, self.writer.sidecarId, entry, &recordEntryFields{version: sealed.Version}, body, map[uint32][]byte{0: row}, true); err != nil {
		return err
	}
	if entry.CommittedBlob != nil {
		defer entry.CommittedBlob.Close()
	}
	args := &RecordExportArgs{LogId: sealed.LogId, Format: RecordExportFormatJsonl, Bodies: true}
	lines, err := self.export.lines(self.writer.auth(), args, []*RecordReadEntry{entry}, nil)
	if err != nil {
		args.Bodies = false
		if lines, err = self.export.lines(self.writer.auth(), args, []*RecordReadEntry{entry}, nil); err != nil {
			return err
		}
	}
	return recordExportWriteLines(w, lines)
}
