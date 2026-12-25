//go:build !sidecar_http && !ios_extension

// What this device made for the store that left it (storage_leave.go) and its own island could not take in: the person's
// view of it, and its way out (§11.13.1's left row; QD-1682).
//
//	what     a change of a mailbox or another repo the network makes one of, a deposit, such as a message on its way to
//	         a colleague, a git push that evs_local_leave.go could not bring over, and the record entries sealed for a
//	         log of the store left, each of which its log orders and its reader checks, so no other log can take one
//	joined   a device that came to another network's store since holds it all the same, and what was on its way onto its
//	         island and had not come stays with it: that store takes none of it. Its island named the network's store in
//	         place is no other store, and takes it on
//	import   what an import of an older export took from the store in use and this device still held: the versions past
//	         the export, and the changes that waited for the store it was taken from (evs_imported_aside.go), listed on
//	         an island and on the network's store alike
//	keeps    all of it stays on this device as it was made, and goes to that store should it be the network's again and
//	         take this device back
//	says     the review before the removal (StoreRemovalNotice), and afterwards the device's storage status, by count
//	         (SidecarStorageState.Left), and StorageLeft, item by item
//	export   ExportStorageLeft writes it into a new folder that any program reads: a file change's files, a deposit's
//	         bytes, a git bundle a repo, the record's canonical lines with their bodies (RECORD.md section 9), and
//	         index.jsonl, a line an item. A push that a later one took off its branch lies in its bundle at a ref that no
//	         clone brings, so the index names each push's ref. A bundle holds of a git-lfs file its pointer alone, so it
//	         names each such file too, with where its content is. It is the person's own act, since text leaves the sealed
//	         store, and it changes nothing here. What is kept here exists nowhere else, so one item that does not read, or
//	         that the folder does not take, stops no other: the index names it with why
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
	// an import of an older export took it from the store in use, and it was set aside (evs_imported_aside.go)
	Imported bool
}

// What an export wrote.
type StorageLeftExport struct {
	// the folder made for it
	Dir   string
	Items []*StorageLeftItem
	// how many files, messages, git pushes and record entries are not in it, each named in the index with why
	UnwrittenCount int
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
		Imported: record.Kept != nil,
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

// The queue's changes and the record's logs that stay with a store that left this device, on the network's store it came
// to since too, and what an import set aside (evs_imported_aside.go).
func (self *Sidecar) storageLeft() ([]*evsQueueRecord, map[string]string, []*storageLeftLog, error) {
	client := self.EvsClient()
	inUse, initialized := self.storageJoinInUse()
	if !initialized || client == nil || self.StorageJoinRebinding() {
		return nil, nil, nil, nil
	}
	island := inUse.Mode == StorageModeIsland || self.storageNamedOwnIsland(inUse)
	state, err := self.verifiedConfigState()
	if err != nil && !island {
		// no state of the network's log yet, as while its holder is away: which store a change is for is not judged
		records, names, err := client.writeQueue().aside()
		return records, names, nil, err
	}
	if err != nil {
		return nil, nil, nil, err
	}
	records, names, err := client.writeQueue().leftBehind(state.genesisChain, island)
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
	// the ref of the bundle that has a push's commits where the branch Name has not, as after a later push took them off
	// it: git clones no such ref, and `git fetch <bundle> <ref>` brings it. "" where the branch has them
	Ref string `json:"ref,omitempty"`
	// the file of the branch Name that the line is of, "" for the branch itself
	Path   string `json:"path,omitempty"`
	MadeMs int64  `json:"made_ms"`
	// the file under the export's folder, "" for a removal and for what could not be read
	File string `json:"file,omitempty"`
	// the ref of a git push in its bundle: a clone brings a branch alone, and any other is fetched by its name
	Ref     string `json:"ref,omitempty"`
	Removed bool   `json:"removed,omitempty"`
	Count   int    `json:"count,omitempty"`
	Error   string `json:"error,omitempty"`
}

// What a git bundle took of the pushes it was asked for (EvsMounts.bundleGit).
type storageLeftBundle struct {
	// for each push why its commits are not in the bundle, nil where they are
	Unread []error
	// for each push the ref of the bundle that has them, "" for none
	Refs []string
	// the files whose content git-lfs keeps beside git
	Lfs []*storageLeftBundleLfs
}

// A file of a bundled branch that is there as a git-lfs pointer.
type storageLeftBundleLfs struct {
	RefName []byte
	Path    string
	// where its content is
	Err error
}

// Writes what StorageLeft lists into a new folder under dir, an absolute one that exists. Only from the person's own
// act: ErrSidecarActRefused otherwise. A change or a record entry that does not read is named in the index with why, and
// the rest is written. An error beside an export says that the folder took no more or that ctx ended: the folder, which
// the error names too, holds what was written until then, with its index.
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
	out := &storageLeftExporter{record: self.Record, queue: self.EvsClient().writeQueue(), names: names, export: &StorageLeftExport{}}
	if out.export.Dir, err = storageLeftFolder(dir, "kept-"+self.clock.Now().UTC().Format("20060102-150405")); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(out.export.Dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	out.root = root
	if err := out.run(ctx, records, logs); err != nil {
		return out.export, fmt.Errorf("not everything could be written, and what was is in %s: %w", out.export.Dir, err)
	}
	return out.export, nil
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
	// this device's record, asked for where a log has entries that stay
	record func() (*SidecarRecord, error)
	queue  *evsQueue
	names  map[string]string
	root   *os.Root
	export *StorageLeftExport
	index  []*storageLeftIndexLine
	// the first thing the folder did not take
	unwritten error
}

// Writes every item and then the index, which names what is not in the folder with why. An error is ctx's end, after which
// no further item is begun, or the first thing the folder did not take.
func (self *storageLeftExporter) run(ctx context.Context, records []*evsQueueRecord, logs []*storageLeftLog) error {
	self.items(ctx, records, logs)
	err := self.write("index.jsonl", func(file *os.File) error {
		encoder := json.NewEncoder(file)
		for _, line := range self.index {
			if err := encoder.Encode(line); err != nil {
				return err
			}
		}
		return nil
	})
	return errors.Join(ctx.Err(), self.unwritten, err)
}

// Writes the changes, then the git pushes, then the record entries, until ctx ends.
func (self *storageLeftExporter) items(ctx context.Context, records []*evsQueueRecord, logs []*storageLeftLog) {
	pushes := map[Id][]*evsQueueRecord{}
	for i, record := range records {
		if ctx.Err() != nil {
			return
		}
		self.export.Items = append(self.export.Items, storageLeftItemOf(record, self.names))
		if record.Kind == EvsQueueKindGit {
			pushes[record.RepoId] = append(pushes[record.RepoId], record)
			continue
		}
		self.change(i+1, record)
	}
	for repoId, records := range pushes {
		if ctx.Err() != nil {
			return
		}
		self.git(ctx, repoId, records)
	}
	for _, log := range logs {
		if ctx.Err() != nil {
			return
		}
		self.export.Items = append(self.export.Items, log.item)
		self.entries(ctx, log)
	}
}

// What an item's own content failed with, as opposed to the folder it goes to.
type storageLeftUnread struct {
	err error
}

// The words of what the content failed with.
func (self *storageLeftUnread) Error() string {
	return self.err.Error()
}

// Lets errors.Is and errors.As reach what the content failed with.
func (self *storageLeftUnread) Unwrap() error {
	return self.err
}

// Names in line why its item is not in the folder.
func (self *storageLeftExporter) leftOut(line *storageLeftIndexLine, err error) {
	line.File, line.Error = "", err.Error()
	self.export.UnwrittenCount += max(1, line.Count)
	var unread *storageLeftUnread
	if !errors.As(err, &unread) && self.unwritten == nil {
		self.unwritten = err
	}
}

// Makes a new file under the folder.
func (self *storageLeftExporter) create(name string) (*os.File, error) {
	name = filepath.FromSlash(name)
	if err := self.root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		return nil, err
	}
	return self.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// Writes a new file under the folder, whole or not at all.
func (self *storageLeftExporter) write(name string, fill func(file *os.File) error) error {
	file, err := self.create(name)
	if err != nil {
		return err
	}
	if err := errors.Join(fill(file), file.Close()); err != nil {
		// nothing of it is passed off as the person's text
		_ = self.root.Remove(filepath.FromSlash(name))
		return err
	}
	return nil
}

// A change's or a deposit's content, the n-th of the queue's.
func (self *storageLeftExporter) change(n int, record *evsQueueRecord) {
	add := func(name string, file string, content *evsQueueContent) {
		line := &storageLeftIndexLine{
			Kind: storageLeftKindOf(record.Kind), RepoId: record.RepoId, Repo: self.names[record.RepoId.String()], Name: name, MadeMs: record.MadeMs,
		}
		self.index = append(self.index, line)
		if content == nil {
			line.Removed = true
			return
		}
		line.File = file
		if err := self.write(file, func(file *os.File) error { return self.copyContent(file, record, content) }); err != nil {
			self.leftOut(line, err)
		}
	}
	if record.Kind == EvsQueueKindDeposit {
		if record.Body != nil {
			add("", fmt.Sprintf("messages/%04d.eml", n), record.Body)
		}
		return
	}
	for i, write := range record.Writes {
		file := path.Join("files", fmt.Sprintf("%04d", n), write.Path)
		if !filepath.IsLocal(filepath.FromSlash(write.Path)) {
			// a path this system has no file for: the index names it
			file = path.Join("files", fmt.Sprintf("%04d", n), fmt.Sprintf("unnamed-%d", i+1))
		}
		add(write.Path, file, write.Content)
	}
}

// Copies kept content into file; a *storageLeftUnread where it does not read as it was kept.
func (self *storageLeftExporter) copyContent(file *os.File, record *evsQueueRecord, content *evsQueueContent) error {
	reader, err := self.queue.openContent(record.RepoId, record.QueueId, content)
	if err != nil {
		return &storageLeftUnread{err: err}
	}
	defer reader.Close()
	_, err = io.Copy(file, storageLeftReader{reader: reader})
	return err
}

// Marks what reader fails with as the content's own failure.
type storageLeftReader struct {
	reader io.Reader
}

// Reads on, and marks any failure but the content's end.
func (self storageLeftReader) Read(p []byte) (int, error) {
	n, err := self.reader.Read(p)
	if err != nil && err != io.EOF {
		err = &storageLeftUnread{err: err}
	}
	return n, err
}

// A repo's git pushes, as one bundle.
func (self *storageLeftExporter) git(ctx context.Context, repoId Id, records []*evsQueueRecord) {
	file := "git/" + repoId.String() + ".bundle"
	bundler := func() interface {
		bundleGit(ctx context.Context, path string, records []*evsQueueRecord) (*storageLeftBundle, error)
	} {
		self.queue.client.stateLock.Lock()
		defer self.queue.client.stateLock.Unlock()
		bundler, _ := self.queue.client.localTier.(interface {
			bundleGit(ctx context.Context, path string, records []*evsQueueRecord) (*storageLeftBundle, error)
		})
		return bundler
	}()
	bundle := (*storageLeftBundle)(nil)
	var reason error = &storageLeftUnread{err: errors.New("no mount of this device holds its commits")}
	if bundler != nil {
		if err := self.root.MkdirAll("git", 0o700); err != nil {
			reason = err
		} else if bundle, err = bundler.bundleGit(ctx, filepath.Join(self.export.Dir, filepath.FromSlash(file)), records); err != nil {
			// git says why, and not whether the folder or the mount failed it
			bundle, reason = nil, &storageLeftUnread{err: err}
		}
	}
	for i, record := range records {
		line := &storageLeftIndexLine{
			Kind: StorageLeftKindGit, RepoId: repoId, Repo: self.names[repoId.String()], Name: string(evsQueueRefName(record.RefName)), MadeMs: record.MadeMs,
		}
		self.index = append(self.index, line)
		switch {
		case record.Git.New == "":
			line.Removed = true
		case bundle == nil:
			self.leftOut(line, reason)
		case bundle.Unread[i] != nil:
			self.leftOut(line, &storageLeftUnread{err: bundle.Unread[i]})
		default:
			line.File, line.Ref = file, bundle.Refs[i]
		}
	}
	if bundle == nil {
		return
	}
	for _, lfs := range bundle.Lfs {
		line := &storageLeftIndexLine{
			Kind: StorageLeftKindGit, RepoId: repoId, Repo: self.names[repoId.String()], Name: string(evsQueueRefName(lfs.RefName)), Path: lfs.Path,
			MadeMs: records[len(records)-1].MadeMs,
		}
		self.index = append(self.index, line)
		self.leftOut(line, &storageLeftUnread{err: lfs.Err})
	}
}

// A log's entries as the record's canonical lines with their bodies, as `ur record export` writes them. One whose body
// no export carries (its reader's rules, RECORD.md sections 6.4 and 9) goes as its header alone, and one that does not
// read has a line of the index to itself.
func (self *storageLeftExporter) entries(ctx context.Context, log *storageLeftLog) {
	line := func(count int) *storageLeftIndexLine {
		line := &storageLeftIndexLine{Kind: StorageLeftKindRecord, RepoId: log.item.RepoId, Repo: log.item.Repo, MadeMs: log.item.MadeMs, Count: count}
		self.index = append(self.index, line)
		return line
	}
	record, err := self.record()
	if err != nil {
		self.leftOut(line(len(log.entries)), &storageLeftUnread{err: err})
		return
	}
	name := "record/" + log.item.RepoId.String() + ".jsonl"
	file, err := self.create(name)
	if err != nil {
		self.leftOut(line(len(log.entries)), err)
		return
	}
	unreadCount := 0
	count, err := record.writeJournaledEntries(ctx, file, log.entries, func(sealed *RecordSealedEntry, err error) {
		unreadCount += 1
		unread := line(1)
		unread.Name = sealed.EntryId.String()
		if header, err := sealed.Header(); err == nil {
			unread.MadeMs = header.Header.GetTimeMillis()
		}
		self.leftOut(unread, err)
	})
	if err = errors.Join(err, file.Close()); err != nil {
		self.leftOut(line(len(log.entries)-count-unreadCount), err)
	}
	if count == 0 {
		// what there is to say of its entries the index says
		_ = self.root.Remove(filepath.FromSlash(name))
		return
	}
	line(count).File = name
}

// Writes journaled entries' lines into file until ctx ends, and answers how many file holds, each whole. One that does
// not read is given to unread with a *storageLeftUnread. An error is file's, which ends the writing.
func (self *SidecarRecord) writeJournaledEntries(ctx context.Context, file *os.File, entries []*RecordSealedEntry, unread func(sealed *RecordSealedEntry, err error)) (int, error) {
	count := 0
	for _, sealed := range entries {
		if ctx.Err() != nil {
			break
		}
		start, err := file.Seek(0, io.SeekCurrent)
		if err != nil {
			return count, err
		}
		out := &storageLeftWriter{writer: file}
		unreadErr := self.writeJournaled(out, sealed)
		if unreadErr == nil {
			count += 1
			continue
		}
		// the start of a line that stopped is no line
		if err := file.Truncate(start); err != nil {
			return 0, errors.Join(out.err, err)
		}
		if out.err != nil {
			return count, out.err
		}
		if _, err := file.Seek(start, io.SeekStart); err != nil {
			return count, err
		}
		unread(sealed, &storageLeftUnread{err: unreadErr})
	}
	return count, nil
}

// Keeps what writer fails with, to tell it from a failure of what is written.
type storageLeftWriter struct {
	writer io.Writer
	err    error
}

// Writes on, and keeps the last failure.
func (self *storageLeftWriter) Write(p []byte) (int, error) {
	n, err := self.writer.Write(p)
	if err != nil {
		self.err = err
	}
	return n, err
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
