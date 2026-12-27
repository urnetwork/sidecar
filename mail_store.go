//go:build !ios_extension

// mailStore (MAIL-M7-06): what MAIL's writers and readers need of one mail repo's file-mode ref, by path, so the
// message list (i/), the flags (f/), the spam model (s/model) and the view over them are written against it and tested
// with no evs. It reads a file's newest version with that version, lists a directory, and writes paths in one push,
// each only while its path still stands at the version its writer read: a path CAS, which is how §15.7's racing
// writers meet ("a racing i/ write gets a path 409 and re-reads", §11.8's 5g).
//
// A file no reader or writer holds whole, a message of up to DepositMaxByteCount, streams (R-EVS-14, owner decision
// 815): ReadBlob gives it in a blob (blob.go), in memory within its read's budget and past it in the sealed local
// store, and a write takes it as a Source read at offsets, which evs reads again at each plan, parts of it joined in
// place (BlobConcat). Read and a write's Content hold bytes, for the files bounded small: segments and records.
//
// mailEvsStore is the store over EvsRepo. Its reads are EvsRepo's verified ReadHead and List, held to this device's
// own pushes (evs_read.go's own pushes row), so a read right after the store's own write gives the version that write
// made, though evs's head cache has not reached it, and a write held to it lands at once. Its write is one
// WritePaths push, each path one EvsPathWrite held to the version its writer read (EvsPathWrite.IfVersion; QD-721,
// question mail-m7-06-evs-path-precondition): 0 for a path read as absent, the create-only write §15.7 asks of
// addr/, burner/, o/ and ingest's m/. evs's planner checks that version against its own read and states it as the
// push's base_entry_version, so the CAS spans the writer's read to the commit, and a writer that built its bytes from
// an older read gets a conflict naming its path instead of replacing what another writer committed in between. A 409
// PATH_CONFLICT comes back as ErrMailStoreConflict with the store's paths its token paths are; one that names none
// of the write's paths, evs refusing only a parent directory's delta that another writer's creation raced, moved
// nothing the writer read, so the store plans the write again, at most DirectoryRetryCount times. A write carries
// ingest's outside mark on m/, which the in-ref search index's rows take (MAIL-M10-01), and s/model's reserved writer,
// whose versions are versionless in the format2 gate (reservedOptions).
//
// On Community the outbox's store (mailOutboxStore; D-SMTP-24, D-MAIL-18, owner decision 816) is one a device that does
// not hold the mailbox reaches through §11.11's cache and write queue (evs_queue.go), so a desktop sends its own mail
// while the holder is away:
//
//	write    a push made while a change of this store waits in the device's queue, or one whose online try met the
//	         holder away (EVS_HOLDER_OFFLINE, a store's cut-over or a revocation first), waits in the queue as one file
//	         change of every path it names, delivered in the order made (evs_queue_deliver.go). Each path is held as it
//	         is online: to the queued change its writer read, to a create-only write's empty history, else to the
//	         version read; a path its writer read at the holder's version while a change of it waits, or held to a change
//	         no longer its newest, is a conflict at once, and the writer reads again. A write carrying ingest's outside
//	         mark or a reserved writer is none of the outbox's and goes online
//	join     a push naming Joins, an or/ record naming its o/ entry (mail_smtp_mailbox.go's WriteOutcomes), goes into
//	         the waiting change of that path rather than a change of its own, where the queue takes a join of it
//	         (evs_queue_join.go: not yet picked for delivery, no attempt sent) and no other waiting change writes its
//	         paths, so the holder takes a desktop's away-send whole, its o/ entry with its or/ record, and no other
//	         prover host can list the entry at the holder without the record (QD-1885); a path the change writes is
//	         named by its version as any queued write names its change. Else the push waits behind it as any other
//	read     a path's newest queued change comes from the cache, checked whole as delivery checks it
//	         (evs_queue_read.go), so a read-back compares against the cache's sealed copy; its version is the queue_id's
//	         under mailQueuedVersionBit, which a writer's IfVersion carries back to name the change, and a queued removal
//	         reads absent. Every other read asks not to wait (EvsReadArgs.NoWait): what the cache cannot answer while the
//	         holder is away answers EVS_HOLDER_OFFLINE at once
//	shown    a list of a person's mail and a message he opens read this device's own waiting changes too
//	         (mailShownStore): what he sent or marked while the holder is away shows at once
//	listed   his lists and searches read as shown and never wait for the holder (mailListedStore): what this device did
//	         not read before the holder went away answers EVS_HOLDER_OFFLINE, and the list passes it over (mail_view.go)
//	list     a listing away from the holder is evs's from the cache (evs_list_offline.go; QD-1886): the listing this
//	         device verified at the newest head, with its own waiting changes over it, for every reader but the two
//	         the holder row names. A write held to what it showed meets PATH_CONFLICT at delivery
//	holder   readAtHolder, writeAtHolder and listAtHolder (mailStoreAtHolder) read, write and list at the holder alone,
//	         never the cache or the queue: what or/'s hand-off commits through (mail_smtp_mailbox.go's
//	         WriteOutcomesAtHolder), and what o/ and or/ list, so no prover host judges an entry from the cache; and
//	         what a copy followed by a separate deposit uses. A copy sharing one push with o/ and or/ may plan from
//	         the cache. Its watcher retries at the holder after a conflict (QD-1897, QD-2010)
//	queued   queuedPaths names the paths a waiting change of this repo and ref writes: what o/ lists while the holder
//	         is away (SmtpHolderMailbox.ListQueuedOutbox), except entries still waiting on their copy
//
// Every other store writes online and reads waiting as above, and on a hosted store, an island and the holder's own
// nothing queues. A write that may have reached the holder before it went away and then queued again is held to the
// same versions, so its second delivery meets PATH_CONFLICT rather than writing twice.
//
// Paths are a mail repo's own, as mail_paths.go spells them, and are never logged (I-13). On every leg, sidecar_http
// included: a page Worker reads mail through the same store.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

var (
	// A conditional write found a path moved since its writer read it: another version stands there, or the path the
	// writer read as absent now stands (evs's PATH_CONFLICT). Nothing was written, and the writer reads again.
	// errors.As finds the *MailStoreConflictError naming the paths.
	ErrMailStoreConflict = errors.New("mail store: a path moved since it was read")
	// A file larger than its reader bounds the read to: a segment no writer that follows MAIL-FORMAT.md makes.
	ErrMailStoreTooLarge = errors.New("mail store: a file past its bound")
	// A read or write at the holder (mailStoreAtHolder) of a path a change of which waits in this device's write queue,
	// which the holder has not had: nothing was read or written.
	ErrMailStoreQueued = errors.New("mail store: a change of the path waits in this device's write queue")
)

// Whether err is of a file evs served whose bytes do not open, or run past their reader's bound: every read of that
// version ends the same, so the mail that waits on it would wait for good, and its reader passes it over as one that
// does not decode. Never a read that failed, or a key still on its way to this device.
func mailStoreUnopened(err error) bool {
	return errors.Is(err, ErrMailStoreTooLarge) || errors.Is(err, ErrEvsSealInvalid) || errors.Is(err, ErrEvsObjectMissing) ||
		errors.Is(err, ErrEvsEntryRefused) || errors.Is(err, ErrEvsErased)
}

// The top bit of a mail store version that names a queued change (the file header's read row), which no evs version
// reaches.
const mailQueuedVersionBit = uint64(1) << 63

// The version a read of queueId's queued change answers: the first 8 bytes of SHA-256 over the whole id under
// mailQueuedVersionBit, since an id's leading bytes are its millisecond, which two changes may share.
func mailQueuedVersion(queueId Id) uint64 {
	sum := sha256.Sum256(queueId[:])
	return mailQueuedVersionBit | binary.BigEndian.Uint64(sum[:8])
}

// The paths of a write that moved, a subset of what the write named, in its order.
type MailStoreConflictError struct {
	Paths []string
}

// The count only: a path is never logged (I-13).
func (self *MailStoreConflictError) Error() string {
	return fmt.Sprintf("%s: %d paths", ErrMailStoreConflict, len(self.Paths))
}

// ErrMailStoreConflict, which every conflict is.
func (self *MailStoreConflictError) Unwrap() error {
	return ErrMailStoreConflict
}

// Whether err is a conflict that names path.
func mailStoreConflictOn(err error, path string) bool {
	var conflict *MailStoreConflictError
	if !errors.As(err, &conflict) {
		return false
	}
	for _, conflicted := range conflict.Paths {
		if conflicted == path {
			return true
		}
	}
	return false
}

// What the mailbox's writers and its view are tuned by (MAIL-M7-06).
type MailStoreSettings struct {
	// How many times a writer reads again after a conflict on its own path before it gives the conflict back. Racing
	// ingests and flag writes of one mailbox meet a few times at most; non-positive tries once.
	WriteRetryCount int
	// How many times the store over evs plans a write again after evs refused only a parent directory's delta, which
	// another writer's creation or removal in that directory raced, and none of the write's own paths, or after the
	// mailbox's other writers overtook every plan or a read. Each plan holds every path to its writer's version again;
	// non-positive tries once.
	DirectoryRetryCount int
	// The entries a view's page holds when its caller names no limit. Non-positive takes 1.
	PageEntryCount int
	// The months whose order a view keeps between pages, about 112 bytes a message: a phone pages a month at a
	// time, and two keep a page that crosses a month's end from reading either again. Non-positive keeps the one
	// being read.
	CachedMonthCount int
	// The months a list reads beside the one it is at, once a whole month did not fill the page: a sparse folder spans
	// years, and each month waits on the store several times. Each holds what a cached month does until the list comes
	// to it. Non-positive reads one month after another.
	MonthAheadCount int
	// The i/ segments a view keeps decoded between pages, each at most 1 MiB. Non-positive keeps none, and each
	// page reads its segments again.
	CachedSegmentCount int
	// spam_score, parts per thousand, from which a message with no person's verdict counts as spam (§15.9). 0 counts
	// everything as spam; past 1,000 counts nothing.
	SpamScoreThreshold uint32
}

// The one default.
func DefaultMailStoreSettings() *MailStoreSettings {
	return &MailStoreSettings{
		WriteRetryCount:     8,
		DirectoryRetryCount: 8,
		PageEntryCount:      50,
		CachedMonthCount:    2,
		MonthAheadCount:     3,
		CachedSegmentCount:  2,
		SpamScoreThreshold:  DefaultMailSpamSettings().ScoreThreshold,
	}
}

// One path of a conditional write.
type mailStoreWrite struct {
	Path    string
	Content []byte
	// The content in place of Content, for a file no writer holds whole, a message (R-EVS-14, owner decision 815): a
	// *Blob, a view of blobs (BlobSection, BlobConcat), an io.SectionReader or a bytes.Reader. evs reads it at each
	// plan and a writer's retry sends the write again, so its size and bytes hold still until the writer is done with
	// the write.
	Source BlobSource
	// The path's version its writer read, 0 for a path it read as absent.
	IfVersion uint64
	// Requires a path with no history, including no removal. Used for an effect's one outbox entry.
	CreateOnce bool
	// The content came from outside the network, a received message: the in-ref search index's rows of it carry the
	// outside bit (EvsPathWrite.Outside; §11.14), which ingest sets on m/ for every message MailEntryUntrusted marks.
	Outside bool
	// The reserved writer the write is (§11.7's choose row): EvsReservedMailModel for s/model, whose versions are
	// versionless in the format2 gate and versioned in a locked mailbox; EvsReservedNone, the rest, keeping each path's
	// setting.
	Reserved EvsReservedWriter
	// Removes the path instead of writing it, Content and Source unread: an outbox entry once sent and an expired
	// outcome record (mail_smtp_mailbox.go). Held to IfVersion as a write is, and a removed path reads absent, its
	// version 0.
	Remove bool
	// A path whose waiting change in this device's write queue the push joins rather than waiting behind it, so the
	// holder takes both in one push (the file header's join row): an or/ record's o/ entry. "" for none, and where no
	// change of it waits to be joined the push goes as any other.
	Joins string
	// Set by evs's store as the write lands: the ref version of the one push that took it with the writes beside it. 0
	// where it waits in this device's queue.
	pushVersion uint64
}

// What the write puts at its path, as evs reads it: Source, else Content.
func (self *mailStoreWrite) content() BlobSource {
	if self.Source != nil {
		return self.Source
	}
	return bytes.NewReader(self.Content)
}

// One mail repo's file-mode ref, by path. Implementations are safe for concurrent use.
type mailStore interface {
	// The newest committed content of path and its version, refusing with ErrMailStoreTooLarge past maxByteCount
	// bytes and with ErrEvsPathAbsent where no file stands. The bytes are the caller's to keep.
	Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error)
	// Read for a file no reader holds whole, a message (R-EVS-14, owner decision 815): the content, verified whole,
	// in a blob the caller reads at offsets or through its Reader and then closes; refused as Read refuses, with no
	// blob left.
	ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error)
	// The names of directory's children, in no order: ErrEvsPathAbsent where no directory stands.
	List(ctx context.Context, directory string) ([]string, error)
	// Writes every path in one push, all or none, each only while it stands at its IfVersion; else a
	// *MailStoreConflictError naming those that moved, and nothing is written. Each path's new version, in order.
	Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error)
}

// What a store another device may hold reads and writes at the holder alone (the file header's holder and queued
// rows). A store without it, an in-memory one or one no other device holds, is its own holder (mailStoreHolderOf).
type mailStoreAtHolder interface {
	// The holder's newest committed version of path, never the cache's or a queued change's: ErrMailStoreQueued where a
	// change of path waits in this device's queue, and the holder's absence, an *EvsHolderOfflineError, at once.
	readAtHolder(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error)
	// Write, committed at the holder or not at all, never queued: ErrMailStoreQueued where a change of one of its paths
	// waits, and the holder's absence at once.
	writeAtHolder(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error)
	// List as the holder answers it, never the cache's listing or a queued change: the holder's absence, an
	// *EvsHolderOfflineError, at once.
	listAtHolder(ctx context.Context, directory string) ([]string, error)
	// The paths under directory that a waiting change of this store's repo and ref writes, none where nothing waits.
	queuedPaths(ctx context.Context, directory string) ([]string, error)
}

// What a store tells a reader that keeps a directory's files between its reads (mail_block_store.go). A store without
// it, an in-memory one, has every file read each time.
type mailStoreMoves interface {
	// List, with whether a path may have moved since the mark an earlier call gave, everything without one, and the
	// mark to ask from next, nil where the next call can tell nothing. The pushes own names by their version, which the
	// caller made and keeps the files of, move nothing.
	listMoves(ctx context.Context, directory string, since *evsHeadMark, own func(version uint64) bool) (names []string, moved func(path string) bool, mark *evsHeadMark, err error)
}

// What a store gives a reader of hundreds of small files (mail_imap_session.go's FETCH). A store without it, an
// in-memory one, has each read by itself.
type mailStoreTogether interface {
	// A reader of the store's small files, which the caller closes.
	together() mailTogether
}

// Reads of small files, one after another. Not for concurrent use.
type mailTogether interface {
	// ReadBlob for each of paths, in as few requests as the store takes: nil for one ReadBlob is to be asked for, which
	// gives its content or its error. The caller closes what it is given.
	read(ctx context.Context, paths []string, maxByteCount int64) []*Blob
	close()
}

// store's List with what moved since a mark: its own answer where it has one, else that everything did.
func mailStoreListMoves(ctx context.Context, store mailStore, directory string, since *evsHeadMark, own func(version uint64) bool) ([]string, func(path string) bool, *evsHeadMark, error) {
	if moves, ok := store.(mailStoreMoves); ok {
		return moves.listMoves(ctx, directory, since, own)
	}
	names, err := store.List(ctx, directory)
	return names, func(path string) bool { return true }, nil, err
}

// store's reads and writes at its holder: its own where it has them, else store's, which is its own holder.
func mailStoreHolderOf(store mailStore) mailStoreAtHolder {
	if holder, ok := store.(mailStoreAtHolder); ok {
		return holder
	}
	return &mailStoreHeldHere{store: store}
}

// A store no other device holds, as its holder reaches it: its reads and writes are the holder's, and nothing queues.
type mailStoreHeldHere struct {
	store mailStore
}

// See mailStoreAtHolder: the store's own read.
func (self *mailStoreHeldHere) readAtHolder(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	return self.store.Read(ctx, path, maxByteCount)
}

// See mailStoreAtHolder: the store's own write.
func (self *mailStoreHeldHere) writeAtHolder(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	return self.store.Write(ctx, writes)
}

// See mailStoreAtHolder: the store's own listing.
func (self *mailStoreHeldHere) listAtHolder(ctx context.Context, directory string) ([]string, error) {
	return self.store.List(ctx, directory)
}

// See mailStoreAtHolder: nothing queues here.
func (self *mailStoreHeldHere) queuedPaths(ctx context.Context, directory string) ([]string, error) {
	return nil, nil
}

// The holder's copy writer. A separate deposit requires a committed copy. A conflict retry also needs the
// holder's current segments and must never make a second waiting change.
type mailStoreListedAtHolder struct {
	mailStore
}

// The holder's current segment, including any appends since the conflict.
func (self *mailStoreListedAtHolder) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	return mailStoreHolderOf(self.mailStore).readAtHolder(ctx, path, maxByteCount)
}

// Only a committed copy can release a separate deposit on resumption.
func (self *mailStoreListedAtHolder) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	if store, ok := self.mailStore.(*mailEvsStore); ok {
		return store.readBlob(ctx, path, maxByteCount, true)
	}
	return self.mailStore.ReadBlob(ctx, path, maxByteCount)
}

// A holder leaving between the listing and the write must leave the copy unqueued.
func (self *mailStoreListedAtHolder) Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	return mailStoreHolderOf(self.mailStore).writeAtHolder(ctx, writes)
}

// See mailStoreAtHolder.listAtHolder.
func (self *mailStoreListedAtHolder) List(ctx context.Context, directory string) ([]string, error) {
	return mailStoreHolderOf(self.mailStore).listAtHolder(ctx, directory)
}

// A writer that keeps what it is given up to a bound, and refuses past it.
type mailBoundedBuffer struct {
	buffer       bytes.Buffer
	maxByteCount int
}

// Keeps data, or refuses all of it with ErrMailStoreTooLarge where it would pass the bound.
func (self *mailBoundedBuffer) Write(data []byte) (int, error) {
	if self.maxByteCount < self.buffer.Len()+len(data) {
		return 0, ErrMailStoreTooLarge
	}
	return self.buffer.Write(data)
}

// Keeps what source gives up to the bound (io.ReaderFrom, which evs's copy of a read takes). A source that says how
// much it has left, as the *BlobReader of evs's reconstruction does, is refused unread past the bound and read within
// it into a buffer of its own size, so no file past the bound, an i/ segment among them, is held (R-EVS-14, owner
// decision 815); any other is read until it passes the bound.
func (self *mailBoundedBuffer) ReadFrom(source io.Reader) (int64, error) {
	room := int64(max(self.maxByteCount-self.buffer.Len(), 0))
	if sized, ok := source.(interface {
		io.Seeker
		Size() int64
	}); ok {
		at, err := sized.Seek(0, io.SeekCurrent)
		if err != nil {
			return 0, err
		}
		left := sized.Size() - at
		if room < left {
			return 0, ErrMailStoreTooLarge
		}
		// and room for the empty read that ends bytes.Buffer.ReadFrom, so it grows no further
		self.buffer.Grow(int(max(left, 0)) + bytes.MinRead)
	}
	read, err := self.buffer.ReadFrom(io.LimitReader(source, room+1))
	if err == nil && room < read {
		return read, ErrMailStoreTooLarge
	}
	return read, err
}

// mailStore over one repo's ref, by EvsRepo's verified reads and its path CAS writes. Safe for concurrent use.
type mailEvsStore struct {
	repo *EvsRepo
	// The ref's name bytes: nil names main, a mailbox's and a group repo's file-mode ref.
	refName  []byte
	settings *MailStoreSettings
	// The outbox's store (mailOutboxStore): the file header's write and read rows.
	outbox bool
	// Which reader of the mailbox's vault/ files the store is, "" for none (mail_vault_gate.go).
	vaultReader mailVaultReader
	// A store a person's mail is shown from (mailShownStore): the file header's shown row.
	shown bool
	// A store a person's lists are read from (mailListedStore): the file header's listed row.
	listed bool
	// On one send's private copy only, seal its conflict retry before publishing the waiting change.
	beforeQueue func(queueId Id, source evsCacheStoreRef) error
}

// The store over repo's ref named refName, main when nil; nil settings are the default.
func newMailEvsStore(repo *EvsRepo, refName []byte, settings *MailStoreSettings) *mailEvsStore {
	if settings == nil {
		settings = DefaultMailStoreSettings()
	}
	return &mailEvsStore{repo: repo, refName: refName, settings: settings}
}

// ctx of the store's own reads.
func (self *mailEvsStore) readContext(ctx context.Context) context.Context {
	if self.vaultReader == "" {
		return ctx
	}
	return withMailVaultReader(ctx, self.vaultReader)
}

// store as the outbox's: a *mailEvsStore's copy whose writes wait in the write queue away from the holder, and whose
// reads answer a path's queued change and never wait (the file header's write and read rows); any other store as it is.
func mailOutboxStore(store mailStore) mailStore {
	evs, ok := store.(*mailEvsStore)
	if !ok || evs.outbox {
		return store
	}
	outbox := *evs
	outbox.outbox = true
	return &outbox
}

// store as a person's mail is shown from: a *mailEvsStore's copy that reads a path's own waiting change first, as its
// listings do, and any other path as store does, waiting for a holder that is away; any other store as it is. Nothing is
// written through it.
func mailShownStore(store mailStore) mailStore {
	evs, ok := store.(*mailEvsStore)
	if !ok || evs.shown {
		return store
	}
	shown := *evs
	shown.shown = true
	return &shown
}

// store as a person's lists read it: mailShownStore's, whose reads never wait for a holder that is away, so a list shows
// what this device read (mail_view.go).
func mailListedStore(store mailStore) mailStore {
	shown, ok := mailShownStore(store).(*mailEvsStore)
	if !ok || shown.listed {
		return store
	}
	listed := *shown
	listed.listed = true
	return &listed
}

// ReadHead's verified newest version, held to maxByteCount.
func (self *mailEvsStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	return self.read(ctx, path, maxByteCount, false)
}

// Re-reads the path from the current head, bypassing the cache.
func (self *mailEvsStore) readFresh(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	return self.read(ctx, path, maxByteCount, true)
}

// The bounded file read, with or without the EVS head cache: the outbox's answers a queued change first and never waits
// (the file header's read row).
func (self *mailEvsStore) read(ctx context.Context, path string, maxByteCount int, fresh bool) ([]byte, uint64, error) {
	ctx = self.readContext(ctx)
	if (self.outbox || self.shown) && !fresh {
		content, version, queued, err := self.readQueued(ctx, path, int64(maxByteCount))
		if queued {
			if err != nil {
				return nil, 0, err
			}
			defer content.Close()
			out := &mailBoundedBuffer{maxByteCount: maxByteCount}
			if _, err := out.ReadFrom(content.Reader()); err != nil {
				return nil, 0, err
			}
			return out.buffer.Bytes(), version, nil
		}
	}
	out := &mailBoundedBuffer{maxByteCount: maxByteCount}
	_, _, segment := parseMailIndexPath(path)
	info, err := self.repo.readHeadContent(ctx, &EvsReadArgs{RefName: self.refName, Path: path, Fresh: fresh, NoWait: self.outbox || self.listed}, out, segment)
	if err != nil {
		if errors.Is(err, ErrMailStoreTooLarge) {
			return nil, 0, ErrMailStoreTooLarge
		}
		return nil, 0, err
	}
	return out.buffer.Bytes(), info.Version, nil
}

// ReadHead's verified newest version, held to maxByteCount, into a blob of its own budget in the client's sealed
// store: nothing reaches the blob before the version is whole and checked (evs_read.go).
func (self *mailEvsStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	return self.readBlob(ctx, path, maxByteCount, false)
}

// A fresh read bypasses both the queued change and the head cache.
func (self *mailEvsStore) readBlob(ctx context.Context, path string, maxByteCount int64, fresh bool) (*Blob, uint64, error) {
	ctx = self.readContext(ctx)
	if (self.outbox || self.shown) && !fresh {
		content, version, queued, err := self.readQueued(ctx, path, maxByteCount)
		if queued {
			return content, version, err
		}
	}
	_, _, segment := parseMailIndexPath(path)
	var info *EvsFileInfo
	content, err := writeBlob(self.repo.client.args.Store, self.repo.client.newBlobBudget(), func(writer *BlobWriter) error {
		writer.SetLimit(max(maxByteCount, 0))
		var err error
		info, err = self.repo.readHeadContent(ctx, &EvsReadArgs{RefName: self.refName, Path: path, NoWait: self.outbox, Fresh: fresh}, writer, segment)
		return err
	})
	if errors.Is(err, ErrBlobTooLarge) {
		return nil, 0, ErrMailStoreTooLarge
	}
	if err != nil {
		return nil, 0, err
	}
	return content, info.Version, nil
}

// See mailStoreTogether: the outbox's queued changes as ReadBlob gives them, the rest by evsTogether.
type mailEvsTogether struct {
	*evsTogether
	store *mailEvsStore
}

// Reads of small files of this store, the outbox's queued changes among them.
func (self *mailEvsStore) together() mailTogether {
	return &mailEvsTogether{evsTogether: self.repo.together(self.refName), store: self}
}

// The files at paths, nil for one to read alone.
func (self *mailEvsTogether) read(ctx context.Context, paths []string, maxByteCount int64) []*Blob {
	blobs := make([]*Blob, len(paths))
	asked := make([]int, 0, len(paths))
	for index, path := range paths {
		if _, _, segment := parseMailIndexPath(path); segment {
			continue
		}
		if self.store.outbox || self.store.shown {
			content, _, queued, err := self.store.readQueued(ctx, path, maxByteCount)
			if queued {
				if err == nil {
					blobs[index] = content
				}
				continue
			}
		}
		asked = append(asked, index)
	}
	for indexes := range slices.Chunk(asked, DefaultEvsFormatSettings().ReadMaxPathCount) {
		names := make([]string, len(indexes))
		for at, index := range indexes {
			names[at] = paths[index]
		}
		if err := self.evsTogether.read(ctx, names, max(maxByteCount, 0), func(at int, release func(out io.Writer) (*EvsFileInfo, error)) {
			content, err := writeBlob(self.repo.client.args.Store, self.repo.client.newBlobBudget(), func(writer *BlobWriter) error {
				writer.SetLimit(max(maxByteCount, 0))
				_, err := release(writer)
				return err
			})
			if err == nil {
				blobs[indexes[at]] = content
			}
		}); err != nil {
			// ReadBlob says what is wrong, for each path it is wrong for
			break
		}
	}
	return blobs
}

// The signed erasure notes for readers that serve messages or cached list entries.
func (self *mailEvsStore) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	return self.repo.ReadErasures(ctx, afterVersion)
}

// Every erasure this device knows of, as its cache keeps them while the holder is away (offline), or offline itself.
func (self *mailEvsStore) cachedErasures(offline *EvsHolderOfflineError) ([]*EvsErasure, error) {
	return self.repo.cachedErasures(offline)
}

// The erasure ref's version this device last verified, 0 where it learned of no ERASE: the evidence the offline cache
// holds a read against (evs_read_offline.go). It asks no server.
func (self *mailEvsStore) learnedErasureVersion() (uint64, error) {
	pin, held, err := self.repo.client.pins.Pin(self.repo.repoId, EvsErasureRefId(self.repo.repoId))
	if err != nil || !held {
		return 0, err
	}
	return pin.Version, nil
}

// List's verified children: away from the holder the cache's listing with the queue's changes over it (the file
// header's list row).
func (self *mailEvsStore) List(ctx context.Context, directory string) ([]string, error) {
	listing, err := self.repo.List(ctx, &EvsReadArgs{RefName: self.refName, Path: directory})
	if err != nil {
		return nil, err
	}
	return mailListingNames(listing), nil
}

// See mailStoreMoves: List's answer, and the paths this ref's pushes touched since since (evs_touched.go).
func (self *mailEvsStore) listMoves(ctx context.Context, directory string, since *evsHeadMark, own func(version uint64) bool) ([]string, func(path string) bool, *evsHeadMark, error) {
	listing, err := self.repo.List(ctx, &EvsReadArgs{RefName: self.refName, Path: directory})
	if err != nil {
		return nil, nil, nil, err
	}
	mark := self.repo.headMark(listing)
	return mailListingNames(listing), self.repo.touchedSince(ctx, since, mark, own).touches, mark, nil
}

// See mailStoreAtHolder: List's answer where the holder gave it, and the holder's absence where the cache did. The
// cache's answer carries no dial error, so the absence's Err is nil.
func (self *mailEvsStore) listAtHolder(ctx context.Context, directory string) ([]string, error) {
	listing, err := self.repo.List(ctx, &EvsReadArgs{RefName: self.refName, Path: directory, Fresh: true, NoWait: true})
	if err != nil {
		return nil, err
	}
	if offline := listing.Offline; offline != nil {
		return nil, &EvsHolderOfflineError{HolderId: offline.HolderId, Holder: offline.Holder, Since: offline.Since}
	}
	return mailListingNames(listing), nil
}

// A listing's names.
func mailListingNames(listing *EvsListing) []string {
	names := make([]string, 0, len(listing.Entries))
	for _, entry := range listing.Entries {
		names = append(names, string(entry.Name))
	}
	return names
}

// The path's newest change waiting in this device's write queue (the file header's read row): its content in a blob
// checked whole, which the caller closes, and its version under mailQueuedVersionBit; false where none waits. A queued
// removal reads ErrEvsPathAbsent, a content past maxByteCount ErrMailStoreTooLarge, both true.
func (self *mailEvsStore) readQueued(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, bool, error) {
	info, content, err := self.repo.queuedContent(ctx, &EvsReadArgs{RefName: self.refName, Path: path, MaxByteCount: max(maxByteCount, 0)})
	switch {
	case errors.Is(err, ErrEvsReadTooLarge):
		return nil, 0, true, ErrMailStoreTooLarge
	case err != nil:
		return nil, 0, true, err
	case content == nil:
		return nil, 0, false, nil
	}
	return content, mailQueuedVersion(info.Queued.QueueId), true, nil
}

// One push: the outbox's through the write queue where its store is another device's (the file header's write row),
// any other online.
func (self *mailEvsStore) Write(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	if !self.outbox {
		return self.writeOnline(ctx, writes)
	}
	client := self.repo.client
	ctx, _ = client.http.withQueueEndpoint(ctx)
	endpoint, err := client.http.endpointFor(ctx)
	if err != nil {
		return nil, err
	}
	if !client.queuesAt(endpoint) || !mailStoreQueueable(writes) {
		return self.writeOnline(ctx, writes)
	}
	source, err := client.queueSource(endpoint)
	if err != nil {
		return nil, err
	}
	// behind a change waiting for this store, or on a queued change its writer read: queued at once, so none overtakes
	// one made before it
	if versions, queued, err := self.enqueueJoining(ctx, writes, source, nil, true); err != nil || queued {
		return versions, err
	}
	versions, err := self.writeOnline(ctx, writes)
	offline, away := EvsHolderOfflineOf(err)
	if ctx.Err() == nil && (away || evsQueueStoreCutover(err) || errors.Is(err, errEvsQueueFirst)) {
		versions, _, err = self.enqueueJoining(ctx, writes, source, offline, false)
	}
	return versions, err
}

// Whether the outbox's write queue may keep writes: none carries ingest's outside mark or a reserved writer.
func mailStoreQueueable(writes []*mailStoreWrite) bool {
	return !slices.ContainsFunc(writes, func(write *mailStoreWrite) bool {
		return write.Outside || write.Reserved != EvsReservedNone
	})
}

// The change of path waiting in queue for source, nil where none waits; the caller holds the queue's lock.
func (self *mailEvsStore) waitingWithLock(queue *evsQueue, store SidecarStore, source evsCacheStoreRef, path string) (*Id, error) {
	note, err := queue.pathNote(store, queue.pathName(&source, self.repo.repoId, self.refName, path))
	if err != nil || note.QueueId == nil {
		return nil, err
	}
	waiting, err := queue.recordWithLock(store, *note.QueueId, note.Seq)
	if err != nil {
		return nil, err
	}
	if waiting == nil || waiting.State != EvsQueueWaiting || waiting.Source == nil || !waiting.Source.sameStore(source) {
		return nil, nil
	}
	queueId := waiting.QueueId
	return &queueId, nil
}

// What a push joins (the file header's join row): the waiting change it goes into and each write as the change takes
// it, else nil. Every write names the same Joins path and none removes, the change of that path waits for source and
// the queue takes a join of it, and each path's newest waiting change is that change or none. A path the change
// writes must be named by its version (IfVersion, mailQueuedVersionBit), and a new path takes its base as a queued
// write does; else a *MailStoreConflictError at once. Where a delivery round holds the change, nothing joins yet and
// wait closes once the round lets it go. The caller holds the queue's lock, the queue loaded and keyed.
func (self *mailEvsStore) joinTargetWithLock(queue *evsQueue, store SidecarStore, source evsCacheStoreRef, writes []*mailStoreWrite) (target *evsQueueRecord, joined []*evsQueueWrite, wait <-chan struct{}, err error) {
	joins := writes[0].Joins
	if joins == "" || slices.ContainsFunc(writes, func(write *mailStoreWrite) bool { return write.Joins != joins || write.Remove }) {
		return nil, nil, nil, nil
	}
	note, err := queue.pathNote(store, queue.pathName(&source, self.repo.repoId, self.refName, joins))
	if err != nil || note.QueueId == nil {
		return nil, nil, nil, err
	}
	target, err = queue.recordWithLock(store, *note.QueueId, note.Seq)
	if err != nil || target == nil || target.Source == nil || !target.Source.sameStore(source) {
		return nil, nil, nil, err
	}
	if wait := queue.pickedWithLock(target.QueueId); wait != nil {
		return nil, nil, wait, nil
	}
	if !queue.joinableWithLock(target) {
		return nil, nil, nil, nil
	}
	joined = make([]*evsQueueWrite, len(writes))
	for i, write := range writes {
		waiting, err := self.waitingWithLock(queue, store, source, write.Path)
		if err != nil {
			return nil, nil, nil, err
		}
		joinedWrite := &evsQueueWrite{Path: write.Path}
		switch {
		case waiting != nil && *waiting != target.QueueId:
			// a change of its own waits behind target: the push waits behind it as any other
			return nil, nil, nil, nil
		case waiting != nil:
			if write.IfVersion != mailQueuedVersion(target.QueueId) {
				return nil, nil, nil, &MailStoreConflictError{Paths: []string{write.Path}}
			}
		case write.IfVersion&mailQueuedVersionBit != 0:
			return nil, nil, nil, &MailStoreConflictError{Paths: []string{write.Path}}
		case write.CreateOnce:
			joinedWrite.IfBaseVersion = new(uint64)
		default:
			version := write.IfVersion
			joinedWrite.IfVersion = &version
		}
		joined[i] = joinedWrite
	}
	return target, joined, nil, nil
}

// enqueue, looking again each time a delivery round held the change the push joins once the round lets it go (the
// file header's join row), so a round's try while the holder is away splits no away-send.
func (self *mailEvsStore) enqueueJoining(ctx context.Context, writes []*mailStoreWrite, source evsCacheStoreRef, offline *EvsHolderOfflineError, onlyBehind bool) ([]uint64, bool, error) {
	for {
		versions, queued, wait, err := self.enqueue(writes, source, offline, onlyBehind)
		if wait == nil {
			return versions, queued, err
		}
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
	}
}

// Queues writes as one file change of this device's write queue (the file header's write row), every path's version
// the change's under mailQueuedVersionBit, and true; or joins them to the waiting change they name (the join row),
// where wait, when not nil, closes once the delivery round holding that change lets it go, nothing done meanwhile.
// With onlyBehind, nothing and false where no change of this store waits and no write names a queued change. A write
// held to a change no longer its path's newest, or to the holder's version of a path a change of which waits, is a
// *MailStoreConflictError at once, and nothing is queued.
func (self *mailEvsStore) enqueue(writes []*mailStoreWrite, source evsCacheStoreRef, offline *EvsHolderOfflineError, onlyBehind bool) ([]uint64, bool, <-chan struct{}, error) {
	client := self.repo.client
	queue := client.writeQueue()
	repoId := self.repo.repoId
	var wait <-chan struct{}
	queued, err := func() (*EvsQueued, error) {
		queue.lock.Lock()
		defer queue.lock.Unlock()
		if err := queue.loadWithLock(); err != nil {
			return nil, err
		}
		namesQueued := slices.ContainsFunc(writes, func(write *mailStoreWrite) bool { return write.IfVersion&mailQueuedVersionBit != 0 })
		if onlyBehind && !namesQueued && !queue.behindWithLock(source, repoId) {
			return nil, nil
		}
		store, err := queue.store()
		if err != nil {
			return nil, err
		}
		if err := queue.keyWithLock(store); err != nil {
			return nil, err
		}
		// into the waiting change the push joins, where it may (the file header's join row)
		target, joined, picked, err := self.joinTargetWithLock(queue, store, source, writes)
		if err != nil || picked != nil {
			wait = picked
			return nil, err
		}
		if target != nil {
			contents := make([]BlobSource, len(writes))
			for i, write := range writes {
				contents[i] = write.content()
			}
			return queue.joinWithLock(store, target, joined, contents)
		}
		// each path's base first, so a conflict at once takes no seq
		queuedWrites := make([]*evsQueueWrite, len(writes))
		for i, write := range writes {
			queuedWrite := &evsQueueWrite{Path: write.Path, Remove: write.Remove}
			waiting, err := self.waitingWithLock(queue, store, source, write.Path)
			if err != nil {
				return nil, err
			}
			switch {
			case write.IfVersion&mailQueuedVersionBit != 0:
				if waiting == nil || mailQueuedVersion(*waiting) != write.IfVersion {
					return nil, &MailStoreConflictError{Paths: []string{write.Path}}
				}
				after := *waiting
				queuedWrite.After = &after
			case waiting != nil:
				// read at the holder's version though this device's own change of it waits
				return nil, &MailStoreConflictError{Paths: []string{write.Path}}
			case write.CreateOnce:
				queuedWrite.IfBaseVersion = new(uint64)
			default:
				version := write.IfVersion
				queuedWrite.IfVersion = &version
			}
			queuedWrites[i] = queuedWrite
		}
		seq, queueId := queue.nextWithLock()
		for i, write := range writes {
			if write.Remove {
				continue
			}
			if queuedWrites[i].Content, err = queue.contentManifest(queueId, write.content()); err != nil {
				return nil, err
			}
		}
		record := &evsQueueRecord{
			Version: evsQueueRecordVersion, QueueId: queueId, Seq: seq, Kind: EvsQueueKindFile, RepoId: repoId,
			RefName: self.refName, Writes: queuedWrites, MadeMs: client.clock.Now().UnixMilli(), Filling: true,
			State: EvsQueueWaiting, Source: &source, Outbox: true,
		}
		queue.noteHolderWithLock(record, offline)
		if self.beforeQueue != nil {
			if err := self.beforeQueue(queueId, source); err != nil {
				return nil, err
			}
		}
		return queue.stageWithLock(store, record, nil, func() error {
			for i, write := range writes {
				if write.Remove {
					continue
				}
				if err := queue.keepContentChunks(repoId, queueId, write.content(), queuedWrites[i].Content); err != nil {
					return err
				}
			}
			return nil
		})
	}()
	if err != nil || queued == nil {
		return nil, false, wait, err
	}
	queue.wakeDelivery()
	queue.changed()
	versions := make([]uint64, len(writes))
	for i := range versions {
		versions[i] = mailQueuedVersion(queued.QueueId)
	}
	return versions, true, nil, nil
}

// See mailStoreAtHolder: a fresh read of the holder's head that never waits, refused where a change of path waits.
func (self *mailEvsStore) readAtHolder(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	content, info, err := self.readInfoAtHolder(ctx, path, maxByteCount)
	if err != nil {
		return nil, 0, err
	}
	return content, info.Version, nil
}

// path's standing version with its number and its push's time, as Read answers it or, fresh, as the holder does now.
// ErrMailStoreQueued where a change of path waits on this device, which is newer than any version that stands.
func (self *mailEvsStore) ReadStanding(ctx context.Context, path string, maxByteCount int, fresh bool) ([]byte, *mailStanding, error) {
	var content []byte
	var info *EvsFileInfo
	var err error
	if fresh {
		content, info, err = self.readInfoAtHolder(ctx, path, maxByteCount)
	} else {
		content, info, err = self.readInfo(ctx, path, maxByteCount, false)
	}
	if err != nil {
		return nil, nil, err
	}
	return content, &mailStanding{version: info.Version, time: info.Time}, nil
}

// readAtHolder with all the version's push says of it.
func (self *mailEvsStore) readInfoAtHolder(ctx context.Context, path string, maxByteCount int) ([]byte, *EvsFileInfo, error) {
	return self.readInfo(ctx, path, maxByteCount, true)
}

// readInfoAtHolder, or from the head cache as Read answers a path that no change waits for.
func (self *mailEvsStore) readInfo(ctx context.Context, path string, maxByteCount int, fresh bool) ([]byte, *EvsFileInfo, error) {
	ctx = self.readContext(ctx)
	if _, waiting, err := self.repo.QueuedVersion(self.refName, path); err != nil || waiting {
		return nil, nil, errors.Join(err, mailStoreQueuedErr(waiting))
	}
	out := &mailBoundedBuffer{maxByteCount: maxByteCount}
	_, _, segment := parseMailIndexPath(path)
	info, err := self.repo.readHeadContent(ctx, &EvsReadArgs{RefName: self.refName, Path: path, Fresh: fresh, NoWait: fresh || self.outbox}, out, segment)
	if err != nil {
		if errors.Is(err, ErrMailStoreTooLarge) {
			return nil, nil, ErrMailStoreTooLarge
		}
		return nil, nil, err
	}
	return out.buffer.Bytes(), info, nil
}

// ErrMailStoreQueued where waiting, else nil.
func mailStoreQueuedErr(waiting bool) error {
	if waiting {
		return ErrMailStoreQueued
	}
	return nil
}

// See mailStoreAtHolder: an online push, refused where a change of one of its paths waits or one names a queued change.
func (self *mailEvsStore) writeAtHolder(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	for _, write := range writes {
		if write.IfVersion&mailQueuedVersionBit != 0 {
			return nil, ErrMailStoreQueued
		}
		if _, waiting, err := self.repo.QueuedVersion(self.refName, write.Path); err != nil || waiting {
			return nil, errors.Join(err, mailStoreQueuedErr(waiting))
		}
	}
	return self.writeOnline(ctx, writes)
}

// See mailStoreAtHolder: the paths of the waiting changes of this repo and ref, removals' included, under directory.
func (self *mailEvsStore) queuedPaths(ctx context.Context, directory string) ([]string, error) {
	if self.repo.client.queueWhereHeld() == nil {
		return nil, nil
	}
	waiting, err := self.repo.client.QueueWaiting(false)
	if err != nil {
		return nil, err
	}
	refName := evsQueueRefName(self.refName)
	paths := []string{}
	for _, entry := range waiting {
		if entry.Kind != EvsQueueKindFile || entry.RepoId != self.repo.repoId || !bytes.Equal(evsQueueRefName(entry.RefName), refName) {
			continue
		}
		if directory == mailOutboxFamily && slices.ContainsFunc(entry.Paths, func(path string) bool {
			return strings.HasPrefix(path, mailMessageFamily+"/")
		}) {
			// An offline prover cannot release this entry. A conflict on i/ or f/ may still refuse its copy.
			continue
		}
		for _, path := range entry.Paths {
			if strings.HasPrefix(path, directory+"/") && !slices.Contains(paths, path) {
				paths = append(paths, path)
			}
		}
	}
	return paths, nil
}

// One WritePaths push, each path held to its IfVersion: see the file header.
func (self *mailEvsStore) writeOnline(ctx context.Context, writes []*mailStoreWrite) ([]uint64, error) {
	pathWrites := make([]*EvsPathWrite, len(writes))
	for i, write := range writes {
		if write.Remove {
			pathWrites[i] = &EvsPathWrite{Path: write.Path, Remove: true, IfVersion: &write.IfVersion}
			continue
		}
		pathWrites[i] = &EvsPathWrite{Path: write.Path, Content: write.content(), IfVersion: &write.IfVersion, Outside: write.Outside}
		if write.CreateOnce {
			pathWrites[i].IfBaseVersion = new(uint64)
		}
		if write.Reserved != EvsReservedNone {
			pathWrites[i].Options = self.reservedOptions(write.Reserved)
		}
	}
	for attempt := 0; ; attempt += 1 {
		result, err := self.repo.WritePaths(ctx, &EvsWritePathsArgs{RefName: self.refName, Writes: pathWrites, singlePush: true})
		if err == nil {
			for _, write := range writes {
				write.pushVersion = result.Version
			}
			return result.PathVersions, nil
		}
		var conflict *EvsPathConflictError
		if errors.As(err, &conflict) && 0 < len(conflict.Paths) {
			return nil, &MailStoreConflictError{Paths: conflict.Paths}
		}
		if !evsWriteOvertaken(err) && !evsReadOvertaken(err) {
			return nil, err
		}
		// only a parent directory's delta was refused, or the mailbox's other writers moved its index, or overtook a
		// read, under every plan: no path of the write moved from what its writer read, and the next plan holds each to
		// its version again
		if self.settings.DirectoryRetryCount <= attempt {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
}

// What a reserved writer's write asks of its version (§11.7's choose and refused rows). s/model's setting is 1 whatever
// stands there, so in the format2 gate its write says "off" outright: a writer changes an existing path's setting only
// explicitly, and an s/model a format-1 writer left versioned turns versionless at its next write. EvsVersioningFor
// still writes 0 in a locked mailbox, and outside the gate the write asks nothing, since "off" there is
// ErrEvsFormatUnsupported and every version is 0 anyway. Any other reserved writer keeps EvsVersioningFor's rule.
func (self *mailEvsStore) reservedOptions(reserved EvsReservedWriter) *EvsWriteOptions {
	options := &EvsWriteOptions{Reserved: reserved}
	if reserved == EvsReservedMailModel && self.repo.client.Format2Admitted() {
		options.Versioning = EvsVersioningOff
	}
	return options
}
