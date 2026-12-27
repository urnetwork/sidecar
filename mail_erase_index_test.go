// MAIL-M10-02's erasure in a format-2 mailbox, on MAIL-M7-16's store stand-in with the search index's eraser faked at
// mail's seam (mailIndexEraser): the CUT before the first ERASE; a batch's one CUT; the documents a CUT lists and the
// note that carries them; a full erasure set, an allowance and an unproven rewrite; who resumes when; the journal
// between a CUT and its first ERASE; and the refusals that destroy nothing. The index's own eraser takes mail's CUT in
// mail_erase_index_evs_test.go.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A sealed directory in memory: the journal's.
type mailEraseTestJournalStore struct {
	stateLock sync.Mutex
	files     map[string][]byte
	// every read fails with this while it is set
	failOpen error
}

func newMailEraseTestJournalStore() *mailEraseTestJournalStore {
	return &mailEraseTestJournalStore{files: map[string][]byte{}}
}

func (self *mailEraseTestJournalStore) Open(name string) (io.ReadCloser, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.failOpen != nil {
		return nil, self.failOpen
	}
	data, ok := self.files[name]
	if !ok {
		return nil, ErrSidecarStoreAbsent
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

// Each read fails with err from now on, nil for none.
func (self *mailEraseTestJournalStore) setFailOpen(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failOpen = err
}

func (self *mailEraseTestJournalStore) Create(name string) (SidecarStoreWriter, error) {
	return &mailEraseTestJournalWriter{store: self, name: name}, nil
}

func (self *mailEraseTestJournalStore) Remove(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.files, name)
	return nil
}

func (self *mailEraseTestJournalStore) List(prefix string) ([]SidecarStoreEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries := []SidecarStoreEntry{}
	for name, data := range self.files {
		if strings.HasPrefix(name, prefix) {
			entries = append(entries, SidecarStoreEntry{Name: name, ByteCount: int64(len(data))})
		}
	}
	slices.SortFunc(entries, func(a SidecarStoreEntry, b SidecarStoreEntry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

func (self *mailEraseTestJournalStore) Directory(name string, class string) (SidecarStore, error) {
	return self, nil
}

func (self *mailEraseTestJournalStore) count() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.files)
}

type mailEraseTestJournalWriter struct {
	store  *mailEraseTestJournalStore
	name   string
	buffer bytes.Buffer
}

func (self *mailEraseTestJournalWriter) Write(data []byte) (int, error) {
	return self.buffer.Write(data)
}

func (self *mailEraseTestJournalWriter) Commit() error {
	self.store.stateLock.Lock()
	defer self.store.stateLock.Unlock()
	self.store.files[self.name] = bytes.Clone(self.buffer.Bytes())
	return nil
}

func (self *mailEraseTestJournalWriter) Close() error {
	return nil
}

// One device's view of the erase store: its ERASEs carry its sidecar and the world's time, and each ERASE and CLOSURE
// is logged in the world's order.
type mailEraseIndexTestStore struct {
	*mailEraseTestStore
	world  *mailEraseIndexTestWorld
	signer Id
}

func (self *mailEraseIndexTestStore) Erase(ctx context.Context, args *EvsEraseArgs) error {
	if err := self.world.takeEraseFailure(); err != nil {
		return err
	}
	before := len(self.committedErasures())
	if err := self.mailEraseTestStore.Erase(ctx, args); err != nil {
		return err
	}
	func() {
		self.vaultLock.Lock()
		defer self.vaultLock.Unlock()
		if before < len(self.erasures) {
			committed := self.erasures[len(self.erasures)-1]
			committed.EraserSidecarId, committed.Time = self.signer, self.world.clock.Now()
		}
	}()
	if before < len(self.committedErasures()) {
		self.world.note("erase")
	}
	return nil
}

func (self *mailEraseIndexTestStore) Closure(ctx context.Context, erasureId Id, path string, content []byte, ifVersion uint64, erased []*EvsErasedKey) error {
	if err := self.mailEraseTestStore.Closure(ctx, erasureId, path, content, ifVersion, erased); err != nil {
		return err
	}
	self.world.note("closure")
	return nil
}

// The search index's eraser as mail's seam sees it: an erasure set, the index files' keys as slots of the erase store,
// and whatever the test says the rewrite meets.
type mailEraseIndexTestEraser struct {
	world *mailEraseIndexTestWorld
	// the device this eraser signs as
	store *mailEraseIndexTestStore

	cuts    []*IndexCutArgs
	resumes []*IndexResumeArgs
	// the completion ERASEs it sent (QD-1132)
	completions int
}

func (self *mailEraseIndexTestEraser) Cut(ctx context.Context, args *IndexCutArgs) (*IndexCutResult, error) {
	world := self.world
	self.cuts = append(self.cuts, args)
	if world.cutErr != nil {
		return nil, world.cutErr
	}
	_, listed := world.listed[args.ErasureId]
	if listed && !world.lacks(args.ErasureId, args.Documents) {
		return &IndexCutResult{}, nil
	}
	if world.setFull {
		return &IndexCutResult{}, ErrIndexErasureSetFull
	}
	world.listed[args.ErasureId] = args.Documents
	if !listed {
		world.cutTimes[args.ErasureId] = world.clock.Now()
	}
	world.note("cut")
	return &IndexCutResult{Pushed: true, Version: uint64(len(world.listed))}, nil
}

// Whether the set lists the erasure without one of documents, or below its version, as the index's eraser reads it.
func (self *mailEraseIndexTestWorld) lacks(erasureId Id, documents []*IndexCutDocument) bool {
	erasure := &protocol.IndexErasure{}
	for _, document := range self.listed[erasureId] {
		erasure.Docs = append(erasure.Docs, &protocol.IndexErased{DocKey: document.Key[:], Version: document.Version})
	}
	return indexEraseLacks(erasure, documents, indexErasePartProgress{})
}

// A mail erasure has no part of its own: a file erasure's alone, which this fake does not run.
func (self *mailEraseIndexTestEraser) CutParts(ctx context.Context, args *IndexCutPartsArgs) (*IndexCutPartsResult, error) {
	cut, err := self.Cut(ctx, &IndexCutArgs{ErasureId: args.ErasureId, Documents: args.Documents})
	return &IndexCutPartsResult{Cut: cut, Through: err == nil}, err
}

// Takes the erasure off the list, unless the world is cut off or an index file still holds the documents.
func (self *mailEraseIndexTestEraser) Unlist(ctx context.Context, erasureId Id, note []byte) (bool, error) {
	if self.world.cutErr != nil {
		return false, self.world.cutErr
	}
	if slotId := self.world.indexSlotId; slotId != (Id{}) && self.store.slotHeld(slotId) {
		// an index file still holds the documents: its pair's ERASE goes under the erasure's id with no note, and the
		// allowance holds back the pair after it
		return false, self.store.Erase(ctx, &EvsEraseArgs{ErasureId: erasureId, Keys: []*EvsErasedKey{{SlotId: slotId}}})
	}
	delete(self.world.listed, erasureId)
	self.world.note("unlist")
	return true, nil
}

func (self *mailEraseIndexTestEraser) Resume(ctx context.Context, args *IndexResumeArgs) (*IndexResumeResult, error) {
	world := self.world
	self.resumes = append(self.resumes, args)
	world.note("index")
	result := &IndexResumeResult{}
	if args.Role == IndexResumeMember {
		if notBefore := world.cutTimes[args.ErasureId].Add(DefaultIndexEraseSettings().ResumeAfter); world.clock.Now().Before(notBefore) {
			result.NotBefore = notBefore
			return result, nil
		}
	}
	if _, listed := world.listed[args.ErasureId]; !listed || args.Relist && world.lacks(args.ErasureId, args.Documents) {
		if len(args.Documents) == 0 {
			return result, ErrIndexEraseNotCut
		}
		cut, err := self.Cut(ctx, &IndexCutArgs{ErasureId: args.ErasureId, Documents: args.Documents})
		result.Cut = cut
		if err != nil {
			return result, err
		}
	}
	if world.waiting != nil {
		waiting := *world.waiting
		waiting.ErasureId = args.ErasureId
		result.Rewrite = &IndexRewriteResult{Erasure: &waiting}
		return result, nil
	}
	result.Rewrite = &IndexRewriteResult{Unproven: world.unproven, Erasure: &SidecarErasure{ErasureId: args.ErasureId, State: SidecarErasureRewriting}}
	if slotId := world.indexSlotId; slotId != (Id{}) && self.store.slotHeld(slotId) {
		// one index file holds the documents: its pair's ERASE destroys its old key
		complete := args.Complete && !world.unproven
		err := self.store.Erase(ctx, &EvsEraseArgs{
			ErasureId: args.ErasureId, Keys: []*EvsErasedKey{{SlotId: slotId}}, Complete: complete, Note: args.Note,
		})
		if err != nil {
			return result, err
		}
		result.Rewrite.PairCount, result.Rewrite.FileCount, result.Rewrite.KeyCount, result.Rewrite.Completed = 1, 1, 1, complete
		if complete {
			result.Rewrite.Erasure.State = SidecarErasureDone
		}
		return result, nil
	}
	if args.Complete && args.Completion && !world.unproven {
		// no index file holds the documents, so no pair's ERASE is left to say complete: the index's eraser ends the
		// erasure with a completion ERASE (QD-1132), complete only where the store's state then says so
		erasures, err := self.store.Erasures(ctx, 0)
		if err != nil {
			return result, err
		}
		key, ok := evsCompletionKeyOf(erasures, args.ErasureId, func(committed *EvsErasure) (Id, []*EvsErasedKey) {
			return committed.ErasureId, committed.Keys
		})
		if !ok {
			return result, nil
		}
		self.completions += 1
		err = self.store.Erase(ctx, &EvsEraseArgs{ErasureId: args.ErasureId, Keys: []*EvsErasedKey{key}, Complete: true, Note: args.Note, Completion: true})
		if err != nil {
			return result, err
		}
		if erasures, err = self.store.Erasures(ctx, 0); err != nil {
			return result, err
		}
		if mailErasureComplete(erasures, args.ErasureId) {
			result.Rewrite.Completed = true
			result.Rewrite.Erasure.State = SidecarErasureDone
		}
	}
	return result, nil
}

// A format-2 mailbox: MAIL-M7-16's world with the index's eraser faked and a journal.
type mailEraseIndexTestWorld struct {
	*mailEraseTestWorld
	journal *mailEraseTestJournalStore

	stateLock sync.Mutex
	// each CUT, index step, ERASE and CLOSURE, in order
	steps []string
	// the next ERASE fails with this before it commits, once
	eraseFailure error

	// the erasure set: each listed erasure's documents and its CUT's time
	listed   map[Id][]*IndexCutDocument
	cutTimes map[Id]time.Time
	// what the index's eraser meets
	setFull  bool
	cutErr   error
	waiting  *SidecarErasure
	unproven bool
	// the slot of the one index file holding the messages, zero for an index that holds none
	indexSlotId Id
}

func newMailEraseIndexTestWorld(t *testing.T) *mailEraseIndexTestWorld {
	return &mailEraseIndexTestWorld{
		mailEraseTestWorld: newMailEraseTestWorld(t), journal: newMailEraseTestJournalStore(),
		listed: map[Id][]*IndexCutDocument{}, cutTimes: map[Id]time.Time{},
	}
}

func (self *mailEraseIndexTestWorld) note(step string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.steps = append(self.steps, step)
}

func (self *mailEraseIndexTestWorld) taken() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	steps := self.steps
	self.steps = nil
	return steps
}

func (self *mailEraseIndexTestWorld) takeEraseFailure() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.eraseFailure
	self.eraseFailure = nil
	return err
}

// The doc_key the stand-in gives a chunk of a path.
func testMailEraseDocKey(path string, chunk uint32) ([indexIdByteCount]byte, error) {
	digest := sha256.Sum256(binary.BigEndian.AppendUint32([]byte(path), chunk))
	return [indexIdByteCount]byte(digest[:indexIdByteCount]), nil
}

// An index file's slot holding the messages' postings, its key standing.
func (self *mailEraseIndexTestWorld) holdIndexFile() {
	self.indexSlotId = NewEvsSlotId()
	self.eraseStore.holdSlot(self.indexSlotId)
}

// A format-2 eraser as a device makes one, signing as sidecarId, with or without the device's journal, and the index's
// eraser it reaches.
func (self *mailEraseIndexTestWorld) format2Eraser(sidecarId Id, journal SidecarStore, settings *MailEraseSettings) (*MailEraser, *mailEraseIndexTestEraser) {
	store := &mailEraseIndexTestStore{mailEraseTestStore: self.eraseStore, world: self, signer: sidecarId}
	eraser := newMailEraser(self.repoId, store, self.repo, &MailEraserArgs{
		SidecarId: sidecarId, Authority: self.authority, Purge: self.purge, Clock: self.clock, Journal: journal, Settings: settings,
		ServerTime: self.serverTime, HostedStorage: self.hostedStorage,
		Progress: func(erasure *SidecarErasure) { self.events = append(self.events, erasure) },
	})
	index := &mailEraseIndexTestEraser{world: self, store: store}
	eraser.indexOpen = func(ctx context.Context) (*mailEraseIndex, error) {
		return &mailEraseIndex{eraser: index, docKey: testMailEraseDocKey, format: DefaultIndexFormatSettings()}, nil
	}
	return eraser, index
}

// The committed ERASEs that say complete.
func (self *mailEraseIndexTestWorld) completeCount() int {
	count := 0
	for _, erasure := range self.eraseStore.committedErasures() {
		if erasure.Complete {
			count += 1
		}
	}
	return count
}

// §15.7's order in a format-2 mailbox: the CUT listing the messages' documents, the first ERASE of their bodies' keys,
// the index's files, then the i/ segment's CLOSURE and the ERASE that completes the erasure. The first ERASE's note
// carries each message's version and chunk count, and the event says fenced then done.
func TestMailEraseFormat2CutsBeforeTheFirstEraseAndCompletesLast(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two", "Kept")
	world.holdIndexFile()
	world.taken()
	eraser, index := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, ids[:2])
	if err != nil || erasure.State != MailErasureDone || !erasure.Fenced || erasure.Unproven {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	if steps := world.taken(); !slices.Equal(steps, []string{"cut", "erase", "index", "erase", "closure", "erase"}) {
		t.Fatalf("the steps %v", steps)
	}
	if len(index.cuts) != 1 || index.cuts[0].ErasureId != erasure.ErasureId || len(index.cuts[0].Documents) != 2 {
		t.Fatalf("the CUT: %+v", index.cuts)
	}
	for position, id := range ids[:2] {
		path := MailMessagePath(world.month, id)
		key, _ := testMailEraseDocKey(path, 0)
		versions, err := world.eraseStore.Versions(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		if document := index.cuts[0].Documents[position]; document.Key != key || document.Version != versions[0].Version || document.ThroughEpoch {
			t.Errorf("document %d: %+v, want the path's chunk 0 at version %d", position, document, versions[0].Version)
		}
	}
	// the index's step ends nothing while an i/ segment is left to carry complete
	if len(index.resumes) != 1 || index.resumes[0].Complete || index.resumes[0].Role != IndexResumeEraser || len(index.resumes[0].Documents) != 2 {
		t.Fatalf("the index's step: %+v", index.resumes[0])
	}
	erasures := world.eraseStore.committedErasures()
	if len(erasures) != 3 || erasures[0].Complete || erasures[1].Complete || !erasures[2].Complete {
		t.Fatalf("the ERASEs: %d", len(erasures))
	}
	messages, _, ok := parseMailErasureNote(erasures[0].Note)
	if !ok || len(messages) != 2 || messages[0].ChunkCount != 1 || messages[0].Version == 0 || messages[0].MessageId != ids[0] {
		t.Fatalf("the first ERASE's note: %+v", messages)
	}
	if world.eraseStore.slotHeld(world.indexSlotId) {
		t.Error("the index file's old key stands")
	}
	if rows := world.rowIds(); !slices.Equal(rows, ids[2:]) {
		t.Errorf("rows after the erasure: %d", len(rows))
	}
	if world.journal.count() != 0 {
		t.Error("the journal keeps an erasure whose first ERASE committed")
	}
	if len(world.events) != 1 || world.events[0].State != MailErasureDone {
		t.Errorf("events %+v", world.events)
	}
}

// A format-1 mailbox has no CUT: the eraser reaches no index, and its ERASE's note names paths alone.
func TestMailEraseFormat1HasNoCut(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	eraser, index := world.format2Eraser(NewId(), world.journal, nil)
	eraser.indexOpen = func(ctx context.Context) (*mailEraseIndex, error) { return nil, nil }
	erasure, err := eraser.Erase(ctx, world.month, ids)
	if err != nil || erasure.State != MailErasureDone || erasure.Fenced {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	if len(index.cuts) != 0 || len(index.resumes) != 0 || world.journal.count() != 0 {
		t.Fatal("a format-1 erasure reached the index's eraser")
	}
	messages, _, ok := parseMailErasureNote(world.eraseStore.committedErasures()[0].Note)
	if !ok || len(messages) != 1 || messages[0].ChunkCount != 0 || messages[0].Version != 0 {
		t.Fatalf("the note: %+v", messages)
	}
}

// A CUT with the index off: the index holds no file of the messages, so the CUT still commits first, the index's step
// rewrites nothing, and the i/ part's ERASE completes the erasure.
func TestMailEraseFormat2CutsWithTheIndexOff(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	world.taken()
	eraser, index := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, ids)
	if err != nil || erasure.State != MailErasureDone || !erasure.Fenced {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	if steps := world.taken(); !slices.Equal(steps, []string{"cut", "erase", "index", "closure", "erase"}) {
		t.Fatalf("the steps %v", steps)
	}
	if len(index.cuts) != 1 || world.completeCount() != 1 {
		t.Fatalf("%d CUTs, %d complete ERASEs", len(index.cuts), world.completeCount())
	}
}

// A batch trash shred is one CUT: a month's due messages go in one erasure whose CUT lists all of them, and past
// ShredBatchMessageCount in one erasure a batch.
func TestMailShredTrashFormat2IsOneCutABatch(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two", "Three", "Kept")
	writer := NewMailFlagWriter(world.eraseStore, NewMailHlc(world.clock), NewId(), DefaultMailStoreSettings())
	for _, id := range ids[:3] {
		if _, err := writer.Apply(ctx, []*MailFlagChange{{Month: world.month, MessageId: id, Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true}}); err != nil {
			t.Fatal(err)
		}
	}
	world.clock.now = world.clock.now.Add(31 * 24 * time.Hour)
	eraser, index := world.format2Eraser(NewId(), world.journal, nil)
	shred, err := eraser.ShredTrash(ctx)
	if err != nil || len(shred.Erasures) != 1 || shred.Erasures[0].State != MailErasureDone {
		t.Fatalf("shred: %+v, %v", shred, err)
	}
	if len(index.cuts) != 1 || len(index.cuts[0].Documents) != 3 || len(world.listed) != 1 {
		t.Fatalf("%d CUTs listing %d erasures", len(index.cuts), len(world.listed))
	}
	if rows := world.rowIds(); !slices.Equal(rows, ids[3:]) {
		t.Errorf("rows after the shred: %d", len(rows))
	}

	// two a batch: three due messages are two erasures, each with its one CUT
	batched := newMailEraseIndexTestWorld(t)
	batchedIds := batched.ingestMessages("One", "Two", "Three")
	batchedWriter := NewMailFlagWriter(batched.eraseStore, NewMailHlc(batched.clock), NewId(), DefaultMailStoreSettings())
	for _, id := range batchedIds {
		if _, err := batchedWriter.Apply(ctx, []*MailFlagChange{{Month: batched.month, MessageId: id, Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true}}); err != nil {
			t.Fatal(err)
		}
	}
	batched.clock.now = batched.clock.now.Add(31 * 24 * time.Hour)
	settings := DefaultMailEraseSettings()
	settings.ShredBatchMessageCount = 2
	batchedEraser, batchedIndex := batched.format2Eraser(NewId(), batched.journal, settings)
	shred, err = batchedEraser.ShredTrash(ctx)
	if err != nil || len(shred.Erasures) != 2 || len(batchedIndex.cuts) != 2 || len(batched.rowIds()) != 0 {
		t.Fatalf("the batched shred: %+v, %v, %d CUTs", shred, err, len(batchedIndex.cuts))
	}
}

// A full erasure set makes the CUT wait and holds back no ERASE: the bodies' keys go at once, the erasure waits with
// its rows still listed, and a later resume, on any admin's device after the eraser's 25 h, commits the CUT from the
// documents the first ERASE's note carries and finishes.
func TestMailEraseFormat2AFullSetWaitsWithoutHoldingTheFirstErase(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Kept")
	world.holdIndexFile()
	world.setFull = true
	eraser, index := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, ids[:1])
	if err != nil || erasure.State != MailErasureWaiting || erasure.Fenced || erasure.SegmentsLeft != 1 {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	if want := world.clock.Now().Add(DefaultMailEraseSettings().CutRetryInterval); !erasure.NextTry.Equal(want) {
		t.Errorf("the next try %s, want %s", erasure.NextTry, want)
	}
	if len(world.eraseStore.openableVersions(MailMessagePath(world.month, ids[0]))) != 0 {
		t.Fatal("the body kept its key while the CUT waited")
	}
	if len(world.listed) != 0 || len(world.rowIds()) != 2 || world.completeCount() != 0 {
		t.Fatal("the waiting erasure went past its first ERASE")
	}
	// still full: the resume waits again
	if resumed, err := eraser.Resume(ctx); err != nil || len(resumed) != 1 || resumed[0].State != MailErasureWaiting {
		t.Fatalf("the resume at a full set: %+v, %v", resumed, err)
	}
	world.setFull = false
	// another admin's device, whose only source of the documents is the note
	other, otherIndex := world.format2Eraser(NewId(), newMailEraseTestJournalStore(), nil)
	resumed, err := other.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || resumed[0].ErasureId != erasure.ErasureId {
		t.Fatalf("the resume: %+v, %v", resumed, err)
	}
	key, _ := testMailEraseDocKey(MailMessagePath(world.month, ids[0]), 0)
	documents := world.listed[erasure.ErasureId]
	if len(documents) != 1 || documents[0].Key != key || documents[0].Version != index.cuts[0].Documents[0].Version {
		t.Fatalf("the CUT the resume committed: %+v", documents)
	}
	if len(otherIndex.resumes) != 1 || len(otherIndex.resumes[0].Documents) != 1 {
		t.Fatalf("the resume's documents: %+v", otherIndex.resumes)
	}
	if rows := world.rowIds(); !slices.Equal(rows, ids[1:]) || world.completeCount() != 1 || world.eraseStore.slotHeld(world.indexSlotId) {
		t.Error("the resumed erasure left a row, a key or no complete")
	}
}

// A body published after its message's erasure began, at a version above the one its CUT listed, loses its key at once
// where the set has no room for the CUT that lists it, and the erasure waits for that CUT: it does not end with the late
// body's words in the index.
func TestMailEraseFormat2AFullSetHoldsTheEndOfALateBodysErasure(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := t.Context()
	ids := world.ingestMessages("One", "Kept")
	world.holdIndexFile()
	world.waiting = &SidecarErasure{State: SidecarErasureWaiting, ObjectsLeft: 1}
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, ids[:1])
	if err != nil || erasure.State != MailErasureWaiting {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	path := MailMessagePath(world.month, ids[0])
	taken, err := eraser.inventory(ctx, path, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.eraseStore.Write(ctx, []*mailStoreWrite{{Path: path, Content: []byte("late body"), IfVersion: taken.version}}); err != nil {
		t.Fatal(err)
	}
	if len(world.eraseStore.openableVersions(path)) != 1 {
		t.Fatal("the late body does not stand")
	}

	world.waiting, world.setFull = nil, true
	resumed, err := eraser.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureWaiting {
		t.Fatalf("the resume at a full set: %+v, %v", resumed, err)
	}
	if len(world.eraseStore.openableVersions(path)) != 0 {
		t.Error("the late body kept its key while its CUT waited")
	}
	if world.completeCount() != 0 || !world.eraseStore.slotHeld(world.indexSlotId) {
		t.Error("the erasure went on to its index files with the late body listed nowhere")
	}

	world.setFull = false
	resumed, err = eraser.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || resumed[0].ErasureId != erasure.ErasureId {
		t.Fatalf("the resume: %+v, %v", resumed, err)
	}
	if documents := world.listed[erasure.ErasureId]; len(documents) != 1 || documents[0].Version != taken.version+1 {
		t.Errorf("the documents listed: %+v", documents)
	}
	if world.completeCount() != 1 || world.eraseStore.slotHeld(world.indexSlotId) || !slices.Equal(world.rowIds(), ids[1:]) {
		t.Error("the resumed erasure left a row, a key or no complete")
	}
}

// The index's wait is the erasure's: its objects, bytes, next try and finish show in the event, the i/ segment's
// bytes pushing the finish out at the floor, and no i/ part runs until the index's pairs do. The resume then finishes.
func TestMailEraseFormat2WaitsOnTheIndexesAllowance(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	world.holdIndexFile()
	now := world.clock.Now()
	nextTry := indexNextUtcMidnight(now)
	world.waiting = &SidecarErasure{State: SidecarErasureWaiting, ObjectsLeft: 2, BytesLeft: 9000, NextTry: nextTry, Finish: nextTry.Add(time.Second)}
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, ids)
	if err != nil || erasure.State != MailErasureWaiting || !erasure.Fenced {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	if erasure.IndexObjectsLeft != 2 || erasure.IndexBytesLeft != 9000 || erasure.SegmentsLeft != 1 || !erasure.NextTry.Equal(nextTry) {
		t.Fatalf("the wait: %+v", erasure)
	}
	// the i/ segment follows the index's last pair: one more 00:00 UTC at the floor
	if want := nextTry.Add(24 * time.Hour); !erasure.Finish.Equal(want) {
		t.Errorf("the finish %s, want %s", erasure.Finish, want)
	}
	event := world.events[len(world.events)-1]
	if event.State != SidecarErasureWaiting || event.ObjectsLeft != 3 || event.BytesLeft != 9000+erasure.BytesLeft || !event.NextTry.Equal(nextTry) {
		t.Errorf("the event: %+v", event)
	}
	if len(world.eraseStore.closedPaths) != 0 || len(world.rowIds()) != 1 || len(world.eraseStore.openableVersions(MailMessagePath(world.month, ids[0]))) != 0 {
		t.Fatal("the waiting erasure kept its body or ran an i/ part")
	}
	world.waiting = nil
	world.clock.now = nextTry
	resumed, err := eraser.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || len(world.rowIds()) != 0 || world.completeCount() != 1 {
		t.Fatalf("the resume: %+v, %v", resumed, err)
	}
}

// An unproven index rewrite fails closed: every key found is destroyed, the row is gone, and no ERASE says complete,
// so the erasure stays rewriting.
func TestMailEraseFormat2UnprovenNeverSaysComplete(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	world.holdIndexFile()
	world.unproven = true
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, ids)
	if err != nil || erasure.State != MailErasureRewriting || !erasure.Unproven {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	if world.completeCount() != 0 || len(world.rowIds()) != 0 || world.eraseStore.slotHeld(world.indexSlotId) {
		t.Fatal("an unproven erasure said complete, or left a row or a key")
	}
	if len(world.eraseStore.openableVersions(MailIndexPath(world.month, 0))) != 1 {
		t.Error("the segment's replaced chain kept a key")
	}
}

// An erasure that is not proven holds up no other: a shred of two batches goes on past the first, a resume takes up
// both, and both end once the index's files read.
func TestMailShredTrashFormat2GoesOnBesideAnErasureThatIsNotProven(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := t.Context()
	ids := world.ingestMessages("One", "Two", "Kept")
	world.trash(true, ids[:2]...)
	world.holdIndexFile()
	world.unproven = true
	world.clock.now = world.clock.now.Add(31 * 24 * time.Hour)
	settings := DefaultMailEraseSettings()
	settings.ShredBatchMessageCount = 1
	eraser, _ := world.format2Eraser(NewId(), world.journal, settings)
	shred, err := eraser.ShredTrash(ctx)
	if err != nil || len(shred.Erasures) != 2 || !slices.Equal(world.rowIds(), ids[2:]) || world.completeCount() != 0 {
		t.Fatalf("shred: %+v, %v, %d rows, %d complete", shred, err, len(world.rowIds()), world.completeCount())
	}
	left := func(erasures []*MailErasure) bool {
		return !slices.ContainsFunc(erasures, func(erasure *MailErasure) bool {
			return erasure.State != MailErasureRewriting || !erasure.Unproven || !erasure.NextTry.IsZero()
		})
	}
	if !left(shred.Erasures) {
		t.Fatalf("the erasures: %+v and %+v", shred.Erasures[0], shred.Erasures[1])
	}
	resumed, err := eraser.Resume(ctx)
	if err != nil || len(resumed) != 2 || !left(resumed) {
		t.Fatalf("the resume: %+v, %v", resumed, err)
	}
	world.unproven = false
	resumed, err = eraser.Resume(ctx)
	if err != nil || len(resumed) != 2 || resumed[0].State != MailErasureDone || resumed[1].State != MailErasureDone || world.completeCount() != 2 {
		t.Fatalf("the resume once the index reads: %+v, %v, %d complete", resumed, err, world.completeCount())
	}
}

// A full erasure set may stay full, where erasures that never end fill it. It holds up no other erasure: each batch's
// bodies go, a resume takes their rows too, none says complete, and once the set has room each commits its CUT from its
// first ERASE's note and ends.
func TestMailShredTrashFormat2GoesOnBesideAFullErasureSet(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := t.Context()
	ids := world.ingestMessages("One", "Two", "Kept")
	world.trash(true, ids[:2]...)
	world.holdIndexFile()
	world.setFull = true
	world.clock.now = world.clock.now.Add(31 * 24 * time.Hour)
	settings := DefaultMailEraseSettings()
	settings.ShredBatchMessageCount = 1
	eraser, _ := world.format2Eraser(NewId(), world.journal, settings)
	waits := func(erasures []*MailErasure) bool {
		want := world.clock.Now().Add(settings.CutRetryInterval)
		return len(erasures) == 2 && !slices.ContainsFunc(erasures, func(erasure *MailErasure) bool {
			return erasure.State != MailErasureWaiting || erasure.Fenced || !erasure.NextTry.Equal(want)
		})
	}
	shred, err := eraser.ShredTrash(ctx)
	if err != nil || !waits(shred.Erasures) || len(world.rowIds()) != 3 {
		t.Fatalf("shred: %+v, %v, %d rows", shred, err, len(world.rowIds()))
	}
	for _, id := range ids[:2] {
		if len(world.eraseStore.openableVersions(MailMessagePath(world.month, id))) != 0 {
			t.Fatal("a body kept its key while the set was full")
		}
	}
	resumed, err := eraser.Resume(ctx)
	if err != nil || !waits(resumed) || !slices.Equal(world.rowIds(), ids[2:]) || world.completeCount() != 0 || len(world.listed) != 0 {
		t.Fatalf("the resume at a full set: %+v, %v, %d rows, %d complete", resumed, err, len(world.rowIds()), world.completeCount())
	}
	// with no row left the next one waits as well, and still says nothing complete
	if resumed, err := eraser.Resume(ctx); err != nil || !waits(resumed) || world.completeCount() != 0 {
		t.Fatalf("the second resume at a full set: %+v, %v, %d complete", resumed, err, world.completeCount())
	}
	world.setFull = false
	resumed, err = eraser.Resume(ctx)
	if err != nil || len(resumed) != 2 || resumed[0].State != MailErasureDone || resumed[1].State != MailErasureDone || world.completeCount() != 2 {
		t.Fatalf("the resume once the set has room: %+v, %v, %d complete", resumed, err, world.completeCount())
	}
	if len(world.listed) != 2 || world.eraseStore.slotHeld(world.indexSlotId) {
		t.Errorf("%d erasures listed, the index file's old key stands: %t", len(world.listed), world.eraseStore.slotHeld(world.indexSlotId))
	}
}

// Rows that evs's allowance makes wait, in a resume at a full erasure set, hold up the next erasure as in any other.
func TestMailEraseFormat2AtAFullSetWaitsForTheRowsAllowance(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := t.Context()
	ids := world.ingestMessages("One", "Two", "Kept")
	world.holdIndexFile()
	world.setFull = true
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	for _, id := range ids[:2] {
		if erasure, err := eraser.Erase(ctx, world.month, []Id{id}); err != nil || erasure.State != MailErasureWaiting {
			t.Fatalf("erase: %+v, %v", erasure, err)
		}
	}
	world.eraseFailure = &EvsError{Status: 429, RetryAfter: time.Hour}
	resumed, err := eraser.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureWaiting || !resumed[0].NextTry.Equal(world.clock.Now().Add(time.Hour)) {
		t.Fatalf("the resume at the allowance: %+v, %v", resumed, err)
	}
	if resumed, err := eraser.Resume(ctx); err != nil || len(resumed) != 2 || !slices.Equal(world.rowIds(), ids[2:]) {
		t.Fatalf("the resume after it: %+v, %v, %d rows", resumed, err, len(world.rowIds()))
	}
}

// An erasure that a kill left in the journal, whose month does not read since, holds up no other month's: the shred
// erases what is due there, and the journaled one keeps its entry until its month reads.
func TestMailShredTrashFormat2GoesOnBesideAJournaledMonthThatDoesNotRead(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := t.Context()
	ids := world.ingestMessages("Trashed", "Kept")
	earlier := testMailTrashEarlierMonth(t, world.mailEraseTestWorld)
	left := NewId()
	leftPath, segmentPath := MailMessagePath(earlier, left), MailIndexPath(earlier, 0)
	versions, err := world.eraseStore.Write(ctx, []*mailStoreWrite{
		{Path: leftPath, Content: testMailIngestMessage("Left", "body")}, {Path: segmentPath, Content: []byte{0x0a, 0x7f, 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	if err := eraser.journal.begin(NewId(), earlier, []Id{left}); err != nil {
		t.Fatal(err)
	}
	world.trash(true, ids[0])
	world.clock.now = world.clock.now.Add(31 * 24 * time.Hour)
	// the shred goes through every month, and tells the one that does not read once the others are done
	shred, err := eraser.ShredTrash(ctx)
	if !errors.Is(err, ErrMailSegmentInvalid) || !slices.Equal(testMailTrashShredded(shred), ids[:1]) || !slices.Equal(world.rowIds(), ids[1:]) {
		t.Fatalf("shred: %+v, %v, %d rows", shred, err, len(world.rowIds()))
	}
	if resumed, err := eraser.Resume(ctx); !errors.Is(err, ErrMailSegmentInvalid) || len(resumed) != 0 {
		t.Fatalf("the resume tells the month that does not read: %+v, %v", resumed, err)
	}
	if pending, unread, err := eraser.journal.pending(); err != nil || unread != nil || len(pending) != 1 || len(world.eraseStore.openableVersions(leftPath)) == 0 {
		t.Fatalf("the journaled erasure: %+v, %v", pending, err)
	}
	if _, err := world.eraseStore.Write(ctx, []*mailStoreWrite{{Path: segmentPath, Content: []byte{}, IfVersion: versions[1]}}); err != nil {
		t.Fatal(err)
	}
	resumed, err := eraser.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || len(world.eraseStore.openableVersions(leftPath)) != 0 {
		t.Fatalf("the resume once the month reads: %+v, %v", resumed, err)
	}
	if pending, unread, err := eraser.journal.pending(); err != nil || unread != nil || len(pending) != 0 {
		t.Errorf("the journal keeps %+v, %v", pending, err)
	}
}

// An erasure with no i/ segment left ends with the index's rewrite, whose last ERASE completes it: here a message
// whose row an earlier part already took out while the index waited.
func TestMailEraseFormat2EndsWithTheIndexWhereNoSegmentIsLeft(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	world.holdIndexFile()
	// the index waits, so the erasure stops after its first ERASE
	world.waiting = &SidecarErasure{State: SidecarErasureWaiting, ObjectsLeft: 1, BytesLeft: 100, NextTry: world.clock.Now().Add(time.Hour)}
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, ids)
	if err != nil || erasure.State != MailErasureWaiting {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	// the row goes by another erasure step's CLOSURE and ERASE, which leaves this erasure no segment
	segmentPath := MailIndexPath(world.month, 0)
	content, version, err := world.eraseStore.Read(ctx, segmentPath, mailIndexSegmentReadMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	without, removedCount, err := mailSegmentWithout(content, world.month, []mailErasedMessage{{Month: world.month, MessageId: ids[0]}})
	if err != nil || removedCount != 1 {
		t.Fatalf("removed %d rows: %v", removedCount, err)
	}
	keys := testMailEraseKeysOf(t, eraser, segmentPath)
	if err := world.eraseStore.Closure(ctx, erasure.ErasureId, segmentPath, without, version, keys); err != nil {
		t.Fatal(err)
	}
	if err := world.eraseStore.mailVaultTestStore.Erase(ctx, &EvsEraseArgs{ErasureId: erasure.ErasureId, Keys: keys}); err != nil {
		t.Fatal(err)
	}
	world.waiting = nil
	fresh, index := world.format2Eraser(eraser.sidecarId, world.journal, nil)
	resumed, err := fresh.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone {
		t.Fatalf("the resume: %+v, %v", resumed, err)
	}
	if len(index.resumes) != 1 || !index.resumes[0].Complete || world.completeCount() != 1 {
		t.Fatalf("the index's step: %+v, %d complete", index.resumes[0], world.completeCount())
	}
}

// Who resumes when (§11.12's reconcile row): the eraser's own device at once; another admin's device only 25 h after
// the CUT, left rewriting with that time until then; any admin's at once when the eraser no longer administers.
func TestMailEraseFormat2AnotherDeviceTakesOverAfter25Hours(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	world.holdIndexFile()
	eraserId := NewId()
	killed := errors.New("killed between the closure and its erase")
	eraser, _ := world.format2Eraser(eraserId, world.journal, nil)
	// the index's pairs run, then the device dies between the i/ CLOSURE and its ERASE
	world.eraseStore.failErase = killed
	world.eraseStore.eraseCount = 0
	begun, err := eraser.Erase(ctx, world.month, ids)
	if !errors.Is(err, killed) || begun == nil || begun.State != MailErasureRewriting {
		t.Fatalf("the kill: %+v, %v", begun, err)
	}
	cutTime := world.cutTimes[begun.ErasureId]
	other, otherIndex := world.format2Eraser(NewId(), newMailEraseTestJournalStore(), nil)
	resumed, err := other.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureRewriting || !resumed[0].NextTry.Equal(cutTime.Add(25*time.Hour)) {
		t.Fatalf("another device before 25 h: %+v, %v", resumed, err)
	}
	if otherIndex.resumes[0].Role != IndexResumeMember || world.completeCount() != 0 {
		t.Fatalf("its role %d", otherIndex.resumes[0].Role)
	}
	world.clock.now = cutTime.Add(25 * time.Hour)
	resumed, err = other.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || world.completeCount() != 1 {
		t.Fatalf("another device after 25 h: %+v, %v", resumed, err)
	}

	// the eraser's own device resumes at its start, with no wait
	own := newMailEraseIndexTestWorld(t)
	ownIds := own.ingestMessages("One")
	own.holdIndexFile()
	ownEraser, _ := own.format2Eraser(eraserId, own.journal, nil)
	own.eraseStore.failErase = killed
	if _, err := ownEraser.Erase(ctx, own.month, ownIds); !errors.Is(err, killed) {
		t.Fatalf("the kill: %v", err)
	}
	restarted, restartedIndex := own.format2Eraser(eraserId, own.journal, nil)
	resumed, err = restarted.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || restartedIndex.resumes[0].Role != IndexResumeEraser {
		t.Fatalf("the eraser's restart: %+v, %v", resumed, err)
	}

	// an eraser that no longer administers the repo: any admin's device takes its erasure at once
	gone := newMailEraseIndexTestWorld(t)
	goneIds := gone.ingestMessages("One")
	gone.holdIndexFile()
	goneEraser, _ := gone.format2Eraser(eraserId, gone.journal, nil)
	gone.eraseStore.failErase = killed
	if _, err := goneEraser.Erase(ctx, gone.month, goneIds); !errors.Is(err, killed) {
		t.Fatalf("the kill: %v", err)
	}
	survivorId := NewId()
	survivor, survivorIndex := gone.format2Eraser(survivorId, newMailEraseTestJournalStore(), nil)
	survivor.authority = &mailEraseIndexTestAuthority{adminIds: []Id{survivorId}}
	resumed, err = survivor.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || survivorIndex.resumes[0].Role != IndexResumeAny {
		t.Fatalf("the survivor: %+v, %v", resumed, err)
	}
}

// Only the listed sidecars administer.
type mailEraseIndexTestAuthority struct {
	adminIds []Id
}

func (self *mailEraseIndexTestAuthority) Erases(repoId Id, sidecarId Id) bool {
	return slices.Contains(self.adminIds, sidecarId)
}

// The journal: a device killed between its CUT and its first ERASE destroyed nothing and left nothing in evs a resume
// reads as mail's. Its next step, a restart's Resume here, runs the erasure again under the same id, so the CUT that
// stands is the one the ERASEs name. A device with no journal resumes nothing.
func TestMailEraseFormat2JournalRetriesAnErasureKilledAfterItsCut(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Kept")
	world.holdIndexFile()
	eraserId := NewId()
	eraser, _ := world.format2Eraser(eraserId, world.journal, nil)
	killed := errors.New("killed after the CUT")
	world.eraseFailure = killed
	if erasure, err := eraser.Erase(ctx, world.month, ids[:1]); !errors.Is(err, killed) || erasure != nil {
		t.Fatalf("the kill: %+v, %v", erasure, err)
	}
	if len(world.listed) != 1 || world.journal.count() != 1 || len(world.eraseStore.committedErasures()) != 0 {
		t.Fatalf("after the kill: %d CUTs, %d journaled", len(world.listed), world.journal.count())
	}
	if len(world.eraseStore.openableVersions(MailMessagePath(world.month, ids[0]))) != 1 {
		t.Fatal("the kill destroyed the body")
	}
	// a device without that journal finds nothing to resume
	other, _ := world.format2Eraser(NewId(), newMailEraseTestJournalStore(), nil)
	if resumed, err := other.Resume(ctx); err != nil || len(resumed) != 0 {
		t.Fatalf("a device without the journal: %+v, %v", resumed, err)
	}
	var cutId Id
	for erasureId := range world.listed {
		cutId = erasureId
	}
	restarted, index := world.format2Eraser(eraserId, world.journal, nil)
	resumed, err := restarted.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || resumed[0].ErasureId != cutId {
		t.Fatalf("the restart: %+v, %v", resumed, err)
	}
	if len(world.listed) != 1 || len(index.cuts) != 1 || world.journal.count() != 0 || world.completeCount() != 1 {
		t.Fatalf("after the restart: %d CUTs, %d journaled, %d complete", len(world.listed), world.journal.count(), world.completeCount())
	}
	if rows := world.rowIds(); !slices.Equal(rows, ids[1:]) {
		t.Errorf("rows after the restart: %d", len(rows))
	}
	// a second erase of the same message finds it erased
	if again, err := restarted.Erase(ctx, world.month, ids[:1]); err != nil || len(again.MessageIds) != 0 {
		t.Errorf("a second erase: %+v, %v", again, err)
	}
}

// A device killed between its CUT and its first ERASE, whose message another device erased meanwhile: no ERASE of its own
// will end its erasure, so its next step takes the CUT's entry off the erasure set, where it would otherwise stay for good
// and leave less room for each later erasure. While that fails the entry stays journaled and holds back nothing else.
func TestMailEraseFormat2LeavesTheSetWhereAnotherErasureTookItsMessages(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two")
	eraserId := NewId()
	eraser, _ := world.format2Eraser(eraserId, world.journal, nil)
	killed := errors.New("killed after the CUT")
	world.eraseFailure = killed
	if erasure, err := eraser.Erase(ctx, world.month, ids[:1]); !errors.Is(err, killed) || erasure != nil {
		t.Fatalf("the kill: %+v, %v", erasure, err)
	}
	var cutId Id
	for erasureId := range world.listed {
		cutId = erasureId
	}
	other, _ := world.format2Eraser(NewId(), newMailEraseTestJournalStore(), nil)
	if erased, err := other.Erase(ctx, world.month, ids[:1]); err != nil || erased.State != MailErasureDone || len(world.listed) != 2 {
		t.Fatalf("the other device: %+v, %v, %d listed", erased, err, len(world.listed))
	}

	restarted, _ := world.format2Eraser(eraserId, world.journal, nil)
	world.cutErr = errors.New("evs is away")
	if resumed, err := restarted.Resume(ctx); err != nil || len(resumed) != 0 || world.journal.count() != 1 {
		t.Fatalf("with evs away: %+v, %v, %d journaled", resumed, err, world.journal.count())
	}
	world.cutErr = nil
	if resumed, err := restarted.Resume(ctx); err != nil || len(resumed) != 0 || world.journal.count() != 0 {
		t.Fatalf("the restart: %+v, %v, %d journaled", resumed, err, world.journal.count())
	}
	if _, listed := world.listed[cutId]; listed || len(world.listed) != 1 {
		t.Fatalf("the set still lists the erasure: %t, %d listed", listed, len(world.listed))
	}
	if erased, err := restarted.Erase(ctx, world.month, ids[1:]); err != nil || erased.State != MailErasureDone {
		t.Fatalf("the next erasure: %+v, %v", erased, err)
	}
}

// The same erasure where taking it off the set needs more than one step, since index files still hold its documents: the
// ERASEs of the first step carry its id, and are not taken for its first ERASE, so the entry stays journaled until the set
// lists nothing of it.
func TestMailEraseFormat2UnlistingInStepsStaysJournaled(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two")
	eraserId := NewId()
	eraser, _ := world.format2Eraser(eraserId, world.journal, nil)
	killed := errors.New("killed after the CUT")
	world.eraseFailure = killed
	if erasure, err := eraser.Erase(ctx, world.month, ids[:1]); !errors.Is(err, killed) || erasure != nil {
		t.Fatalf("the kill: %+v, %v", erasure, err)
	}
	var cutId Id
	for erasureId := range world.listed {
		cutId = erasureId
	}
	other, _ := world.format2Eraser(NewId(), newMailEraseTestJournalStore(), nil)
	if erased, err := other.Erase(ctx, world.month, ids[:1]); err != nil || erased.State != MailErasureDone {
		t.Fatalf("the other device: %+v, %v", erased, err)
	}

	world.holdIndexFile()
	restarted, _ := world.format2Eraser(eraserId, world.journal, nil)
	if resumed, err := restarted.Resume(ctx); err != nil || len(resumed) != 0 {
		t.Fatalf("the first step: %+v, %v", resumed, err)
	}
	if !slices.ContainsFunc(world.eraseStore.committedErasures(), func(erasure *EvsErasure) bool { return erasure.ErasureId == cutId }) {
		t.Fatal("the first step destroyed no index file's key")
	}
	if _, listed := world.listed[cutId]; !listed || world.journal.count() != 1 {
		t.Fatalf("after the first step: listed %t, %d journaled", listed, world.journal.count())
	}
	if resumed, err := restarted.Resume(ctx); err != nil || len(resumed) != 0 {
		t.Fatalf("the last step: %+v, %v", resumed, err)
	}
	if _, listed := world.listed[cutId]; listed || world.journal.count() != 0 {
		t.Fatalf("after the last step: listed %t, %d journaled", listed, world.journal.count())
	}
}

// A journal that does not read, its keychain locked or its medium failed, loses no erasure: the one a kill left after its
// CUT stays journaled, holds back no other, and is finished under its own id at the first pass that reads it. A file that
// read whole and names no erasure is dropped.
func TestMailEraseFormat2JournalThatDoesNotReadKeepsItsErasure(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two", "Kept")
	world.holdIndexFile()
	eraserId := NewId()
	eraser, _ := world.format2Eraser(eraserId, world.journal, nil)
	killed := errors.New("killed after the CUT")
	world.eraseFailure = killed
	if erasure, err := eraser.Erase(ctx, world.month, ids[:1]); !errors.Is(err, killed) || erasure != nil {
		t.Fatalf("the kill: %+v, %v", erasure, err)
	}
	var cutId Id
	for erasureId := range world.listed {
		cutId = erasureId
	}
	restarted, _ := world.format2Eraser(eraserId, world.journal, nil)
	for _, failure := range []error{ErrSidecarStoreLocked, ErrSidecarStoreFailed} {
		world.journal.setFailOpen(failure)
		if resumed, err := restarted.Resume(ctx); err != nil || len(resumed) != 0 || world.journal.count() != 1 {
			t.Fatalf("%v: %+v, %v, %d journaled", failure, resumed, err, world.journal.count())
		}
	}
	// another message's erasure goes on meanwhile
	if erasure, err := restarted.Erase(ctx, world.month, ids[1:2]); err != nil || erasure == nil || erasure.State != MailErasureDone {
		t.Fatalf("another erasure while the journal does not read: %+v, %v", erasure, err)
	}
	world.journal.setFailOpen(nil)
	world.holdIndexFile()
	if resumed, err := restarted.Resume(ctx); err != nil || !slices.ContainsFunc(resumed, func(erasure *MailErasure) bool {
		return erasure.ErasureId == cutId && erasure.State == MailErasureDone
	}) || world.journal.count() != 0 {
		t.Fatalf("once it reads: %+v, %v, %d journaled", resumed, err, world.journal.count())
	}
	if rows := world.rowIds(); !slices.Equal(rows, ids[2:]) {
		t.Errorf("rows at the end: %d", len(rows))
	}
	func() {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		world.journal.files[mailEraseJournalPrefix+NewId().String()] = []byte("{")
	}()
	if resumed, err := restarted.Resume(ctx); err != nil || len(resumed) != 0 || world.journal.count() != 0 {
		t.Errorf("a file that names nothing: %+v, %v, %d journaled", resumed, err, world.journal.count())
	}
}

// An erasure a kill left journaled, whose month's i/ segment does not open by then, stays journaled and holds back neither
// a resume nor another month's erasure. Once the segment opens it is finished under its own id.
func TestMailEraseFormat2JournaledMonthThatDoesNotOpenHoldsBackNoOther(t *testing.T) {
	oldMonth := MailYearMonth(202001)
	world := newMailEraseIndexTestWorld(t)
	ctx := t.Context()
	ids := world.ingestMessages("Later")
	oldId := world.writeMessage(oldMonth, 1)
	eraserId := NewId()
	eraser, _ := world.format2Eraser(eraserId, world.journal, nil)
	killed := errors.New("killed after the CUT")
	world.eraseFailure = killed
	if erasure, err := eraser.Erase(ctx, oldMonth, []Id{oldId}); !errors.Is(err, killed) || erasure != nil || world.journal.count() != 1 {
		t.Fatalf("the kill: %+v, %v, %d journaled", erasure, err, world.journal.count())
	}
	var cutId Id
	for erasureId := range world.listed {
		cutId = erasureId
	}
	restarted, _ := world.format2Eraser(eraserId, world.journal, nil)
	opened := restarted.store
	restarted.store = &mailEraseUnopenedTestStore{
		mailEraseTestStore: world.eraseStore, unopened: []string{MailIndexPath(oldMonth, 0)}, err: ErrEvsSealInvalid,
	}
	if resumed, err := restarted.Resume(ctx); !errors.Is(err, ErrEvsSealInvalid) || len(resumed) != 0 || world.journal.count() != 1 {
		t.Fatalf("the resume: %+v, %v, %d journaled", resumed, err, world.journal.count())
	}
	if erasure, err := restarted.Erase(ctx, world.month, ids); err != nil || erasure == nil || erasure.State != MailErasureDone {
		t.Fatalf("another month's erasure: %+v, %v", erasure, err)
	}
	restarted.store = opened
	if resumed, err := restarted.Resume(ctx); err != nil || len(resumed) != 1 || resumed[0].ErasureId != cutId ||
		resumed[0].State != MailErasureDone || world.journal.count() != 0 {
		t.Fatalf("once the segment opens: %+v, %v, %d journaled", resumed, err, world.journal.count())
	}
}

// What destroys nothing: a CUT evs refused, after which the journal holds nothing; a batch past one CUT's documents;
// and an index the eraser cannot reach.
func TestMailEraseFormat2RefusalsDestroyNothing(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One", "Two")
	intact := func(label string) {
		t.Helper()
		for _, id := range ids {
			if len(world.eraseStore.openableVersions(MailMessagePath(world.month, id))) != 1 {
				t.Fatalf("%s: a body lost its key", label)
			}
		}
		if len(world.eraseStore.committedErasures()) != 0 || len(world.rowIds()) != 2 {
			t.Fatalf("%s: something was erased", label)
		}
	}
	eraser, index := world.format2Eraser(NewId(), world.journal, nil)
	world.cutErr = &indexRefusal{kind: indexRefusalRetry, retryAfter: time.Minute}
	if erasure, err := eraser.Erase(ctx, world.month, ids); err == nil || erasure != nil || !isIndexRefusal(err, indexRefusalRetry) {
		t.Fatalf("a refused CUT: %+v, %v", erasure, err)
	}
	intact("a refused CUT")
	if world.journal.count() != 0 {
		t.Fatal("a refused CUT stayed journaled")
	}
	// an outcome evs did not settle may have committed: the erasure stays journaled for the resume
	world.cutErr = &indexRefusal{kind: indexRefusalOutcomeUnknown}
	if _, err := eraser.Erase(ctx, world.month, ids); err == nil {
		t.Fatal("an unsettled CUT erased")
	}
	intact("an unsettled CUT")
	if world.journal.count() != 1 {
		t.Fatal("an unsettled CUT left the journal")
	}
	world.cutErr = nil
	for _, entry := range func() []SidecarStoreEntry { entries, _ := world.journal.List(""); return entries }() {
		world.journal.Remove(entry.Name)
	}

	settings := DefaultMailEraseSettings()
	settings.CutDocumentMaxCount = 1
	small, smallIndex := world.format2Eraser(NewId(), world.journal, settings)
	if erasure, err := small.Erase(ctx, world.month, ids); !errors.Is(err, ErrMailEraseBatchTooLarge) || erasure != nil {
		t.Fatalf("a batch past the CUT's bound: %+v, %v", erasure, err)
	}
	intact("a batch past the CUT's bound")
	if len(smallIndex.cuts) != 0 || world.journal.count() != 0 {
		t.Fatal("a refused batch reached the index or the journal")
	}

	unreachable := errors.New("no repo key")
	eraser.index = nil
	eraser.indexOpen = func(ctx context.Context) (*mailEraseIndex, error) { return nil, unreachable }
	if erasure, err := eraser.Erase(ctx, world.month, ids); !errors.Is(err, ErrMailEraseIndexUnavailable) || !errors.Is(err, unreachable) || erasure != nil {
		t.Fatalf("an unreachable index: %+v, %v", erasure, err)
	}
	intact("an unreachable index")
	if len(index.cuts) != 2 {
		t.Fatalf("%d CUTs asked", len(index.cuts))
	}
}

// A deposit no reader took yet has no m/ file and no document in any index: its erasure lists the documents an ingest
// would write, at version 1, to the bound the deposit's size gives, and its first ERASE completes it.
func TestMailEraseFormat2AnUnconsumedDepositCompletesAtItsFirstErase(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	unread := world.depositMessage(testMailIngestMessage("Unread", "body"))
	world.taken()
	eraser, index := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, []Id{unread.id})
	if err != nil || erasure.State != MailErasureDone || !erasure.Fenced {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	if steps := world.taken(); !slices.Equal(steps, []string{"cut", "erase"}) {
		t.Fatalf("the steps %v", steps)
	}
	if len(index.cuts[0].Documents) != 1 || index.cuts[0].Documents[0].Version != 1 || world.completeCount() != 1 {
		t.Fatalf("the CUT: %+v", index.cuts[0].Documents[0])
	}
}

// A message's documents are one a 1 MiB chunk of its extracted text: a message that cannot outgrow a chunk is one
// without being read as text, a large one is counted as the index's writer counts it, and one past the read's bound
// is listed to the bound.
func TestMailEraseFormat2ListsEveryChunkOfALargeMessage(t *testing.T) {
	format := DefaultIndexFormatSettings()
	line := "the quick brown fox jumps over the lazy dog and keeps running\r\n"
	body := strings.Repeat(line, 2*format.ChunkByteCount/len(line)+16)
	message := []byte("From: a@example.test\r\nTo: b@example.test\r\nSubject: Large\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body)
	path := MailMessagePath(MailYearMonthOf(testMailIngestReceiveMillis), NewId())
	count, err := mailIndexChunkCount(path, bytes.NewReader(message), format)
	if err != nil || count != uint32(len(indexExtractMail([]byte(path), message, format))) || count != 3 {
		t.Fatalf("%d chunks, %v", count, err)
	}
	if bound := mailIndexChunkBound(uint64(len(message)), 4, format); bound < count {
		t.Fatalf("the bound %d is under the count %d", bound, count)
	}
	if mailIndexChunkBound(0, 4, format) != 1 || mailIndexChunkBound(uint64(format.ChunkByteCount/4), 4, format) != 1 ||
		mailIndexChunkBound(uint64(format.ChunkByteCount/4+1), 4, format) != 2 {
		t.Fatal("the bound's edges")
	}
	if mailIndexChunkBound(^uint64(0), 4, format) != ^uint32(0) ||
		mailIndexChunkBound((1<<32)*uint64(format.ChunkByteCount), 1, format) != ^uint32(0) {
		t.Fatal("an oversized deposit claim wrapped into the CUT budget")
	}

	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	largePath := MailMessagePath(world.month, NewId())
	if _, err := world.eraseStore.Write(ctx, []*mailStoreWrite{{Path: largePath, Content: message}}); err != nil {
		t.Fatal(err)
	}
	mailIndex, err := eraser.indexOf(ctx)
	if err != nil {
		t.Fatal(err)
	}
	version, chunkCount, err := eraser.documentOf(ctx, mailIndex, largePath, 1, 0)
	if err != nil || version != 1 || chunkCount != 3 {
		t.Fatalf("the large message: version %d, %d chunks, %v", version, chunkCount, err)
	}
	documents, err := mailIndex.documents([]mailErasedMessage{{Month: world.month, MessageId: NewId(), Version: 7, ChunkCount: 3}})
	if err != nil || len(documents) != 3 || documents[0].Key == documents[1].Key || documents[2].Version != 7 {
		t.Fatalf("the documents: %+v, %v", documents, err)
	}
	// past the read's bound: every chunk a message at the bound could have
	eraser.settings.MessageMaxByteCount = 1024
	if _, chunkCount, err := eraser.documentOf(ctx, mailIndex, largePath, 1, 0); err != nil || chunkCount != 1 {
		t.Fatalf("past the bound: %d chunks, %v", chunkCount, err)
	}
	eraser.settings.MessageMaxByteCount = 2 * format.ChunkByteCount
	if _, chunkCount, err := eraser.documentOf(ctx, mailIndex, largePath, 1, 0); err != nil || chunkCount != 8 {
		t.Fatalf("past a larger bound: %d chunks, %v", chunkCount, err)
	}
}

// The note's message line: a path alone in format 1, a path with its version and chunk count in format 2, and nothing
// else reads as one.
func TestMailErasureNoteCarriesAMessagesDocuments(t *testing.T) {
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	plain := mailErasedMessage{Month: month, MessageId: NewId()}
	documented := mailErasedMessage{Month: month, MessageId: NewId(), Version: 3, ChunkCount: 5}
	note := mailErasureNote([]mailErasedMessage{plain, documented}, []mailErasedSegment{{Month: month, N: 2}})
	messages, segments, ok := parseMailErasureNote(note)
	if !ok || !slices.Equal(messages, []mailErasedMessage{plain, documented}) || len(segments) != 1 {
		t.Fatalf("the note read back: %+v %+v %t", messages, segments, ok)
	}
	path := MailMessagePath(month, plain.MessageId)
	for _, line := range []string{path + " 3", path + " 0 1", path + " 1 0", path + " 03 1", path + " 3 1 ", path + "  3 1", path + " 3 x", path + " -1 1"} {
		if _, _, ok := parseMailErasureNote([]byte(line)); ok {
			t.Errorf("%q read as a mail note", strings.TrimPrefix(line, path))
		}
	}
	if !mailErasureDocumented(messages) || mailErasureDocumented(messages[:1]) {
		t.Error("which notes name documents")
	}
}

// QD-1132's mail case in a format-2 mailbox: an erasure with no i/ segment and no orphaned CLOSURE left, whose
// messages no index file holds, asks the index's rewrite to end it, which finds no file and sends a completion ERASE
// naming the key the first ERASE destroyed. While evs takes no completion the erasure stays rewriting, and mail sends
// no second completion of its own; once evs takes it, the erasure is done and evs's state shows it complete.
func TestMailEraseFormat2WithNoSegmentLeftEndsByTheIndexsCompletion(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	// the index waits, so the erasure stops after its first ERASE
	world.waiting = &SidecarErasure{State: SidecarErasureWaiting, ObjectsLeft: 1, BytesLeft: 100, NextTry: world.clock.Now().Add(time.Hour)}
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, ids)
	if err != nil || erasure.State != MailErasureWaiting {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	// another step's CLOSURE and ERASE take the row, which leaves this erasure no segment
	testMailEraseTakeRow(t, world.mailEraseTestWorld, eraser, erasure.ErasureId, ids[0], erasure.ErasureId)
	world.waiting = nil
	world.eraseStore.refusesCompletions = true
	refusing, refusingIndex := world.format2Eraser(eraser.sidecarId, world.journal, nil)
	refused, err := refusing.Resume(ctx)
	if err != nil || len(refused) != 1 || refused[0].State != MailErasureRewriting || world.completeCount() != 0 {
		t.Fatalf("a resume whose completion evs refused: %+v, %v, %d complete", refused, err, world.completeCount())
	}
	if len(refusingIndex.resumes) != 1 || !refusingIndex.resumes[0].Complete || !refusingIndex.resumes[0].Completion ||
		refusingIndex.completions != 1 || world.eraseStore.refusedCompletions != 1 {
		t.Fatalf("the index was asked %+v, sent %d completions, %d refused", refusingIndex.resumes, refusingIndex.completions, world.eraseStore.refusedCompletions)
	}
	world.eraseStore.refusesCompletions = false
	fresh, index := world.format2Eraser(eraser.sidecarId, world.journal, nil)
	resumed, err := fresh.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || index.completions != 1 || world.completeCount() != 1 {
		t.Fatalf("the resume: %+v, %v, %d completions, %d complete", resumed, err, index.completions, world.completeCount())
	}
	erasures := world.eraseStore.committedErasures()
	completion := erasures[len(erasures)-1]
	if !completion.Complete || completion.ErasureId != erasure.ErasureId || len(completion.Keys) != 1 || *completion.Keys[0] != *erasures[0].Keys[0] {
		t.Fatalf("the completion ERASE: %+v", completion)
	}
}

// QD-1137's mail case where no index is asked to end the erasure: in a format-2 mailbox an erasure whose last
// orphaned CLOSURE's ERASE says complete but finds its keys gone, another erasure's ERASE having taken them, leaves no
// ERASE of it saying complete though no segment is left. Mail's own completion ERASE then ends it, flagged, naming the
// key its first ERASE destroyed, and the erasure reads done by evs's state.
func TestMailEraseFormat2EndsByItsOwnCompletionWhereAnOrphansEraseFoundItsKeysGone(t *testing.T) {
	world := newMailEraseIndexTestWorld(t)
	ctx := context.Background()
	ids := world.ingestMessages("One")
	world.waiting = &SidecarErasure{State: SidecarErasureWaiting, ObjectsLeft: 1, BytesLeft: 100, NextTry: world.clock.Now().Add(time.Hour)}
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	erasure, err := eraser.Erase(ctx, world.month, ids)
	if err != nil || erasure.State != MailErasureWaiting {
		t.Fatalf("erase: %+v, %v", erasure, err)
	}
	// the erasure's CLOSURE of the segment stands, and another erasure's ERASE took its replaced chain's keys
	testMailEraseTakeRow(t, world.mailEraseTestWorld, eraser, erasure.ErasureId, ids[0], NewId())
	world.waiting = nil
	fresh, index := world.format2Eraser(eraser.sidecarId, world.journal, nil)
	resumed, err := fresh.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || index.completions != 0 || world.completeCount() != 1 {
		t.Fatalf("the resume: %+v, %v, %d index completions, %d complete", resumed, err, index.completions, world.completeCount())
	}
	if len(index.resumes) != 1 || index.resumes[0].Complete || index.resumes[0].Completion {
		t.Fatalf("the index was asked to end the erasure, an orphan left: %+v", index.resumes)
	}
	erasures := world.eraseStore.committedErasures()
	completion := erasures[len(erasures)-1]
	if !completion.Complete || !completion.Completion || completion.ErasureId != erasure.ErasureId || len(completion.Keys) != 1 ||
		*completion.Keys[0] != *erasures[0].Keys[0] {
		t.Fatalf("mail's completion ERASE: %+v", completion)
	}
}

// Runs an interleaving at the read that determines whether a segment still lists the row.
type mailEraseRacingSegmentTestStore struct {
	mailEraseStore
	path       string
	beforeRead func()
}

func (self *mailEraseRacingSegmentTestStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if path == self.path && self.beforeRead != nil {
		hook := self.beforeRead
		self.beforeRead = nil
		hook()
	}
	return self.mailEraseStore.Read(ctx, path, maxByteCount)
}

// Read's interleaving, on a streaming read too.
func (self *mailEraseRacingSegmentTestStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	return mailTestReadBlob(ctx, self, path, maxByteCount)
}

// The last mail row moves after Resume reads the erasure ref. The search index cannot end the erasure while the
// CLOSURE that removed that row still has its old key.
func TestMailEraseResumeFindsAClosureCommittedDuringTheSegmentScan(t *testing.T) {
	ctx := t.Context()
	world := newMailEraseIndexTestWorld(t)
	ids := world.ingestMessages("One")
	world.waiting = &SidecarErasure{State: SidecarErasureWaiting, NextTry: world.clock.Now().Add(time.Hour)}
	eraser, _ := world.format2Eraser(NewId(), world.journal, nil)
	begun, err := eraser.Erase(ctx, world.month, ids)
	if err != nil || begun == nil || begun.State != MailErasureWaiting {
		t.Fatalf("stopped erasure %+v: %v", begun, err)
	}
	world.waiting = nil
	fresh, index := world.format2Eraser(eraser.sidecarId, world.journal, nil)
	path := MailIndexPath(world.month, 0)
	oldKeys := testMailEraseKeysOf(t, fresh, path)
	if len(oldKeys) == 0 {
		t.Fatal("the segment has no old keys")
	}
	other := fresh.store
	fresh.store = &mailEraseRacingSegmentTestStore{mailEraseStore: other, path: path, beforeRead: func() {
		content, version, err := other.Read(ctx, path, mailIndexSegmentReadMaxByteCount)
		if err != nil {
			t.Fatal(err)
		}
		without, count, err := mailSegmentWithout(content, world.month, []mailErasedMessage{{Month: world.month, MessageId: ids[0]}})
		if err != nil || count != 1 {
			t.Fatalf("segment held %d requested rows: %v", count, err)
		}
		if err := other.Closure(ctx, begun.ErasureId, path, without, version, oldKeys); err != nil {
			t.Fatal(err)
		}
	}}
	resumed, err := fresh.Resume(ctx)
	if err != nil || len(resumed) != 1 || resumed[0].State != MailErasureDone || world.completeCount() != 1 {
		t.Fatalf("resume %+v: %v", resumed, err)
	}
	if len(index.resumes) != 1 || index.resumes[0].Complete || world.eraseStore.slotHeld(oldKeys[0].SlotId) {
		t.Fatal("the index completed while the removed row's slot was still open")
	}
}

// Mail's index side reads an erasure's progress by its newest ERASE (mailEraseIndexOver; §11.12's reconcile row, owner
// decision 658): an erasure whose first ERASE said complete, as a deposit-only one does where no m/ file stood, and
// which a late body's ERASE then reopened, the late body's CUT listing a document index files hold, is not done for
// the index's rewrite, which rewrites those files and ends the erasure again by its last pair's ERASE. Read by any
// ERASE that once said complete, the rewrite found it done and rewrote nothing.
func TestMailEraseFormat2IndexRewriteRunsAgainForAReopenedErasure(t *testing.T) {
	ctx := context.Background()
	world := testEraseWorldWithCopies(t)
	signer := evsTestId("eraser")
	store := world.evs.as(signer)
	index, err := mailEraseIndexOver(&indexEraserArgs{
		store: store, eraseStore: store, repoId: evsTestId("view repo"), refId: evsTestId("view ref"),
		repoKind: protocol.RepoKind_REPO_KIND_GENERAL, isAdmin: world.isAdmin, format: world.settings, eraser: signer,
		tables: testHeadTables, clock: &testIndexWorldClock{world: world.testHeadWorld}, log: NewNoopLogger(),
	}, bytes.Repeat([]byte{0x6d}, 32))
	if err != nil {
		t.Fatal(err)
	}
	erasureId := evsTestId("erasure")
	if err := store.Erase(ctx, &indexErasePush{erasureId: erasureId, keys: []*EvsErasedKey{{SlotId: evsTestId("deposit slot")}}, complete: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := index.eraser.Cut(ctx, &IndexCutArgs{ErasureId: erasureId, Documents: []*IndexCutDocument{{Key: testIndexId("d", 0), Version: 1}}}); err != nil {
		t.Fatal(err)
	}
	if err := store.Erase(ctx, &indexErasePush{erasureId: erasureId, keys: []*EvsErasedKey{{SlotId: evsTestId("late body slot")}}}); err != nil {
		t.Fatal(err)
	}
	if holding := world.holding(t, world.listed(t)); len(holding) == 0 {
		t.Fatal("no index file holds the late body's document")
	}
	resumed, err := index.eraser.Resume(ctx, &IndexResumeArgs{ErasureId: erasureId, Role: IndexResumeEraser, Complete: true, Note: []byte("note"), Completion: true})
	if err != nil || resumed == nil || resumed.Rewrite == nil || resumed.Rewrite.Erasure == nil {
		t.Fatalf("the reopened erasure's resume: %+v, %v", resumed, err)
	}
	if rewrite := resumed.Rewrite; rewrite.PairCount == 0 || !rewrite.Completed || rewrite.Erasure.State != SidecarErasureDone {
		t.Fatalf("the reopened erasure's rewrite: %d pairs, completed %t, %s", rewrite.PairCount, rewrite.Completed, rewrite.Erasure.State)
	}
	if holding := world.holding(t, world.listed(t)); len(holding) != 0 {
		t.Fatalf("index files still holding the late body's document: %v", holding)
	}
	world.evs.sweep(t, world.listed(t))
}
