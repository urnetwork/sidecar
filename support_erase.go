//go:build !ios_extension && !sidecar_http

// A person's erasure of their own record of a support item they deleted (QD-1761; AN-48; DESIGN-COMPUTE §28.12;
// RECORD.md section 8): the second, separate act after Delete, confirmed again, on the record's own eraser
// (record_erase.go). The screen and its words are the apps'; this is the call under them.
//
//	deleted   only an item the person deleted: Delete on this device marks it in the support store
//	          (record_erase/deleted.json, the newest DeletedMaxCount), and a kind-30 deleted event of the item in the
//	          vault counts too, another device's Delete as the service told it; any other item is refused
//	          ErrSupportEraseNotDeleted, nothing erased
//	who       a person's erasure, reason 1: confirmed on /dev/tty or in an app's UI and never from a caller with a
//	          harness process among its ancestors (record_erase.go's who row), refused before anything is read
//	entries   the vault's kind-30 entries of the item, as this device reads the vault once the record has sent what
//	          it holds: each naming the item's entry, and each sent message still without one whose client_ref an
//	          entry of the item names, its acknowledgment; entries erased already are left out, a kind-30 entry whose
//	          body this device cannot open is counted unread and left, and a vault holding none answers done
//	reach     the person's vault alone, a log the person's devices admin: in a Team the team record keeps its row of
//	          time, size and writer (§28.11), which only its admins erase, so the answer says team_keeps_row
//	journal   one file an erasure in the support store (record_erase/<id>.json), written before the eraser runs, so
//	          Progress answers it after a restart; the eraser's own journal says how far an erasure that waits has
//	          gone, and the record's loop goes on with it (hookErasures)
//	progress  waiting (a try failed or waits on evs, and the record's loop tries again from next_try_ms), erasing
//	          (its step: planned, erased, reread or cut, as the eraser's journal names them), done (every named entry
//	          reads erased) or failed (the eraser holds nothing more of it and an entry still reads live; erasing
//	          the item again takes the rest)
//
// No support-log code is written: the erasure's own entry, kind erasure in the vault, is its record. Safe for
// concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The erasures' files in the support store.
const (
	supportEraseDirectory       = "record_erase/"
	supportEraseDeletedFileName = supportEraseDirectory + "deleted.json"
	supportEraseJournalPrefix   = supportEraseDirectory + "erasure-"
	supportEraseFileVersion     = 1
)

// An erasure's states, as EraseRecord and Progress answer them.
const (
	// A try failed or waits on evs: the record's loop goes on with it from NextTryMillis.
	SupportEraseStateWaiting = "waiting"
	// The eraser is at Step.
	SupportEraseStateErasing = "erasing"
	// Every entry it names reads erased.
	SupportEraseStateDone = "done"
	// The eraser holds nothing more of it and an entry still reads live: erasing the item again takes the rest.
	SupportEraseStateFailed = "failed"
)

var (
	// The item is not one the person deleted: erasing its record is the second act, after Delete (QD-1761). Nothing
	// was erased.
	ErrSupportEraseNotDeleted = errors.New("support: an item's record is erased only after the item is deleted")
	// No erasure of that id is journaled on this device.
	ErrSupportEraseUnknown = errors.New("support: no such erasure on this device")
)

// What the erasures of support items' records run by.
type SupportRecordEraseSettings struct {
	// The deleted items the support store remembers for the second act, the oldest out first: 1,000, the view's
	// ConversationMaxItemCount. Positive.
	DeletedMaxCount int
	// The most bytes one of the erasures' files reads: 1 MiB, past what an item's entries come to. Positive.
	FileMaxByteCount int64
}

// 1,000 deleted items and 1 MiB a file.
func DefaultSupportRecordEraseSettings() *SupportRecordEraseSettings {
	return &SupportRecordEraseSettings{
		DeletedMaxCount:  1000,
		FileMaxByteCount: 1024 * 1024,
	}
}

// What EraseRecord asks.
type SupportEraseRecordArgs struct {
	// The deleted item's entry.
	Entry string
	// A person confirmed this erasure on /dev/tty or in an app's UI, after Delete and apart from it.
	Confirmed bool
	// The caller has a harness process among its ancestors: refused.
	HarnessAncestor bool
}

// An erasure of a support item's record, as EraseRecord and Progress answer it.
type SupportRecordErasure struct {
	// The id Progress takes.
	ErasureId Id     `json:"erasure_id"`
	Entry     string `json:"entry"`
	// waiting, erasing, done or failed.
	State string `json:"state"`
	// While waiting or erasing, the eraser's step: planned, erased, reread or cut.
	Step string `json:"step,omitempty"`
	// The vault's kind-30 entries it names, and of them those that read erased now.
	EntryCount  int `json:"entry_count"`
	ErasedCount int `json:"erased_count"`
	// Kind-30 entries whose body this device could not open, so it could not tell whether they are the item's: left.
	UnreadCount int `json:"unread_count,omitempty"`
	// The vault it reached.
	LogId Id `json:"log_id"`
	// The network has a team record, which keeps its row of the item's messages: only a Team admin erases that.
	TeamKeepsRow bool `json:"team_keeps_row"`
	// When the record's loop tries a waiting erasure again, Unix ms; 0 for none.
	NextTryMillis int64 `json:"next_try_ms,omitempty"`
	// Why it waits or failed.
	Error string `json:"error,omitempty"`
}

// One item the person deleted.
type supportEraseDeleted struct {
	Entry  string `json:"entry"`
	Millis int64  `json:"ms"`
}

// The deleted items' file.
type supportEraseDeletedFile struct {
	Version int                    `json:"version"`
	Deleted []*supportEraseDeleted `json:"deleted"`
}

// One erasure's file.
type supportEraseJournal struct {
	Version       int    `json:"version"`
	ErasureId     Id     `json:"erasure_id"`
	Entry         string `json:"entry"`
	LogId         Id     `json:"log_id"`
	EntryIds      []Id   `json:"entry_ids"`
	UnreadCount   int    `json:"unread_count,omitempty"`
	TeamKeepsRow  bool   `json:"team_keeps_row,omitempty"`
	State         string `json:"state"`
	Error         string `json:"error,omitempty"`
	CreatedMillis int64  `json:"created_ms"`
}

// The erasures running in this process, by id: Progress reads one as erasing between the eraser's batches, where no
// journal of the eraser's names it.
var supportErasesRunning = struct {
	stateLock sync.Mutex
	ids       map[Id]bool
}{ids: map[Id]bool{}}

// What a SupportRecordEraser is made with.
type SupportRecordEraserArgs struct {
	// The Sidecar's record, read at each use, since a Sidecar enrolls after its support client starts.
	Record func() (*SidecarRecord, error)
	// The support client's store, where the deleted items and the erasures' files are.
	Store func() (SidecarStore, error)
	// Nil reads real time.
	Clock Clock
	// Nil takes the defaults.
	Settings *SupportRecordEraseSettings
	// Held across a file's read, change and write; nil for the eraser's own. The support client passes its storeLock.
	storeLock *sync.Mutex
}

// Erases a person's record of the support items they deleted, in their vault: see the file header.
type SupportRecordEraser struct {
	record    func() (*SidecarRecord, error)
	store     func() (SidecarStore, error)
	clock     Clock
	settings  *SupportRecordEraseSettings
	storeLock *sync.Mutex
}

// An eraser on args.
func NewSupportRecordEraser(args *SupportRecordEraserArgs) (*SupportRecordEraser, error) {
	if args == nil || args.Record == nil || args.Store == nil {
		return nil, errors.New("a support record eraser needs its record and store")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSupportRecordEraseSettings()
	}
	storeLock := args.storeLock
	if storeLock == nil {
		storeLock = &sync.Mutex{}
	}
	return &SupportRecordEraser{record: args.Record, store: args.Store, clock: clockOrReal(args.Clock), settings: settings, storeLock: storeLock}, nil
}

// An eraser of this client's items' records over its store, the record read from record at each use.
func (self *SupportClient) RecordEraser(record func() (*SidecarRecord, error)) (*SupportRecordEraser, error) {
	return NewSupportRecordEraser(&SupportRecordEraserArgs{Record: record, Store: self.supportStore, Clock: self.clock, storeLock: &self.storeLock})
}

// Notes entry deleted by the person, for the second act: what Delete calls once the service took the deletion.
func (self *SupportClient) noteDeleted(entry string) error {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	store, err := self.supportStore()
	if err != nil {
		return err
	}
	return supportEraseNoteDeleted(store, DefaultSupportRecordEraseSettings(), entry, self.clock.Now().UnixMilli())
}

// This Sidecar's eraser of its support items' records.
func (self *Sidecar) supportRecordEraser() (*SupportRecordEraser, error) {
	client, err := self.Support()
	if err != nil {
		return nil, ErrSupportUnavailable
	}
	return client.RecordEraser(self.Record)
}

// Erases the person's record of a support item they deleted: see the file header.
func (self *Sidecar) SupportEraseRecord(ctx context.Context, args *SupportEraseRecordArgs) (*SupportRecordErasure, error) {
	eraser, err := self.supportRecordEraser()
	if err != nil {
		return nil, err
	}
	return eraser.Erase(ctx, args)
}

// How far an erasure SupportEraseRecord began has gone.
func (self *Sidecar) SupportEraseRecordProgress(ctx context.Context, erasureId Id) (*SupportRecordErasure, error) {
	eraser, err := self.supportRecordEraser()
	if err != nil {
		return nil, err
	}
	return eraser.Progress(ctx, erasureId)
}

// Notes entry deleted, as the support client's Delete does: for a host that deletes through its own route, and tests.
func (self *SupportRecordEraser) NoteDeleted(entry string) error {
	if !supportEntryPattern.MatchString(entry) {
		return supportRefused(SupportRefusalNotFound)
	}
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	return supportEraseNoteDeleted(store, self.settings, entry, self.clock.Now().UnixMilli())
}

// Adds entry to store's deleted items, the oldest out past DeletedMaxCount; the caller holds the store's lock.
func supportEraseNoteDeleted(store SidecarStore, settings *SupportRecordEraseSettings, entry string, millis int64) error {
	file, err := supportEraseReadDeleted(store, settings)
	if err != nil {
		return err
	}
	file.Deleted = slices.DeleteFunc(file.Deleted, func(deleted *supportEraseDeleted) bool { return deleted.Entry == entry })
	file.Deleted = append(file.Deleted, &supportEraseDeleted{Entry: entry, Millis: millis})
	if overflow := len(file.Deleted) - max(settings.DeletedMaxCount, 1); 0 < overflow {
		file.Deleted = file.Deleted[overflow:]
	}
	file.Version = supportEraseFileVersion
	data, err := json.Marshal(file)
	if err != nil {
		return err
	}
	return supportEraseWrite(store, supportEraseDeletedFileName, data)
}

// store's deleted items, none where there is no file.
func supportEraseReadDeleted(store SidecarStore, settings *SupportRecordEraseSettings) (*supportEraseDeletedFile, error) {
	file := &supportEraseDeletedFile{Deleted: []*supportEraseDeleted{}}
	data, err := supportEraseRead(store, settings, supportEraseDeletedFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return file, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, file); err != nil || file.Version != supportEraseFileVersion {
		return nil, fmt.Errorf("support: the deleted items' file does not read: %v", err)
	}
	return file, nil
}

// name's bytes in store, within FileMaxByteCount.
func supportEraseRead(store SidecarStore, settings *SupportRecordEraseSettings, name string) ([]byte, error) {
	reader, err := store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return supportReadAll(reader, settings.FileMaxByteCount)
}

// Writes data as name in store, durably.
func supportEraseWrite(store SidecarStore, name string, data []byte) error {
	writer, err := store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// The file of erasureId's journal.
func supportEraseJournalName(erasureId Id) string {
	return supportEraseJournalPrefix + hex.EncodeToString(erasureId[:]) + ".json"
}

// Whether the person deleted entry on this device.
func (self *SupportRecordEraser) deletedHere(entry string) (bool, error) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	store, err := self.store()
	if err != nil {
		return false, err
	}
	file, err := supportEraseReadDeleted(store, self.settings)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(file.Deleted, func(deleted *supportEraseDeleted) bool { return deleted.Entry == entry }), nil
}

// Writes journal durably.
func (self *SupportRecordEraser) writeJournal(journal *supportEraseJournal) error {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	journal.Version = supportEraseFileVersion
	data, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	return supportEraseWrite(store, supportEraseJournalName(journal.ErasureId), data)
}

// Takes journal away: an erasure refused before anything was erased.
func (self *SupportRecordEraser) removeJournal(journal *supportEraseJournal) error {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	return store.Remove(supportEraseJournalName(journal.ErasureId))
}

// erasureId's journal, ErrSupportEraseUnknown for none.
func (self *SupportRecordEraser) readJournal(erasureId Id) (*supportEraseJournal, error) {
	self.storeLock.Lock()
	defer self.storeLock.Unlock()
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	data, err := supportEraseRead(store, self.settings, supportEraseJournalName(erasureId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrSupportEraseUnknown
	}
	if err != nil {
		return nil, err
	}
	journal := &supportEraseJournal{}
	if err := json.Unmarshal(data, journal); err != nil || journal.Version != supportEraseFileVersion || journal.ErasureId != erasureId {
		return nil, fmt.Errorf("support: erasure %s's journal does not read: %v", erasureId, err)
	}
	return journal, nil
}

// The item's kind-30 entries in logId as this device reads it now, by entry id, the copies of one entry once: those
// naming entry, and each sent message without one whose client_ref one of those names. Also whether one of them is
// the service's deleted event of the item, and how many kind-30 entries did not open.
func supportEraseEntriesOf(reader *RecordReader, logId Id, entry string) ([]Id, bool, int) {
	type opened struct {
		entryId Id
		body    *protocol.SupportMessageBody
	}
	bodies := []*opened{}
	seen := map[Id]bool{}
	unread := 0
	for _, read := range reader.Entries(logId) {
		if read.Kind() != RecordKindSupportMessage || seen[read.EntryId] || read.State.KeyGone() || reader.Erased(logId, read.EntryId) {
			continue
		}
		seen[read.EntryId] = true
		body := &protocol.SupportMessageBody{}
		if read.Body == nil || read.BodyInvalid || proto.Unmarshal(read.Body, body) != nil {
			unread += 1
			continue
		}
		if body.GetProduct() != SupportProductUrnetwork {
			continue
		}
		bodies = append(bodies, &opened{entryId: read.EntryId, body: body})
	}
	entryIds := []Id{}
	clientRefs := map[string]bool{}
	deletedEvent := false
	for _, item := range bodies {
		if item.body.GetEntry() != entry {
			continue
		}
		entryIds = append(entryIds, item.entryId)
		if 0 < len(item.body.GetClientRef()) {
			clientRefs[string(item.body.GetClientRef())] = true
		}
		if item.body.GetDirection() == supportDirectionReceived && item.body.GetType() == supportEventTypeNumber("deleted") {
			deletedEvent = true
		}
	}
	for _, item := range bodies {
		// a message as it left, before the service gave it the item's entry: its acknowledgment joins it
		if item.body.GetEntry() == "" && item.body.GetDirection() == supportDirectionSent && clientRefs[string(item.body.GetClientRef())] {
			entryIds = append(entryIds, item.entryId)
		}
	}
	slices.SortFunc(entryIds, Id.Cmp)
	return slices.Compact(entryIds), deletedEvent, unread
}

// Erases the person's record of a support item they deleted, in their vault: see the file header. A refusal before
// anything was erased is an error; once the eraser began, the answer says how far it went.
func (self *SupportRecordEraser) Erase(ctx context.Context, args *SupportEraseRecordArgs) (*SupportRecordErasure, error) {
	switch {
	case args == nil || !supportEntryPattern.MatchString(args.Entry):
		return nil, supportRefused(SupportRefusalNotFound)
	case !args.Confirmed || args.HarnessAncestor:
		// a person's erasure (record_erase.go's who row): refused before anything is read
		return nil, ErrRecordEraseUnconfirmed
	}
	deleted, err := self.deletedHere(args.Entry)
	if err != nil {
		return nil, err
	}
	// an item not deleted here may have been on another device, as its deleted event in the vault says: a vault that
	// does not read leaves it not deleted
	refuse := func(err error) error {
		if deleted {
			return err
		}
		return errors.Join(ErrSupportEraseNotDeleted, err)
	}
	record, err := self.record()
	if err != nil {
		return nil, refuse(err)
	}
	vaultId, err := record.SessionReader().VaultId()
	if err != nil {
		return nil, refuse(err)
	}
	// what the record holds unsent goes first, so no entry of the item waits past the erasure unnamed
	if err := record.Flush(ctx); err != nil {
		return nil, refuse(fmt.Errorf("support: the record holds entries not yet sent, so nothing was erased: %w", err))
	}
	if err := record.reader.Sync(ctx, vaultId); err != nil {
		return nil, refuse(err)
	}
	entryIds, deletedEvent, unread := supportEraseEntriesOf(record.reader, vaultId, args.Entry)
	if !deleted && !deletedEvent {
		return nil, ErrSupportEraseNotDeleted
	}
	teamRecordId, _ := recordTeamLogs(record.writer.auth())
	journal := &supportEraseJournal{
		ErasureId: NewId(), Entry: args.Entry, LogId: vaultId, EntryIds: entryIds, UnreadCount: unread, TeamKeepsRow: teamRecordId != nil,
		State: SupportEraseStateErasing, CreatedMillis: self.clock.Now().UnixMilli(),
	}
	if len(entryIds) == 0 {
		// nothing of the item is left in the vault to erase
		journal.State = SupportEraseStateDone
		if err := self.writeJournal(journal); err != nil {
			return nil, err
		}
		return self.answer(record, journal, nil), nil
	}
	if err := self.writeJournal(journal); err != nil {
		return nil, err
	}
	func() {
		supportErasesRunning.stateLock.Lock()
		defer supportErasesRunning.stateLock.Unlock()
		supportErasesRunning.ids[journal.ErasureId] = true
	}()
	defer func() {
		supportErasesRunning.stateLock.Lock()
		defer supportErasesRunning.stateLock.Unlock()
		delete(supportErasesRunning.ids, journal.ErasureId)
	}()
	eraser := record.Eraser()
	results, eraseErr := eraser.EraseAll(ctx, &RecordEraseArgs{
		LogId: vaultId, EntryIds: entryIds, Reason: RecordErasureReasonPerson, Confirmed: args.Confirmed, HarnessAncestor: args.HarnessAncestor,
	})
	if eraseErr == nil {
		journal.State = SupportEraseStateDone
		if err := self.writeJournal(journal); err != nil {
			return nil, err
		}
		return self.answer(record, journal, nil), nil
	}
	inFlight, err := supportEraseInFlight(eraser, journal)
	if err != nil {
		return nil, errors.Join(eraseErr, err)
	}
	switch {
	case 0 < len(inFlight):
		// the record's loop goes on with it from the eraser's journal
		journal.State = SupportEraseStateWaiting
	case 0 < len(results):
		// a batch erased, a later one refused: erasing the item again takes the rest
		journal.State = SupportEraseStateFailed
	default:
		// refused before anything was erased
		if err := self.removeJournal(journal); err != nil {
			return nil, errors.Join(eraseErr, err)
		}
		return nil, eraseErr
	}
	journal.Error = eraseErr.Error()
	if err := self.writeJournal(journal); err != nil {
		return nil, errors.Join(eraseErr, err)
	}
	return self.answer(record, journal, inFlight), nil
}

// How far erasureId has gone, from its journal and the eraser's: see the file header's progress row.
func (self *SupportRecordEraser) Progress(ctx context.Context, erasureId Id) (*SupportRecordErasure, error) {
	journal, err := self.readJournal(erasureId)
	if err != nil {
		return nil, err
	}
	record, err := self.record()
	if err != nil {
		return nil, err
	}
	if journal.State == SupportEraseStateDone || journal.State == SupportEraseStateFailed {
		return self.answer(record, journal, nil), nil
	}
	eraser := record.Eraser()
	inFlight, err := supportEraseInFlight(eraser, journal)
	if err != nil {
		return nil, err
	}
	running := func() bool {
		supportErasesRunning.stateLock.Lock()
		defer supportErasesRunning.stateLock.Unlock()
		return supportErasesRunning.ids[erasureId]
	}()
	if 0 < len(inFlight) || running {
		return self.answer(record, journal, inFlight), nil
	}
	// the eraser holds nothing more of it: what the vault reads now says whether it ended
	if err := record.reader.Sync(ctx, journal.LogId); err != nil {
		return nil, err
	}
	if supportEraseErasedCount(record.reader, journal) == len(journal.EntryIds) {
		journal.State, journal.Error = SupportEraseStateDone, ""
	} else {
		journal.State = SupportEraseStateFailed
		if journal.Error == "" {
			journal.Error = "the eraser stopped before every entry was erased"
		}
	}
	if err := self.writeJournal(journal); err != nil {
		return nil, err
	}
	return self.answer(record, journal, nil), nil
}

// The eraser's journals of erasures naming one of journal's entries in its log.
func supportEraseInFlight(eraser *RecordEraser, journal *supportEraseJournal) ([]*recordEraseJournal, error) {
	journals, err := eraser.readJournals()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(journals, func(recordJournal *recordEraseJournal) bool {
		return recordJournal.LogId != journal.LogId ||
			!slices.ContainsFunc(recordJournal.EntryIds, func(entryId Id) bool { return slices.Contains(journal.EntryIds, entryId) })
	}), nil
}

// How many of journal's entries read erased on this device now.
func supportEraseErasedCount(reader *RecordReader, journal *supportEraseJournal) int {
	count := 0
	for _, entryId := range journal.EntryIds {
		if reader.Erased(journal.LogId, entryId) {
			count += 1
		}
	}
	return count
}

// The answer of journal, inFlight's step and next try on a waiting or erasing one.
func (self *SupportRecordEraser) answer(record *SidecarRecord, journal *supportEraseJournal, inFlight []*recordEraseJournal) *SupportRecordErasure {
	erasure := &SupportRecordErasure{
		ErasureId: journal.ErasureId, Entry: journal.Entry, State: journal.State, EntryCount: len(journal.EntryIds),
		ErasedCount: supportEraseErasedCount(record.reader, journal), UnreadCount: journal.UnreadCount, LogId: journal.LogId,
		TeamKeepsRow: journal.TeamKeepsRow, Error: journal.Error,
	}
	for _, recordJournal := range inFlight {
		if erasure.Step == "" {
			erasure.Step = recordJournal.Step
		}
		if 0 < recordJournal.NextTryMillis && (erasure.NextTryMillis == 0 || recordJournal.NextTryMillis < erasure.NextTryMillis) {
			erasure.NextTryMillis = recordJournal.NextTryMillis
		}
	}
	if erasure.State == SupportEraseStateErasing && 0 < erasure.NextTryMillis {
		// a try failed after the run that began it, and the record's loop goes on with it then
		erasure.State = SupportEraseStateWaiting
	}
	return erasure
}
