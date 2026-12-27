//go:build !ios_extension && !sidecar_http

// The person's memory in the history rewrite (DESIGN-COMPUTE §37.9's places and versions rows, §31.12; INTEGRATION.md
// SCRUB-4). The memory is one file of the vault, which every later prompt may open with, so a value left in one of its
// notes, or in a version of it that a new one replaced, is still in the person's history.
//
//	mask     where the version that stands holds a value it is written again as an edit of a note is, each note through
//	         today's list, on the condition that no other device wrote meanwhile
//	erase    then the key of every version that held a value goes. Versions of one chain share a key, so where the one
//	         that stands is of such a chain a CLOSURE seals it again first, and a clean version of the chain goes too
//	places   each note a value stood in counts as one, as an entry of the record does. The list keeps which they were
//	         before a note is written again, so a daemon that restarts before it has said the count says no less
//	leaves   a memory that cannot be masked, or a version with no key of its own, keeps the redaction open and is
//	         counted. A version that does not read now is tried again at the next pass
//
// Nothing here logs anything of a value. The rewrite's own device calls it, one pass at a time (scrub_share.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

// The history of the memory cannot be read down to its first version now.
var errScrubMemoryUnread = errors.New("redaction: the memory's older versions do not read now")

// The vault as the memory's rewrite works on it: the file's reads and writes, and the end of a version's key.
type scrubMemoryVault interface {
	MemberHarnessConfigVault
	Closure(ctx context.Context, args *EvsClosureArgs) (*EvsWritePathsResult, error)
	Erase(ctx context.Context, args *EvsEraseArgs) (*EvsEraseResult, error)
}

var _ scrubMemoryVault = (*EvsRepo)(nil)

// The member's memory file, as this device may write it now.
type scrubMemoryFile struct {
	vaultId Id
	vault   scrubMemoryVault
	// writes the version that stands again through today's list
	mask func(ctx context.Context) error
	// the most bytes a version is read to
	maxByteCount int
}

// The rewrite of one member's memory. What it keeps is what its passes need not read again.
type scrubMemory struct {
	// the file, nil where the member has no vault to keep one in
	open func() (*scrubMemoryFile, error)

	vaultId Id
	// what the passes so far looked for
	values map[string]bool
	// every version up to this one holds none of it, or is gone
	settled uint64
	// by value, the notes every pass so far found it in, those of an earlier process among them
	// (RedactionList.memoryNotes): the pass that rewrites one is often not the pass that says in how many places the
	// value was (scrubShare.sweep), and nothing in the vault marks a note as an entry's replacement marks the entry
	places map[string]map[Id]bool
}

// One version that holds a value, or the one that stands.
type scrubMemoryVersion struct {
	version uint64
	slotIds []Id
	data    []byte
	// by value, the notes it stands in
	held map[string][]Id
}

// What the passes over the memory came to, by value: the notes the value was in, at this pass or an earlier one, and
// those it is in still.
type scrubMemoryRewritten struct {
	places map[string]map[Id]bool
	left   map[string]map[Id]bool
}

// The memory of owner's member.
func newScrubMemory(owner *Sidecar) *scrubMemory {
	return &scrubMemory{open: func() (*scrubMemoryFile, error) {
		storage, err := owner.memoryStore()
		if errors.Is(err, ErrHarnessConfigNoVault) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		client := owner.EvsClient()
		if client == nil {
			return nil, ErrHarnessConfigUnavailable
		}
		return &scrubMemoryFile{
			vaultId: storage.place.vaultId, vault: client.Repo(storage.place.vaultId), maxByteCount: storage.store.settings.ConfigMaxByteCount,
			mask: func(ctx context.Context) error {
				_, err := storage.update(ctx, func(*HarnessMemory) error { return nil })
				return err
			},
		}, nil
	}}
}

// How many of the member's notes hold value, in the version that stands or in an older one that still reads (§37.12's
// count row). Nothing is written.
func (self *scrubMemory) count(ctx context.Context, value []byte, settings *ScrubSettings) (int, error) {
	file, err := self.open()
	if err != nil || file == nil {
		return 0, err
	}
	list, err := NewRedactionList(&RedactionListArgs{Settings: settings})
	if err != nil {
		return 0, err
	}
	decided, err := list.Redact(value)
	if err != nil {
		return 0, err
	}
	values := map[string]*RedactionEntry{}
	for _, id := range decided.EntryIds {
		values[id] = &RedactionEntry{Id: id}
	}
	_, held, err := self.look(ctx, file, list, values)
	if err != nil {
		return 0, err
	}
	notes := map[Id]bool{}
	for _, version := range held {
		for _, noteIds := range version.held {
			for _, noteId := range noteIds {
				notes[noteId] = true
			}
		}
	}
	return len(notes), nil
}

// Takes each of values out of the memory and of its older versions. drawId makes the erasure's id.
func (self *scrubMemory) rewrite(ctx context.Context, list *RedactionList, values map[string]*RedactionEntry, drawId func() (Id, error)) (*scrubMemoryRewritten, error) {
	file, err := self.open()
	if self.places == nil || file != nil && self.vaultId != file.vaultId {
		self.places = map[string]map[Id]bool{}
		if file != nil {
			self.places = list.memoryNotes(file.vaultId)
		}
	}
	result := &scrubMemoryRewritten{places: self.places, left: map[string]map[Id]bool{}}
	if err != nil || file == nil {
		return result, err
	}
	if self.vaultId != file.vaultId || slices.ContainsFunc(slices.Collect(maps.Keys(values)), func(id string) bool { return !self.values[id] }) {
		self.vaultId, self.settled, self.values = file.vaultId, 0, map[string]bool{}
		for id := range values {
			self.values[id] = true
		}
	}
	standing, held, err := self.look(ctx, file, list, values)
	if err != nil || standing == nil {
		return result, err
	}
	met := func(held []*scrubMemoryVersion) {
		result.take(result.places, held...)
		if len(held) != 0 {
			// the count alone suffers where they are not kept, and only past a restart: the value goes all the same
			_ = list.keepMemoryNotes(file.vaultId, result.places)
		}
	}
	met(held)
	if slices.ContainsFunc(held, func(version *scrubMemoryVersion) bool { return version.version == standing.version }) {
		err := file.mask(ctx)
		if errors.Is(err, errHarnessMemoryInvalid) || errors.Is(err, ErrHarnessConfigUnreadable) || errors.Is(err, ErrHarnessConfigTooLarge) {
			result.take(result.left, held...)
			return result, nil
		}
		if err != nil {
			return result, err
		}
		if standing, held, err = self.look(ctx, file, list, values); err != nil || standing == nil {
			return result, err
		}
		met(held)
		if at := slices.IndexFunc(held, func(version *scrubMemoryVersion) bool { return version.version == standing.version }); 0 <= at {
			// what holds it is no text of a note, which nothing here writes over
			result.take(result.left, held[at])
			return result, nil
		}
	}
	if len(held) == 0 {
		self.settled = standing.version
		return result, nil
	}
	slotIds := []Id{}
	for _, version := range held {
		if len(version.slotIds) == 0 {
			result.take(result.left, version)
			return result, nil
		}
		for _, slotId := range version.slotIds {
			if !slices.Contains(slotIds, slotId) {
				slotIds = append(slotIds, slotId)
			}
		}
	}
	erasureId, err := drawId()
	if err != nil {
		return result, err
	}
	keys := func(slotIds []Id) []*EvsErasedKey {
		erased := []*EvsErasedKey{}
		for _, slotId := range slotIds {
			erased = append(erased, &EvsErasedKey{SlotId: slotId, KeyIndex: evsChainSlotKeyIndex})
		}
		return erased
	}
	last := standing.version
	if slices.ContainsFunc(standing.slotIds, func(slotId Id) bool { return slices.Contains(slotIds, slotId) }) {
		closed, err := file.vault.Closure(ctx, &EvsClosureArgs{
			ErasureId: erasureId, Erased: keys(standing.slotIds),
			Writes: []*EvsPathWrite{{Path: harnessMemoryPath, Content: bytes.NewReader(standing.data), IfBaseVersion: &standing.version}},
		})
		if err != nil {
			// another device's write may have landed first: the next pass reads what stands then
			return result, fmt.Errorf("redaction: seal the memory again: %w", err)
		}
		if closed == nil || len(closed.PathVersions) != 1 || closed.PathVersions[0] <= last {
			return result, errScrubReadBack
		}
		last = closed.PathVersions[0]
		for _, slotId := range standing.slotIds {
			if !slices.Contains(slotIds, slotId) {
				slotIds = append(slotIds, slotId)
			}
		}
	}
	batches := slices.Collect(slices.Chunk(slotIds, list.Settings().RewriteBatchCount))
	for i, batch := range batches {
		if _, err := file.vault.Erase(ctx, &EvsEraseArgs{
			ErasureId: erasureId, Keys: keys(batch), Complete: i == len(batches)-1, Note: []byte(harnessMemoryPath),
		}); err != nil {
			return result, fmt.Errorf("redaction: erase the memory's older versions: %w", err)
		}
	}
	self.settled = last
	return result, nil
}

// The notes of the memory in vaultId this device's rewrite met each value in, as the list kept them (keepMemoryNotes).
func (self *RedactionList) memoryNotes(vaultId Id) map[string]map[Id]bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	notes := map[string]map[Id]bool{}
	if self.loadWithLock() != nil || self.file.MemoryVaultId == nil || *self.file.MemoryVaultId != vaultId {
		return notes
	}
	for id, noteIds := range self.file.MemoryNotes {
		notes[id] = map[Id]bool{}
		for _, noteId := range noteIds {
			notes[id][noteId] = true
		}
	}
	return notes
}

// Keeps with the list which notes of the memory in vaultId each value was met in, for the count this device has still
// to say. Those of a value whose redaction is done were said.
func (self *RedactionList) keepMemoryNotes(vaultId Id, places map[string]map[Id]bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	kept := map[string][]Id{}
	for id, noteIds := range places {
		if progress := self.progress[id]; len(noteIds) != 0 && self.entries[id] != nil && (progress == nil || !progress.Done) {
			kept[id] = slices.SortedFunc(maps.Keys(noteIds), Id.Cmp)
		}
	}
	beforeVaultId, before := self.file.MemoryVaultId, self.file.MemoryNotes
	if beforeVaultId != nil && *beforeVaultId == vaultId && maps.EqualFunc(before, kept, slices.Equal[[]Id]) {
		return nil
	}
	self.file.MemoryVaultId, self.file.MemoryNotes = &vaultId, kept
	self.dirty = true
	if err := self.flushWithLock(); err != nil {
		// a list past its cap still takes the person's decisions
		self.file.MemoryVaultId, self.file.MemoryNotes = beforeVaultId, before
		return err
	}
	return nil
}

// Adds each value's notes in versions to of.
func (self *scrubMemoryRewritten) take(of map[string]map[Id]bool, versions ...*scrubMemoryVersion) {
	for _, version := range versions {
		for id, noteIds := range version.held {
			if of[id] == nil {
				of[id] = map[Id]bool{}
			}
			for _, noteId := range noteIds {
				of[id][noteId] = true
			}
		}
	}
}

// Reads every version past the settled one, newest first: the one that stands, nil where nothing is new or the file is
// not there, and each that holds one of values.
func (self *scrubMemory) look(ctx context.Context, file *scrubMemoryFile, list *RedactionList, values map[string]*RedactionEntry) (*scrubMemoryVersion, []*scrubMemoryVersion, error) {
	var standing *scrubMemoryVersion
	held := []*scrubMemoryVersion{}
	// the newest alone first, which nearly every pass knows already
	number, versionCount := uint64(0), 1
	for {
		history, err := file.vault.History(ctx, &EvsReadArgs{Path: harnessMemoryPath, Version: number, VersionCount: versionCount, Fresh: number == 0})
		if errors.Is(err, ErrEvsPathAbsent) {
			return standing, held, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if len(history.Versions) == 0 {
			return standing, held, nil
		}
		for _, version := range history.Versions {
			if version.Version <= self.settled {
				return standing, held, nil
			}
			read, err := self.read(ctx, file, list, values, version)
			if err != nil {
				return nil, nil, err
			}
			if standing == nil {
				standing = read
			}
			if 0 < len(read.held) {
				held = append(held, read)
			}
		}
		if history.BelowUnknown {
			return nil, nil, errScrubMemoryUnread
		}
		oldest := history.Versions[len(history.Versions)-1]
		if oldest.Version <= 1 {
			return standing, held, nil
		}
		number, versionCount = oldest.Version-1, 0
	}
}

// Reads one version for values. One that is removed, or whose content is gone, holds nothing.
func (self *scrubMemory) read(ctx context.Context, file *scrubMemoryFile, list *RedactionList, values map[string]*RedactionEntry, version *EvsHistoryVersion) (*scrubMemoryVersion, error) {
	read := &scrubMemoryVersion{version: version.Version, slotIds: version.SlotIds, held: map[string][]Id{}}
	if version.Removed || version.State == "collected" || version.State == EvsVersionStateDropped {
		return read, nil
	}
	buffer := &harnessConfigBuffer{maxByteCount: file.maxByteCount}
	_, err := file.vault.ReadHead(ctx, &EvsReadArgs{Path: harnessMemoryPath, Version: version.Version}, buffer)
	if errors.Is(err, ErrEvsErased) || errors.Is(err, ErrEvsCollected) || errors.Is(err, ErrEvsDropped) || errors.Is(err, ErrEvsContentLost) {
		return read, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: version %d: %w", errScrubMemoryUnread, version.Version, err)
	}
	read.data = buffer.data
	hits, err := scrubMemoryHits(list, buffer.data)
	if err != nil {
		return nil, err
	}
	var memory struct {
		Memory struct {
			Entries []json.RawMessage `json:"entries"`
		} `json:"memory"`
	}
	noted := map[string][]Id{}
	if json.Unmarshal(buffer.data, &memory) == nil {
		for _, raw := range memory.Memory.Entries {
			var note struct {
				Id Id `json:"id"`
			}
			found, err := scrubMemoryHits(list, raw)
			if err != nil {
				return nil, err
			}
			if json.Unmarshal(raw, &note) != nil {
				continue
			}
			for id := range found {
				noted[id] = append(noted[id], note.Id)
			}
		}
	}
	for id := range hits {
		if values[id] == nil {
			continue
		}
		read.held[id] = noted[id]
		if len(noted[id]) == 0 {
			// in no note: the file is the place
			read.held[id] = []Id{file.vaultId}
		}
	}
	return read, nil
}

// How often each value of the list stands in data, by the value's id: in its JSON's strings, or in the bytes of one that
// does not parse.
func scrubMemoryHits(list *RedactionList, data []byte) (map[string]int, error) {
	hits := map[string]int{}
	history := scrubHistory{RedactionList: list, hits: hits}
	_, _, err := history.projectHistoryJson(data)
	if errors.Is(err, errScrubHistoryUnreadable) {
		clear(hits)
		_, _, err = history.projectHistory(data)
	}
	return hits, err
}
