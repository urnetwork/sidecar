//go:build !ios_extension

// What peers say they hold (§6.4's reconcile row; §11.12's holders row): the newest ref head each admitted peer named in
// a HeadCheck exchange, kept so an erasure's list can drop a device that synced past it though it signs nothing there
// (evs_erase_holders.go). It is the peer's own word about itself, taken over its verified Hello, and says only that the
// peer read that head: nothing else rests on it, and this device's pins move by their own reads alone.
//
//	kept     per (peer, repo, ref), the newest exchange's version and time, for repos the peer reads in this device's
//	         newest verified state, at most EvsSettings.PeerRefNoteCount, the oldest out first
//	stored   peer-refs/<repo_id> in the evs component's sealed directory, rewritten whole when a version moves or
//	         PeerRefNoteInterval after its last write. A file that does not read back holds nothing, which only lists a
//	         device longer
//
// On every leg but ios_extension. Safe for concurrent use.

package sidecar

import (
	"encoding/json"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The store's directory of notes.
const evsPeerRefDirectory = "peer-refs/"

// Whose head of which ref.
type evsPeerRefKey struct {
	peerId Id
	repoId Id
	refId  Id
}

// The notes of one network's peers.
type evsPeerRefs struct {
	// Nil keeps them in memory alone.
	store    SidecarStore
	settings *EvsSettings
	log      Logger

	// serializes loading and every file write, outside stateLock
	writeLock sync.Mutex
	loaded    bool
	// when each repo's file was last written
	repoIdWrittenAt map[Id]time.Time

	stateLock sync.Mutex
	notes     map[evsPeerRefKey]evsSyncMark
}

// One note as its file holds it.
type evsPeerRefRecord struct {
	PeerId  string `json:"peer_id"`
	RefId   string `json:"ref_id"`
	Version uint64 `json:"version"`
	AtMs    int64  `json:"at_ms"`
}

// The client's notes, made on first use.
func (self *EvsClient) peerRefNotes() *evsPeerRefs {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if notes, ok := self.peerRefs.(*evsPeerRefs); ok {
		return notes
	}
	notes := &evsPeerRefs{
		store: self.args.Store, settings: self.settings, log: self.log,
		repoIdWrittenAt: map[Id]time.Time{}, notes: map[evsPeerRefKey]evsSyncMark{},
	}
	self.peerRefs = notes
	return notes
}

// Keeps the ref heads an admitted peer named in an exchange, those of repos it reads (headCheckPeerRefNoter). It writes
// to the store, so the caller is never a dispatcher's handler.
func (self *EvsClient) NotePeerRefs(peerSidecarId Id, refs []*protocol.RefHead) {
	if len(refs) == 0 || self.args.Config == nil {
		return
	}
	state := self.args.Config()
	if state == nil {
		return
	}
	now := self.clock.Now()
	repoIdReads := map[Id]bool{}
	noted := map[evsPeerRefKey]evsSyncMark{}
	for _, ref := range refs {
		repoId, repoErr := IdFromBytes(ref.GetRepoId())
		refId, refErr := IdFromBytes(ref.GetRefId())
		if repoErr != nil || refErr != nil || ref.GetVersion() == 0 {
			continue
		}
		reads, ok := repoIdReads[repoId]
		if !ok {
			reads = slices.Contains(state.RepoReadersAt(repoId, now), peerSidecarId)
			repoIdReads[repoId] = reads
		}
		if reads {
			noted[evsPeerRefKey{peerId: peerSidecarId, repoId: repoId, refId: refId}] = evsSyncMark{version: ref.GetVersion(), at: now}
		}
	}
	self.peerRefNotes().note(noted, now)
}

// Takes noted in, and writes the repos whose notes moved or were last written PeerRefNoteInterval ago.
func (self *evsPeerRefs) note(noted map[evsPeerRefKey]evsSyncMark, now time.Time) {
	if len(noted) == 0 {
		return
	}
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	self.loadWithLock()
	moved := map[Id]bool{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for key, mark := range noted {
			if held, ok := self.notes[key]; !ok || held.version != mark.version ||
				self.settings.PeerRefNoteInterval <= now.Sub(self.repoIdWrittenAt[key.repoId]) {
				moved[key.repoId] = true
			}
			self.notes[key] = mark
		}
		for max(1, self.settings.PeerRefNoteCount) < len(self.notes) {
			oldest, found := evsPeerRefKey{}, false
			for key, mark := range self.notes {
				if !found || mark.at.Before(self.notes[oldest].at) {
					oldest, found = key, true
				}
			}
			delete(self.notes, oldest)
			moved[oldest.repoId] = true
		}
	}()
	for repoId := range moved {
		if err := self.write(repoId); err != nil {
			self.log.Warningf("[evs]a peer's heads were not kept: %s", err)
			continue
		}
		self.repoIdWrittenAt[repoId] = now
	}
}

// Each peer's newest named head of refId.
func (self *evsPeerRefs) of(repoId Id, refId Id) map[Id]evsSyncMark {
	func() {
		self.writeLock.Lock()
		defer self.writeLock.Unlock()
		self.loadWithLock()
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	peers := map[Id]evsSyncMark{}
	for key, mark := range self.notes {
		if key.repoId == repoId && key.refId == refId {
			peers[key.peerId] = mark
		}
	}
	return peers
}

// Reads the stored notes once, under writeLock.
func (self *evsPeerRefs) loadWithLock() {
	if self.loaded || self.store == nil {
		return
	}
	self.loaded = true
	entries, err := self.store.List(evsPeerRefDirectory)
	if err != nil {
		self.log.Warningf("[evs]peers' kept heads were not read: %s", err)
		return
	}
	for _, entry := range entries {
		repoId, err := ParseId(strings.TrimPrefix(entry.Name, evsPeerRefDirectory))
		if err != nil {
			continue
		}
		records, err := self.read(entry.Name)
		if err != nil {
			self.log.Warningf("[evs]a repo's kept peer heads were not read: %s", err)
			continue
		}
		self.stateLock.Lock()
		for _, record := range records {
			peerId, peerErr := ParseId(record.PeerId)
			refId, refErr := ParseId(record.RefId)
			if peerErr == nil && refErr == nil {
				self.notes[evsPeerRefKey{peerId: peerId, repoId: repoId, refId: refId}] = evsSyncMark{version: record.Version, at: time.UnixMilli(record.AtMs)}
			}
		}
		self.stateLock.Unlock()
	}
}

// One repo's file.
func (self *evsPeerRefs) read(name string) ([]*evsPeerRefRecord, error) {
	reader, err := self.store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	records := []*evsPeerRefRecord{}
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, err
	}
	return records, nil
}

// Replaces one repo's file with its notes, or removes it when none are left.
func (self *evsPeerRefs) write(repoId Id) error {
	if self.store == nil {
		return nil
	}
	records := []*evsPeerRefRecord{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for key, mark := range self.notes {
			if key.repoId == repoId {
				records = append(records, &evsPeerRefRecord{PeerId: key.peerId.String(), RefId: key.refId.String(), Version: mark.version, AtMs: mark.at.UnixMilli()})
			}
		}
	}()
	name := evsPeerRefDirectory + repoId.String()
	if len(records) == 0 {
		return self.store.Remove(name)
	}
	slices.SortFunc(records, func(a *evsPeerRefRecord, b *evsPeerRefRecord) int {
		return strings.Compare(a.PeerId+a.RefId, b.PeerId+b.RefId)
	})
	data, err := json.Marshal(records)
	if err != nil {
		return err
	}
	writer, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}
