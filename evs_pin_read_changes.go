// How a pin store's read records reach its files (evs_pin_store.go). A record is durable before its read is shown, and
// a reader of a large folder holds thousands: written whole each time, a mail app that downloads a mailbox of 50,000
// messages wrote every record of 16,384 again for each message, some 4 MB a message.
//
//	whole    reads/<repo_id>, every record of the repo as it was last written whole
//	changes  read-changes/<repo_id>, the records raised since, at most EvsSettings.HeadReadChangeCount, and the SHA-256
//	         of the whole file they were raised over. Over any other file they count for nothing
//	raise    rewrites the changes while they have room, else writes the whole, which their digest then no longer names,
//	         so one Commit is each raise and a kill between two files is never seen
//	drop     a drop, a lowering or an eviction writes the whole. Where that brings back the very bytes a standing
//	         change file names, that file is removed first, or it would count again

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// What a repo's two files of read records hold. Written under writeLock and stateLock both.
type evsReadFiles struct {
	// the digest of the whole file, once one stands as this store wrote or read it
	whole       [sha256.Size]byte
	wholeStands bool
	// the digest the standing change file names, and the keys it holds when that is the whole file's
	over         [sha256.Size]byte
	changesStand bool
	changedReads map[evsReadKey]bool
}

// The change file's JSON.
type evsReadChangesRecord struct {
	Over    string                 `json:"over"`
	Records []*evsReadRecordRecord `json:"records"`
}

// The stored form of a read record.
func evsReadRecordRecordOf(record *EvsReadRecord) *evsReadRecordRecord {
	stored := &evsReadRecordRecord{
		Search:        record.search,
		RefId:         record.RefId.String(),
		Path:          record.Path,
		EntryVersion:  record.EntryVersion,
		CommitVersion: record.CommitVersion,
		PinVersion:    record.PinVersion,
		UsedAtMs:      record.UsedAt.UnixMilli(),
		Floor:         record.Floor,
		PinEpoch:      record.PinEpoch,
	}
	if record.PinChain != nil {
		stored.PinChain = hex.EncodeToString(record.PinChain[:])
	}
	if accepted := record.Accepted; accepted != nil {
		stored.Accepted, stored.IgnoredThrough = true, record.IgnoredThrough
		stored.AcceptedVersion, stored.AcceptedCommit = accepted.Version, accepted.CommitVersion
		stored.AcceptedAbsent, stored.IgnoredAbove = accepted.Absent, accepted.IgnoredAbove
		if !accepted.Absent {
			stored.AcceptedPushId = accepted.PushId.String()
		}
	}
	return stored
}

// The read record a stored one is.
func (self *evsReadRecordRecord) read(repoId Id) (*EvsReadRecord, error) {
	refId, err := ParseId(self.RefId)
	if err != nil {
		return nil, fmt.Errorf("%w: an evs read record's ref", ErrSidecarStoreFailed)
	}
	read := &EvsReadRecord{
		search:        self.Search,
		RepoId:        repoId,
		RefId:         refId,
		Path:          self.Path,
		EntryVersion:  self.EntryVersion,
		CommitVersion: self.CommitVersion,
		PinVersion:    self.PinVersion,
		UsedAt:        time.UnixMilli(self.UsedAtMs),
		Floor:         self.Floor,
		PinEpoch:      self.PinEpoch,
	}
	if self.Accepted {
		accepted := &EvsReadAccepted{
			Version:       self.AcceptedVersion,
			CommitVersion: self.AcceptedCommit,
			Absent:        self.AcceptedAbsent,
			IgnoredAbove:  self.IgnoredAbove,
		}
		if !accepted.Absent {
			if accepted.PushId, err = ParseId(self.AcceptedPushId); err != nil {
				return nil, fmt.Errorf("%w: an evs read record's accepted push", ErrSidecarStoreFailed)
			}
		}
		read.Accepted, read.IgnoredThrough = accepted, self.IgnoredThrough
	}
	if self.PinChain != "" {
		chainBytes, err := hex.DecodeString(self.PinChain)
		if err != nil || len(chainBytes) != sha256.Size {
			return nil, fmt.Errorf("%w: an evs read record's chain", ErrSidecarStoreFailed)
		}
		chain := [sha256.Size]byte(chainBytes)
		read.PinChain = &chain
	}
	return read, nil
}

// Records in the order the files keep them.
func evsReadRecordRecordsOf(reads map[evsReadKey]*EvsReadRecord) []*evsReadRecordRecord {
	stored := make([]*evsReadRecordRecord, 0, len(reads))
	for _, record := range reads {
		stored = append(stored, evsReadRecordRecordOf(record))
	}
	slices.SortFunc(stored, func(a *evsReadRecordRecord, b *evsReadRecordRecord) int {
		if c := strings.Compare(a.RefId, b.RefId); c != 0 {
			return c
		}
		return strings.Compare(a.Path, b.Path)
	})
	return stored
}

// Lays each repo's change file over its whole one, as load read that into repo's state.
func (self *EvsPinStore) loadReadChanges(repo func(repoId Id) *evsRepoState) error {
	entries, err := self.store.List(evsReadChangeDirectory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		repoId, err := ParseId(strings.TrimPrefix(entry.Name, evsReadChangeDirectory))
		if err != nil {
			continue
		}
		data, err := self.readFile(entry.Name)
		if err != nil {
			return err
		}
		changes := &evsReadChangesRecord{}
		if err := json.Unmarshal(data, changes); err != nil {
			return fmt.Errorf("%w: evs read changes do not parse", ErrSidecarStoreFailed)
		}
		over, err := hex.DecodeString(changes.Over)
		if err != nil || len(over) != sha256.Size {
			return fmt.Errorf("%w: evs read changes over no file", ErrSidecarStoreFailed)
		}
		state := repo(repoId)
		files := &state.readFiles
		files.over, files.changesStand, files.changedReads = [sha256.Size]byte(over), true, map[evsReadKey]bool{}
		if !files.wholeStands || files.over != files.whole {
			continue
		}
		for _, record := range changes.Records {
			read, err := record.read(repoId)
			if err != nil {
				return err
			}
			key := evsReadKey{refId: read.RefId, path: read.Path}
			state.reads[key] = read
			files.changedReads[key] = true
		}
	}
	return nil
}

// Writes one repo's read records whole, under writeLock.
func (self *EvsPinStore) writeReadsWithWriteLock(repoId Id, reads map[evsReadKey]*EvsReadRecord) error {
	data, err := json.Marshal(evsReadRecordRecordsOf(reads))
	if err != nil {
		return err
	}
	whole := sha256.Sum256(data)
	files := func() evsReadFiles {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.repoWithLock(repoId).readFiles
	}()
	setFiles := func(files evsReadFiles) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.repoWithLock(repoId).readFiles = files
	}
	if files.changesStand && files.over == whole {
		if err := self.store.Remove(evsReadChangeDirectory + repoId.String()); err != nil {
			return err
		}
		files.changesStand = false
	}
	// which file a failed write leaves is unknown, so until one succeeds no change is laid over it
	files.wholeStands, files.changedReads = false, nil
	setFiles(files)
	if err := self.writeFile(evsReadDirectory+repoId.String(), data); err != nil {
		return err
	}
	files.whole, files.wholeStands = whole, true
	setFiles(files)
	return nil
}

// Makes one repo's raised records durable and then its state's, under writeLock: in the change file while it has room
// for them, else with all the repo's.
func (self *EvsPinStore) raiseReadsWithWriteLock(repoId Id, raised map[evsReadKey]*EvsReadRecord) error {
	reads, changes, over := func() (map[evsReadKey]*EvsReadRecord, map[evsReadKey]*EvsReadRecord, [sha256.Size]byte) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		state := self.repoWithLock(repoId)
		files := state.readFiles
		if files.wholeStands && len(raised) <= self.settings.HeadReadChangeCount {
			changes := map[evsReadKey]*EvsReadRecord{}
			for key := range files.changedReads {
				changes[key] = state.reads[key]
			}
			for key, record := range raised {
				changes[key] = record
			}
			if len(changes) <= self.settings.HeadReadChangeCount {
				return nil, changes, files.whole
			}
		}
		reads := make(map[evsReadKey]*EvsReadRecord, len(state.reads)+len(raised))
		for key, record := range state.reads {
			reads[key] = record
		}
		for key, record := range raised {
			reads[key] = record
		}
		return reads, nil, files.whole
	}()
	if reads != nil {
		if err := self.writeReadsWithWriteLock(repoId, reads); err != nil {
			return err
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.repoWithLock(repoId).reads = reads
		return nil
	}
	data, err := json.Marshal(&evsReadChangesRecord{Over: hex.EncodeToString(over[:]), Records: evsReadRecordRecordsOf(changes)})
	if err != nil {
		return err
	}
	// a failed write may leave the new file as well as the old, so what stands is noted before it
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		files := &self.repoWithLock(repoId).readFiles
		files.over, files.changesStand = over, true
	}()
	if err := self.writeFile(evsReadChangeDirectory+repoId.String(), data); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	state := self.repoWithLock(repoId)
	if state.readFiles.changedReads == nil {
		state.readFiles.changedReads = map[evsReadKey]bool{}
	}
	for key, record := range raised {
		state.reads[key] = record
		state.readFiles.changedReads[key] = true
	}
	return nil
}

// Evicts the network's least recently used read records past HeadReadRecordCount, with room for the next reads' too,
// each repo's that loses one written whole. Under writeLock.
func (self *EvsPinStore) evictReadsWithWriteLock() error {
	type located struct {
		repoId Id
		key    evsReadKey
		usedAt time.Time
	}
	changed := map[Id]map[evsReadKey]*EvsReadRecord{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		count := 0
		for _, state := range self.repoIdRepos {
			count += len(state.reads)
		}
		excess := count - self.settings.HeadReadRecordCount
		if excess <= 0 {
			return
		}
		all := make([]located, 0, count)
		for repoId, state := range self.repoIdRepos {
			for key, record := range state.reads {
				all = append(all, located{repoId: repoId, key: key, usedAt: record.UsedAt})
			}
		}
		slices.SortFunc(all, func(a located, b located) int { return a.usedAt.Compare(b.usedAt) })
		evictCount := excess + max(0, min(self.settings.HeadReadEvictCount, self.settings.HeadReadRecordCount/16))
		for _, evicted := range all[:min(evictCount, len(all))] {
			reads, ok := changed[evicted.repoId]
			if !ok {
				held := self.repoWithLock(evicted.repoId).reads
				reads = make(map[evsReadKey]*EvsReadRecord, len(held))
				for key, record := range held {
					reads[key] = record
				}
				changed[evicted.repoId] = reads
			}
			delete(reads, evicted.key)
		}
	}()
	for repoId, reads := range changed {
		if err := self.writeReadsWithWriteLock(repoId, reads); err != nil {
			return err
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.repoWithLock(repoId).reads = reads
		}()
	}
	return nil
}
