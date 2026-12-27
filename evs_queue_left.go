//go:build !ios_extension

// The note of the changes that go from a store that left this device onto its own island (evs_queue_leave.go), as far as
// the write queue itself reads it: which changes it names, for the storage status's count. The page Worker's leg has the
// queue without what moves the changes, so this is apart from it.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"strings"
)

const (
	evsQueueLeftName    = "left"
	evsQueueLeftVersion = 1
)

// The changes of the store with GenesisSha256, the last that left the device, that go onto its island, with those of a store
// that left it before and are still on their way.
type evsQueueLeft struct {
	Version       int                 `json:"version"`
	GenesisSha256 [sha256.Size]byte   `json:"genesis_sha256"`
	Repos         []*evsQueueLeftRepo `json:"repos"`
	// the names in a store left of the repos whose changes stay, by id
	Names map[string]string `json:"names,omitempty"`
}

// One repo of them: its name in the store left, "" for none, and the repo made for it on the island, once it is
// activated and named.
type evsQueueLeftRepo struct {
	RepoId       Id     `json:"repo_id"`
	Name         string `json:"name,omitempty"`
	IslandRepoId Id     `json:"island_repo_id"`
	// its making has begun, so an island may hold it, and it is whole there
	Begun bool `json:"begun,omitempty"`
	Made  bool `json:"made,omitempty"`
	// its git pushes came over, or never will
	GitDone bool `json:"git_done,omitempty"`
	// the store its changes were made for, where that left the device before the note's own did; nil for the note's own
	GenesisSha256 *[sha256.Size]byte `json:"genesis_sha256,omitempty"`
}

// The Genesis hash of the store repo's changes were made for.
func (self *evsQueueLeft) genesisOf(repo *evsQueueLeftRepo) [sha256.Size]byte {
	if repo.GenesisSha256 != nil {
		return *repo.GenesisSha256
	}
	return self.GenesisSha256
}

// Whether record is a change of repo, a repo of the note, that goes along.
func (self *evsQueueLeft) holds(repo *evsQueueLeftRepo, record *evsQueueRecord) bool {
	return repo.RepoId == record.RepoId && evsQueueGoesAlong(record, self.genesisOf(repo))
}

// Whether record is on its way onto the island, by the note; nil notes nothing.
func (self *evsQueueLeft) carries(record *evsQueueRecord) bool {
	return self != nil && slices.ContainsFunc(self.Repos, func(repo *evsQueueLeftRepo) bool {
		return self.holds(repo, record) && !(repo.GitDone && record.Kind == EvsQueueKindGit)
	})
}

// Counts the changes on their way onto the island as left, the note, says them, which the storage status tells apart from
// those that stay. The caller holds the queue's lock.
func (self *evsQueue) countGoingWithLock(store SidecarStore, left *evsQueueLeft) error {
	going := map[Id]bool{}
	if left != nil && 0 < len(left.Repos) {
		records, err := self.waitingWithLock(store, left.carries)
		if err != nil {
			return err
		}
		for _, record := range records {
			going[record.QueueId] = true
		}
	}
	self.going = going
	self.goingCount.Store(int64(len(going)))
	return nil
}

// Counts a change that has ended, or that an import set aside (evs_imported_aside.go), as on its way no more. The caller
// holds the queue's lock.
func (self *evsQueue) goesNoMoreWithLock(queueId Id) {
	if self.going[queueId] {
		delete(self.going, queueId)
		self.goingCount.Add(-1)
	}
}

// Whether record waits for the store with genesis.
func evsQueueWaitsFor(record *evsQueueRecord, genesis [sha256.Size]byte) bool {
	return record.State == EvsQueueWaiting && record.Aside == nil && record.Source != nil && record.Source.GenesisSha256 == genesis
}

// Whether record is a change that goes onto the island: a file change of main that no newer one there passed, or a git
// push of a branch, made for the store with genesis.
func evsQueueGoesAlong(record *evsQueueRecord, genesis [sha256.Size]byte) bool {
	if !evsQueueWaitsFor(record, genesis) || record.Passed {
		return false
	}
	switch record.Kind {
	case EvsQueueKindFile:
		return bytes.Equal(evsQueueRefName(record.RefName), EvsMainRefName)
	case EvsQueueKindGit:
		return record.Git != nil && !bytes.HasPrefix(record.RefName, []byte(evsGitTagPrefix))
	}
	return false
}

// Whether two paths are one, or one is below the other.
func evsQueuePathsMeet(a string, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// The waiting changes that take says yes to, in the order made; the caller holds the queue's lock.
func (self *evsQueue) waitingWithLock(store SidecarStore, take func(record *evsQueueRecord) bool) ([]*evsQueueRecord, error) {
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	entries, err := store.List(evsQueueWaitingPrefix)
	if err != nil {
		return nil, err
	}
	records := []*evsQueueRecord{}
	for _, entry := range entries {
		record, err := self.readRecord(store, entry.Name)
		if err != nil {
			return nil, err
		}
		if take(record) {
			records = append(records, record)
		}
	}
	return records, nil
}
