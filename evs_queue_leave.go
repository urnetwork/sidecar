//go:build !sidecar_http && !ios_extension

// The write queue of a device the network's store left (storage_leave.go; §11.13.1's move row): the changes it holds
// waiting for that store become the first content of the island it goes on with.
//
//	note     as the device goes over, once its clients for the store left are closed: each general repo the queue
//	         writes files of, its name, and the id its repo on the island will have (queue/left), so a stop anywhere
//	         goes on from there
//	new id   the island's repo is another repo, with a group, keys and a history of its own, while the store left
//	         still holds the old one: one id for both would have this device's pins and keys of the one refuse the
//	         other. It takes the name, so should the two devices' storage come together they meet as two repos of one
//	         name, which the person merges or keeps both of
//	apply    each change in the order made, as a write of its own held to no version, for the island has none; a
//	         removal of what the island never held is done. The change then ends committed. A stop between the two
//	         writes the same bytes once more, a version and nothing else
//	stays    everything else the queue holds for the store left: a git push, whose commits are in its folder, a deposit
//	         and a record entry, whose repos the island does not have. They wait, and are delivered should that store be
//	         the network's again and take this device back
//	rest     a file of such a repo that the device only read stays with the store left

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	evsQueueLeftName    = "left"
	evsQueueLeftVersion = 1
)

// The changes of the store with GenesisSha256 that go onto the island of the device it left.
type evsQueueLeft struct {
	Version       int                 `json:"version"`
	GenesisSha256 [sha256.Size]byte   `json:"genesis_sha256"`
	Repos         []*evsQueueLeftRepo `json:"repos"`
}

// One repo of them: its name in the store left, "" for none, and the repo made for it on the island, once it is
// activated and named.
type evsQueueLeftRepo struct {
	RepoId       Id     `json:"repo_id"`
	Name         string `json:"name,omitempty"`
	IslandRepoId Id     `json:"island_repo_id"`
	Made         bool   `json:"made,omitempty"`
}

// Whether record is a change that goes onto the island: a file change of main, made for the store with genesis.
func evsQueueGoesAlong(record *evsQueueRecord, genesis [sha256.Size]byte) bool {
	return record.Kind == EvsQueueKindFile && record.State == EvsQueueWaiting && record.Source != nil &&
		record.Source.GenesisSha256 == genesis && bytes.Equal(evsQueueRefName(record.RefName), EvsMainRefName)
}

// The waiting changes for the store with genesis that go onto the island, in the order made; the caller holds the
// queue's lock.
func (self *evsQueue) leftRecordsWithLock(store SidecarStore, genesis [sha256.Size]byte) ([]*evsQueueRecord, error) {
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
		if evsQueueGoesAlong(record, genesis) {
			records = append(records, record)
		}
	}
	return records, nil
}

// Notes the repos whose changes go along as this device leaves the store with genesis (the file header's note row).
// named answers a repo's name there, and false for a repo that is no general one.
func (self *evsQueue) noteLeft(genesis [sha256.Size]byte, named func(repoId Id) (string, bool)) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	records, err := self.leftRecordsWithLock(store, genesis)
	if err != nil {
		return err
	}
	left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
	if err != nil {
		return err
	}
	if left == nil || left.GenesisSha256 != genesis {
		left = &evsQueueLeft{Version: evsQueueLeftVersion, GenesisSha256: genesis}
	}
	noted := len(left.Repos)
	for _, record := range records {
		if slices.ContainsFunc(left.Repos, func(repo *evsQueueLeftRepo) bool { return repo.RepoId == record.RepoId }) {
			continue
		}
		if name, general := named(record.RepoId); general {
			left.Repos = append(left.Repos, &evsQueueLeftRepo{RepoId: record.RepoId, Name: name, IslandRepoId: NewEvsRepoId()})
		}
	}
	if len(left.Repos) == noted {
		return nil
	}
	return evsCacheWriteJson(store, evsQueueLeftName, left)
}

// Applies the changes noted to the island in use, the store with genesis, and answers whether none is left to apply.
// place makes a repo there, or finishes one a stop cut short.
func (self *evsQueue) takeLeft(ctx context.Context, genesis [sha256.Size]byte, place func(ctx context.Context, repo *evsQueueLeftRepo) error) (bool, error) {
	self.deliverLock.Lock()
	defer self.deliverLock.Unlock()
	store, err := self.store()
	if err != nil {
		return false, err
	}
	left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
	if err != nil || left == nil {
		return err == nil, err
	}
	if left.Version != evsQueueLeftVersion {
		return false, ErrEvsQueueInvalid
	}
	if left.GenesisSha256 == genesis {
		// this device is at that store again, where its changes are delivered as they are
		return true, store.Remove(evsQueueLeftName)
	}
	for _, repo := range slices.Clone(left.Repos) {
		if !repo.Made {
			if err := place(ctx, repo); err != nil {
				return false, err
			}
			repo.Made = true
			if err := evsCacheWriteJson(store, evsQueueLeftName, left); err != nil {
				return false, err
			}
		}
		for {
			record, err := self.oldestLeft(store, left.GenesisSha256, repo.RepoId)
			if err != nil {
				return false, err
			}
			if record == nil {
				break
			}
			if err := self.applyLeft(ctx, self.client.Repo(repo.IslandRepoId), record); err != nil {
				return false, err
			}
		}
		left.Repos = slices.DeleteFunc(left.Repos, func(each *evsQueueLeftRepo) bool { return each == repo })
		if err := evsCacheWriteJson(store, evsQueueLeftName, left); err != nil {
			return false, err
		}
	}
	return true, store.Remove(evsQueueLeftName)
}

// The oldest change of repoId that goes along, nil for none; an error while its caller still waits for its answer.
func (self *evsQueue) oldestLeft(store SidecarStore, genesis [sha256.Size]byte, repoId Id) (*evsQueueRecord, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	records, err := self.leftRecordsWithLock(store, genesis)
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if record.RepoId != repoId {
			continue
		}
		if record.Filling || self.foreground[record.QueueId] {
			return nil, errEvsQueueFilling
		}
		return record, nil
	}
	return nil, nil
}

// Writes one change to repo, the island's, and ends it (the file header's apply row).
func (self *evsQueue) applyLeft(ctx context.Context, repo *EvsRepo, record *evsQueueRecord) error {
	if err := self.killed("left.apply"); err != nil {
		return err
	}
	budget := self.client.newBlobBudget()
	writes, removals := []*EvsPathWrite{}, []*EvsPathWrite{}
	defer func() {
		for _, write := range writes {
			if blob, ok := write.Content.(*Blob); ok {
				blob.Close()
			}
		}
	}()
	for _, write := range record.Writes {
		if write.Remove {
			removals = append(removals, &EvsPathWrite{Path: write.Path, Remove: true})
			continue
		}
		if write.Content == nil {
			record.State, record.Code = EvsQueueRefused, EvsQueueCodeContent
			return self.end(record)
		}
		blob, err := self.contentBlob(record.RepoId, record.QueueId, write.Content, budget)
		if errors.Is(err, ErrEvsQueueContent) {
			record.State, record.Code = EvsQueueRefused, EvsQueueCodeContent
			return self.end(record)
		}
		if err != nil {
			return err
		}
		writes = append(writes, &EvsPathWrite{Path: write.Path, Mode: write.Mode, ForceCheckpoint: write.ForceCheckpoint,
			Options: &EvsWriteOptions{Versioning: write.Versioning}, Content: blob})
	}
	// who wrote it stands in the store left: an agent is no member of the island, and what it wrote stays tainted
	push := func(writes []*EvsPathWrite) error {
		result, err := repo.writePaths(ctx, &EvsWritePathsArgs{Writes: writes, Tainted: record.Tainted, LimitedUse: record.LimitedUse, budget: budget}, nil)
		if err != nil {
			return err
		}
		pushId := result.PushId
		record.PushId, record.CommitVersion = &pushId, result.Version
		return nil
	}
	var err error
	if 0 < len(writes) {
		err = push(writes)
	}
	for _, removal := range removals {
		if err != nil {
			break
		}
		// one at a time: a path the island never held is no reason to keep another
		if err = push([]*EvsPathWrite{removal}); errors.Is(err, ErrEvsPathAbsent) {
			err = nil
		}
	}
	if slices.ContainsFunc(evsQueueInvalidErrors, func(invalid error) bool { return errors.Is(err, invalid) }) {
		record.State, record.Code = EvsQueueRefused, EvsQueueCodeFailed
		return self.end(record)
	}
	if err != nil {
		return err
	}
	if err := self.killed("left.applied"); err != nil {
		return err
	}
	// no path versions: they are the island's, and the index is the store's it left
	record.State, record.PathVersions = EvsQueueCommitted, nil
	return self.end(record)
}

// Notes what of the queue goes along, on the clients of the store this device leaves.
func (self *storageLeaving) noteQueue() error {
	if self.evs == nil || self.state == nil {
		return nil
	}
	genesis, state := self.state.genesisChain, self.state
	return self.evs.writeQueue().noteLeft(genesis, func(repoId Id) (string, bool) {
		row := state.Repo(repoId)
		return self.names[repoId], row != nil && row.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL &&
			row.GetInbox() == protocol.RepoInbox_REPO_INBOX_NONE
	})
}

// Puts what of the queue goes along onto this device's island, true once none is left.
func (self *Sidecar) takeQueueLeft(ctx context.Context) bool {
	client := self.EvsClient()
	state, err := self.verifiedConfigState()
	if client == nil || err != nil {
		// no clients on this leg, or none yet: the pass its follower wakes comes back
		return true
	}
	taken, err := client.writeQueue().takeLeft(ctx, state.genesisChain, func(ctx context.Context, repo *evsQueueLeftRepo) error {
		state, err := self.verifiedConfigState()
		if err != nil {
			return err
		}
		args := &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, DisplayName: repo.Name, Confirmed: true}
		if row := state.Repo(repo.IslandRepoId); row == nil {
			args.proposedRepoId = &repo.IslandRepoId
		} else {
			args.ResumeRepoId = &repo.IslandRepoId
		}
		if _, err := client.CreateRepo(ctx, args); err != nil {
			return err
		}
		if repo.Name == "" {
			return nil
		}
		return self.saveRepoNames(ctx, map[Id]string{repo.IslandRepoId: repo.Name})
	})
	if err != nil && ctx.Err() == nil {
		self.log.Warningf("[storage]the changes this device held waiting are not all in its own storage yet: %v", err)
	}
	return taken && err == nil
}
