//go:build !sidecar_http && !ios_extension

// The write queue of a device the network's store left (storage_leave.go; §11.13.1's move row): the changes it holds
// waiting for that store become the first content of the island it goes on with.
//
//	note     as the device goes over, once its clients for the store left are closed: each general repo the queue
//	         writes files of or holds a git push of, its name, and the id its repo on the island will have (queue/left),
//	         so a stop anywhere goes on from there. A device that was off as the store left has no clients and may read no
//	         head by then: the note is written from the queue as it is kept, and each change kept its repo's name
//	new id   the island's repo is another repo, with a group, keys and a history of its own, while the store left
//	         still holds the old one: one id for both would have this device's pins and keys of the one refuse the
//	         other. It takes the name, so should the two devices' storage come together they meet as two repos of one
//	         name, which the person merges or keeps both of
//	apply    each change in the order made, as a write of its own; a removal of what the island does not hold is done. The
//	         change then ends committed. Its push is kept before it is sent, so after a stop, or where the answer was lost,
//	         the island's history says whether it landed, and what the person wrote there is never taken for it
//	person   what the person writes or deletes on the island while older changes still come is newer than each of them: a
//	         write is held to the version the queue itself wrote last, none for a path it has not written, and one that
//	         finds another stays, while a removal has nothing left to do. A change made after one that stays, of its path,
//	         stays with it, a removal too, so the store left gets either all of what the person did there last or none
//	kind     a change that the island takes at no try stays too, as a file below a path where the person keeps a file, or
//	         one that the island's store refuses for good at QueueFailureCount tries, with a file more than its directory
//	         takes, say: it would hold back every later change of its repo
//	again    a device that a second store leaves goes to one more island: what waited for the second goes there, and so does
//	         what an earlier one still had on its way or had stay, git pushes too, each repo of each store made there anew
//	refused  a repo that cannot be made or written yet keeps none of the others back. One the person deletes on the island
//	         while its changes still come is not made again: what had not come stays
//	git      before a repo's files: each branch with a push waiting comes whole, with its history, out of the bare
//	         repository its mount kept (evs_local_leave.go), and the pushes then end committed. One that cannot, for
//	         its commits name git-lfs objects this device never had, say, stays. One that cannot come yet, on a full
//	         disk, say, has the files of its own repo wait and no other repo's. So has one that is still being
//	         fetched, which goes on beside the pass
//	ends     a change of the list each device keeps of what it listens on: every device writes its own again in the store
//	         it uses, so the one for the store left is of no use to anyone
//	stays    everything else the queue holds for the store left: a tag, a change of a mailbox or another repo the network
//	         makes one of, a deposit and a record entry, which is signed for a log the island does not have. They wait,
//	         are listed and written out for the person (storage_left.go), and are delivered should that store be the
//	         network's again and take this device back, each held to what the changes before it that came here were held
//	         to, for that store never had those. The names of their repos stay noted as long as they do
//	rest     a file of such a repo that the device only read stays with the store left

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The branches of a repo are still being fetched beside the pass that asked for them: no failure, and the next pass asks
// again.
var errEvsQueueLeftMoves = errors.New("evs: the branches of a store left are on their way")

// What err, a pass's, says of the repo that waits.
func evsQueueLeftWhy(err error) string {
	// EvsGitExitError, which the legs without git have not
	exit := (interface{ timedOut() bool })(nil)
	switch {
	case errors.Is(err, errEvsQueueLeftMoves):
		return StorageMovingNow
	case storeDiskFull(err):
		return StorageMovingDiskFull
	case errors.As(err, &exit) && exit.timedOut():
		return StorageMovingSlow
	}
	return StorageMovingAgain
}

// What becomes of a repo's changes as the store leaves (the file header's rows).
type evsQueueLeftFate int

const (
	evsQueueLeftStays evsQueueLeftFate = iota
	evsQueueLeftGoes
	evsQueueLeftEnds
)

// A git push that waits for the store left and cannot go onto the island: it stays, and no later try would differ.
var errEvsQueueGitStays = errors.New("evs: a git push stays with the store that left this device")

// What brings a repo's git pushes onto the island: the desktop's mounts (evs_local_leave.go).
type evsQueueGitCarrier interface {
	carryGit(ctx context.Context, islandRepoId Id, records []*evsQueueRecord) error
}

// What the repo is called on the island: its name, and one that had none is called after the repo it was, or nothing
// would show the person where its changes are.
func (self *evsQueueLeftRepo) islandName() string {
	return cmp.Or(self.Name, "changes of "+self.RepoId.String()[:8])
}

// Keeps left, the note, and counts what is on its way anew.
func (self *evsQueue) writeLeft(store SidecarStore, left *evsQueueLeft) error {
	err := func() error {
		self.lock.Lock()
		defer self.lock.Unlock()
		return self.writeLeftWithLock(store, left)
	}()
	if err == nil {
		self.changed()
	}
	return err
}

// writeLeft under the queue's lock.
func (self *evsQueue) writeLeftWithLock(store SidecarStore, left *evsQueueLeft) error {
	if err := evsCacheWriteJson(store, evsQueueLeftName, left); err != nil {
		return err
	}
	return self.countGoingWithLock(store, left)
}

// Notes the repos whose changes go along as this device leaves the store with genesis (the file header's note row), and
// ends those of no use elsewhere. named answers a repo's name there and what becomes of its changes.
func (self *evsQueue) noteLeft(genesis [sha256.Size]byte, named func(repoId Id) (string, evsQueueLeftFate)) error {
	ends, err := func() ([]*evsQueueRecord, error) {
		self.lock.Lock()
		defer self.lock.Unlock()
		store, err := self.store()
		if err != nil {
			return nil, err
		}
		records, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool { return evsQueueWaitsFor(record, genesis) })
		if err != nil {
			return nil, err
		}
		ends := []*evsQueueRecord{}
		records = slices.DeleteFunc(records, func(record *evsQueueRecord) bool {
			_, fate := named(record.RepoId)
			if fate != evsQueueLeftEnds || record.Kind != EvsQueueKindFile || record.Filling || self.foreground[record.QueueId] {
				return false
			}
			ends = append(ends, record)
			return true
		})
		return ends, self.noteLeftWithLock(store, genesis, records, named)
	}()
	if err != nil {
		return err
	}
	for _, record := range ends {
		record.State = EvsQueueCommitted
		if err := self.end(record); err != nil {
			return err
		}
	}
	return nil
}

// Writes the note of records, those that go along and those that stay. What an earlier store left still has on its way goes on
// to the island this device goes to now, and so does what stayed for the person's changes on the island before.
func (self *evsQueue) noteLeftWithLock(store SidecarStore, genesis [sha256.Size]byte, records []*evsQueueRecord, named func(repoId Id) (string, evsQueueLeftFate)) error {
	left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
	if err != nil {
		return err
	}
	// each of these goes along again: the island this device goes to holds nothing of the person's
	stayed, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool {
		return record.Passed && record.Source != nil && evsQueueWaitsFor(record, record.Source.GenesisSha256)
	})
	if err != nil {
		return err
	}
	if left == nil && len(records) == 0 && len(stayed) == 0 {
		return nil
	}
	if left == nil {
		left = &evsQueueLeft{Version: evsQueueLeftVersion, GenesisSha256: genesis}
	}
	if left.Names == nil {
		left.Names = map[string]string{}
	}
	if err := self.makeLeftAnewWithLock(store, left); err != nil {
		return err
	}
	if left.GenesisSha256 != genesis && 0 < len(records) {
		for _, repo := range left.Repos {
			of := left.genesisOf(repo)
			repo.GenesisSha256 = &of
		}
		// what stays of a store left before this one keeps its names
		left.GenesisSha256 = genesis
	}
	note := func(record *evsQueueRecord, name string) {
		if slices.ContainsFunc(left.Repos, func(repo *evsQueueLeftRepo) bool { return left.holds(repo, record) }) {
			return
		}
		repo := &evsQueueLeftRepo{RepoId: record.RepoId, Name: name, IslandRepoId: NewEvsRepoId()}
		if of := record.Source.GenesisSha256; of != left.GenesisSha256 {
			repo.GenesisSha256 = &of
		}
		left.Repos = append(left.Repos, repo)
	}
	for _, record := range stayed {
		record.Passed = false
		if record.Source.GenesisSha256 != genesis {
			note(record, cmp.Or(left.Names[record.RepoId.String()], record.RepoName))
		}
	}
	for _, record := range records {
		record.Passed = false
		name, fate := named(record.RepoId)
		name = cmp.Or(name, record.RepoName)
		if name != "" {
			left.Names[record.RepoId.String()] = name
		}
		if fate == evsQueueLeftGoes && evsQueueGoesAlong(record, genesis) {
			note(record, name)
		}
	}
	if err := self.writeLeftWithLock(store, left); err != nil || len(stayed) == 0 {
		return err
	}
	// after the note, so a stop between the two leaves them to be found again
	for _, record := range stayed {
		if err := self.writeRecord(store, record); err != nil {
			self.loaded = false
			return err
		}
	}
	return self.countGoingWithLock(store, left)
}

// Has each repo of left, the note, made anew: one begun already is on the island this device had before the store took it
// back, and the island it goes to now is another. A repo nothing waits for any more is not made there at all.
func (self *evsQueue) makeLeftAnewWithLock(store SidecarStore, left *evsQueueLeft) error {
	waiting, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool { return record.Aside == nil && record.State == EvsQueueWaiting })
	if err != nil {
		return err
	}
	left.Repos = slices.DeleteFunc(left.Repos, func(repo *evsQueueLeftRepo) bool {
		return !slices.ContainsFunc(waiting, func(record *evsQueueRecord) bool { return left.holds(repo, record) })
	})
	for _, repo := range left.Repos {
		if repo.Begun || repo.Made {
			repo.IslandRepoId, repo.Begun, repo.Made, repo.GitDone = NewEvsRepoId(), false, false, false
		}
	}
	return nil
}

// Applies the changes noted to the island in use, the store with genesis, and answers whether none is left to apply.
// place makes a repo there, or finishes one a stop cut short; gone says that the person deleted it there since.
func (self *evsQueue) takeLeft(ctx context.Context, genesis [sha256.Size]byte, gone func(islandRepoId Id) bool, place func(ctx context.Context, repo *evsQueueLeftRepo) error) (bool, error) {
	self.deliverLock.Lock()
	defer self.deliverLock.Unlock()
	store, err := self.store()
	if err != nil {
		return false, err
	}
	left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
	if err != nil || left == nil || left.Version == evsQueueLeftVersion && left.GenesisSha256 != genesis && len(left.Repos) == 0 {
		return err == nil, err
	}
	if left.Version != evsQueueLeftVersion {
		return false, ErrEvsQueueInvalid
	}
	// a store this device is at again has its changes delivered as they are
	repos := len(left.Repos)
	left.Repos = slices.DeleteFunc(left.Repos, func(repo *evsQueueLeftRepo) bool { return left.genesisOf(repo) == genesis })
	if len(left.Repos) == 0 && left.GenesisSha256 == genesis {
		self.leftWait.Store(nil)
		if err := store.Remove(evsQueueLeftName); err != nil {
			return true, err
		}
		self.lock.Lock()
		defer self.lock.Unlock()
		return true, self.countGoingWithLock(store, nil)
	}
	if len(left.Repos) != repos {
		if err := self.writeLeft(store, left); err != nil {
			return false, err
		}
	}
	errs, moves := []error{}, false
	// the first repo whose git pushes hold its changes up, which the status names while no other's are brought over
	waits := (*evsQueueLeftWait)(nil)
	for _, repo := range slices.Clone(left.Repos) {
		if !gone(repo.IslandRepoId) {
			if err := self.takeLeftRepo(ctx, store, genesis, left, repo, place); err != nil {
				if ctx.Err() != nil {
					return false, err
				}
				if errors.Is(err, errEvsQueueLeftMoves) {
					moves = true
				} else {
					errs = append(errs, err)
				}
				if wait := self.leftWait.Load(); waits == nil && wait != nil && wait.repo == repo.islandName() {
					waits = wait
				}
				self.leftWait.Store(waits)
				continue
			}
		}
		left.Repos = slices.DeleteFunc(left.Repos, func(each *evsQueueLeftRepo) bool { return each == repo })
		if err := self.writeLeft(store, left); err != nil {
			return false, err
		}
	}
	self.leftWait.Store(waits)
	if moves || 0 < len(errs) {
		return false, errors.Join(errs...)
	}
	self.changed()
	return true, self.forgetLeft(store)
}

// The branches a pass asked for came, or one failed: the next pass need not wait for its time.
func (self *evsQueue) leftFetched() {
	if wake := self.leftWake.Load(); wake != nil {
		(*wake)()
	}
}

// Makes repo on the island, the store with genesis, where it is not made yet, and brings its changes over, git's first.
func (self *evsQueue) takeLeftRepo(ctx context.Context, store SidecarStore, genesis [sha256.Size]byte, left *evsQueueLeft, repo *evsQueueLeftRepo, place func(ctx context.Context, repo *evsQueueLeftRepo) error) error {
	if !repo.Made {
		if !repo.Begun {
			repo.Begun = true
			if err := self.writeLeft(store, left); err != nil {
				return err
			}
		}
		if err := place(ctx, repo); err != nil {
			return err
		}
		repo.Made = true
		if err := self.writeLeft(store, left); err != nil {
			return err
		}
	}
	if !repo.GitDone {
		if err := self.carryLeftGit(ctx, store, left.genesisOf(repo), repo); err != nil {
			if wait := self.leftWait.Load(); wait != nil && wait.repo == repo.islandName() {
				self.leftWait.Store(&evsQueueLeftWait{repo: wait.repo, why: evsQueueLeftWhy(err)})
			}
			return err
		}
		self.leftWait.Store(nil)
		repo.GitDone = true
		if err := self.writeLeft(store, left); err != nil {
			return err
		}
	}
	for {
		record, err := self.oldestLeft(store, left.genesisOf(repo), repo.RepoId)
		if err != nil || record == nil {
			return err
		}
		if err := self.applyLeft(ctx, store, genesis, self.client.Repo(repo.IslandRepoId), record); err != nil {
			return err
		}
	}
}

// Ends the note once nothing that any store left waits for stays, whose names it keeps until then.
func (self *evsQueue) forgetLeft(store SidecarStore) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	stays, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool { return true })
	if err != nil || 0 < len(stays) {
		return err
	}
	return store.Remove(evsQueueLeftName)
}

// The changes of repoId of kind that go along, in the order made; an error while one's caller still waits for its
// answer.
func (self *evsQueue) leftOf(store SidecarStore, genesis [sha256.Size]byte, repoId Id, kind EvsQueueKind) ([]*evsQueueRecord, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	records, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool {
		return record.RepoId == repoId && record.Kind == kind && evsQueueGoesAlong(record, genesis)
	})
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		if record.Filling || self.foreground[record.QueueId] {
			return nil, errEvsQueueFilling
		}
	}
	return records, nil
}

// The oldest file change of repoId that goes along, nil for none.
func (self *evsQueue) oldestLeft(store SidecarStore, genesis [sha256.Size]byte, repoId Id) (*evsQueueRecord, error) {
	records, err := self.leftOf(store, genesis, repoId, EvsQueueKindFile)
	if err != nil || len(records) == 0 {
		return nil, err
	}
	return records[0], nil
}

// Brings repo's git pushes onto the island (the file header's git row).
func (self *evsQueue) carryLeftGit(ctx context.Context, store SidecarStore, genesis [sha256.Size]byte, repo *evsQueueLeftRepo) error {
	records, err := self.leftOf(store, genesis, repo.RepoId, EvsQueueKindGit)
	if err != nil || len(records) == 0 {
		return err
	}
	carrier := func() evsQueueGitCarrier {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		carrier, _ := self.client.localTier.(evsQueueGitCarrier)
		return carrier
	}()
	if carrier == nil {
		// the mounts are opened after the client: the next pass finds them
		return errEvsQueuePending
	}
	name := repo.islandName()
	if wait := self.leftWait.Load(); wait == nil || wait.repo != name {
		self.leftWait.Store(&evsQueueLeftWait{repo: name, why: StorageMovingNow})
	}
	err = carrier.carryGit(ctx, repo.IslandRepoId, records)
	if errors.Is(err, errEvsQueueGitStays) {
		self.client.log.Warningf("[evs]%d git pushes stay with the store that left this device: %v", len(records), err)
		return self.passLeftGit(store, records)
	}
	return err
}

// Has records, git pushes that the island in use cannot take, stay, so that an island this device goes to later, where the
// branch may be free, is asked for them again. Each is read anew: its mount wrote to it since records were read.
func (self *evsQueue) passLeftGit(store SidecarStore, records []*evsQueueRecord) error {
	err := func() error {
		self.lock.Lock()
		defer self.lock.Unlock()
		kept, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool {
			return slices.ContainsFunc(records, func(stays *evsQueueRecord) bool { return stays.QueueId == record.QueueId })
		})
		if err != nil {
			return err
		}
		for _, record := range kept {
			record.Passed = true
			if err := self.writeRecord(store, record); err != nil {
				self.loaded = false
				return err
			}
			self.goesNoMoreWithLock(record.QueueId)
		}
		return nil
	}()
	if err == nil {
		self.changed()
	}
	return err
}

// The changes that wait for another store than the one in use, which has genesis, and those an import set aside
// (evs_imported_aside.go) that do not go there, in the order made, with the names their repos had. On island, this
// device's own, those on their way onto it are left out; on the network's store none is. RECORD's are left out: its
// writer's journals hold every entry.
func (self *evsQueue) leftBehind(genesis [sha256.Size]byte, island bool) ([]*evsQueueRecord, map[string]string, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, nil, err
	}
	store, err := self.store()
	if err != nil {
		return nil, nil, err
	}
	left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
	if err != nil {
		return nil, nil, err
	}
	records, err := self.waitingWithLock(store, func(record *evsQueueRecord) bool {
		elsewhere := record.Source != nil && record.Source.GenesisSha256 != genesis
		return !record.Filling && (record.setAside() ||
			elsewhere && (record.Aside != nil || record.Kind != EvsQueueKindRecord && !(island && left.carries(record))))
	})
	names := map[string]string{}
	if left != nil {
		maps.Copy(names, left.Names)
	}
	for _, record := range records {
		if id := record.RepoId.String(); names[id] == "" && record.RepoName != "" {
			names[id] = record.RepoName
		}
	}
	return records, names, err
}

// Where the queue notes which version of path it wrote last in repoId, a repo of the island with genesis. Apart from the
// notes of what this device wrote away from a store's holder (pathName), for the island may become the network's store,
// which another device holds: what the person wrote on it meanwhile is newer than the queue's last, and no later write is to
// be held to that.
func (self *evsQueue) islandPathName(genesis [sha256.Size]byte, repoId Id, path string) string {
	return evsQueuePathPrefix + self.keyed("evs queue island path", genesis[:], repoId[:], EvsMainRefName, []byte(path))
}

// Holds write to the version of its path that the queue wrote last on the island, 0 for one it has not written there.
func (self *evsQueue) holdToIsland(store SidecarStore, name string, write *EvsPathWrite) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	note, err := self.pathNote(store, name)
	if err != nil {
		return err
	}
	switch {
	case note.Written == nil:
		never := uint64(0)
		write.IfBaseVersion = &never
	case note.WrittenRemoved:
		write.IfBaseVersion = note.Written
	default:
		// a removal keeps the version it removed, so only this tells the person's of what the queue wrote
		write.IfVersion = note.Written
	}
	return nil
}

// Notes version, which the queue wrote or removed on the island.
func (self *evsQueue) noteIsland(store SidecarStore, name string, version uint64, removed bool) error {
	self.lock.Lock()
	defer self.lock.Unlock()
	return self.writePathNote(store, name, &evsQueuePathNote{Written: &version, WrittenRemoved: removed})
}

// Notes each path of record that stands in repo, the island's, as record's own push left it, which a stop or a lost answer
// kept the queue from noting. Judged by the push, for what the person wrote there may read the same. True where every
// path stands so, and nothing of record is left to do.
func (self *evsQueue) landedOnIsland(ctx context.Context, store SidecarStore, genesis [sha256.Size]byte, repo *EvsRepo, record *evsQueueRecord) (bool, error) {
	if record.IslandPushId == nil {
		return false, nil
	}
	refId, err := repo.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return false, err
	}
	landed := true
	for _, write := range record.Writes {
		stands, err := repo.standsAsPushed(ctx, refId, write, *record.IslandPushId)
		if err != nil {
			return false, err
		}
		if stands == nil {
			landed = false
			continue
		}
		if err := self.noteIsland(store, self.islandPathName(genesis, repo.repoId, write.Path), stands.version, write.Remove); err != nil {
			return false, err
		}
		pushId := *record.IslandPushId
		record.PushId, record.CommitVersion = &pushId, stands.commitVersion
	}
	return landed, nil
}

// The version, or the removal, of a path that stands on the island.
type evsQueueIslandStand struct {
	version       uint64
	commitVersion uint64
}

// What stands at write's path on refId where the push pushId wrote or removed it, nil where anything else stands there.
func (self *EvsRepo) standsAsPushed(ctx context.Context, refId Id, write *evsQueueWrite, pushId Id) (*evsQueueIslandStand, error) {
	result, err := self.read(ctx, refId, []string{write.Path}, 0, true)
	if err != nil {
		return nil, err
	}
	defer result.objects.close()
	verified := result.replies[0]
	switch {
	case write.Remove && verified.Removal != nil && bytes.Equal(verified.Removal.GetPushId(), pushId[:]):
		return &evsQueueIslandStand{version: verified.Removal.GetPathVersion(), commitVersion: verified.CommitVersion}, nil
	case !write.Remove && verified.Entry != nil && bytes.Equal(verified.Statement.Push.GetPushId(), pushId[:]):
		return &evsQueueIslandStand{version: evsVerifiedNewestVersion(verified), commitVersion: verified.CommitVersion}, nil
	}
	return nil, nil
}

// Whether a change made before record for the same store stays with it, of a path that record changes, of one below it or of
// one above it. Record then stays too: a removal, say, that ended here would leave the store the file the person deleted.
func (self *evsQueue) followsWhatStays(store SidecarStore, record *evsQueueRecord) (bool, error) {
	self.lock.Lock()
	defer self.lock.Unlock()
	stays, err := self.waitingWithLock(store, func(earlier *evsQueueRecord) bool {
		return earlier.Passed && earlier.Seq < record.Seq && earlier.RepoId == record.RepoId &&
			evsQueueWaitsFor(earlier, record.Source.GenesisSha256) &&
			slices.ContainsFunc(earlier.Writes, func(stays *evsQueueWrite) bool {
				return slices.ContainsFunc(record.Writes, func(write *evsQueueWrite) bool { return evsQueuePathsMeet(stays.Path, write.Path) })
			})
	})
	return 0 < len(stays), err
}

// Has record stay, for why, which names no path: the person's own change on the island is newer, or the island takes no
// such change (the file header's person and kind rows).
func (self *evsQueue) passLeft(store SidecarStore, record *evsQueueRecord, why string) error {
	err := func() error {
		self.lock.Lock()
		defer self.lock.Unlock()
		// the next island counts its own refusals
		record.Passed, record.IslandFailures = true, 0
		if err := self.writeRecord(store, record); err != nil {
			self.loaded = false
			return err
		}
		self.goesNoMoreWithLock(record.QueueId)
		return nil
	}()
	if err == nil {
		self.client.log.Infof("[evs]a change made for the store that left this device stays with it: %s", why)
		self.changed()
	}
	return err
}

// Writes one change to repo, a repo of the island with genesis, and ends it, or has it stay (the file header's apply and
// person rows).
func (self *evsQueue) applyLeft(ctx context.Context, store SidecarStore, genesis [sha256.Size]byte, repo *EvsRepo, record *evsQueueRecord) error {
	if err := self.killed("left.apply"); err != nil {
		return err
	}
	follows, err := self.followsWhatStays(store, record)
	if err != nil {
		return err
	}
	if follows {
		return self.passLeft(store, record, "it was made after one that stays")
	}
	landed, err := self.landedOnIsland(ctx, store, genesis, repo, record)
	if err != nil {
		return err
	}
	if !landed {
		if err := self.pushLeft(ctx, store, genesis, repo, record); err != nil || record.Passed || record.State != EvsQueueWaiting {
			return err
		}
	}
	if err := self.killed("left.applied"); err != nil {
		return err
	}
	// no path versions: they are the island's, and the index is the store's it left
	record.State, record.OnIsland, record.PathVersions = EvsQueueCommitted, true, nil
	return self.end(record)
}

// Pushes one change to repo, for applyLeft. A change that stays, or that ended refused, is told by record.
func (self *evsQueue) pushLeft(ctx context.Context, store SidecarStore, genesis [sha256.Size]byte, repo *EvsRepo, record *evsQueueRecord) error {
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
			return self.refuse(ctx, record, EvsQueueCodeContent)
		}
		blob, err := self.contentBlob(record.RepoId, record.QueueId, write.Content, budget)
		if errors.Is(err, ErrEvsQueueContent) {
			// one failed read ends nothing (evs_queue_deliver.go's unread row)
			return self.unread(ctx, record, err)
		}
		if err != nil {
			return err
		}
		writes = append(writes, &EvsPathWrite{Path: write.Path, Mode: write.Mode, ForceCheckpoint: write.ForceCheckpoint,
			Options: &EvsWriteOptions{Versioning: write.Versioning}, Content: blob})
	}
	// who wrote it stands in the store left: an agent is no member of the island, and what it wrote stays tainted
	push := func(writes []*EvsPathWrite) error {
		names := []string{}
		for _, write := range writes {
			name := self.islandPathName(genesis, repo.repoId, write.Path)
			if err := self.holdToIsland(store, name, write); err != nil {
				return err
			}
			names = append(names, name)
		}
		result, err := repo.writePaths(ctx, &EvsWritePathsArgs{
			Writes: writes, Tainted: record.Tainted, LimitedUse: record.LimitedUse, budget: budget,
			sent: func(_ *EvsWritePlan, attempt *evsPushAttempt) error {
				// evs answered each push built before this one, so this one alone may land unseen
				pushId := attempt.pushId
				record.IslandPushId = &pushId
				return self.keep(record)
			},
		}, nil)
		if err != nil {
			return err
		}
		if err := self.killed("left.pushed"); err != nil {
			return err
		}
		for i, version := range result.PathVersions {
			if err := self.noteIsland(store, names[i], version, writes[i].Remove); err != nil {
				return err
			}
		}
		pushId := result.PushId
		record.PushId, record.CommitVersion = &pushId, result.Version
		return nil
	}
	var err error
	if 0 < len(writes) {
		if err = push(writes); errors.Is(err, ErrEvsPathMoved) {
			return self.passLeft(store, record, "its path was changed here since")
		}
	}
	for _, removal := range removals {
		if err != nil {
			break
		}
		// one at a time: a path the island does not hold, or holds as the person wrote it since, is no reason to keep another
		if err = push([]*EvsPathWrite{removal}); errors.Is(err, ErrEvsPathAbsent) || errors.Is(err, ErrEvsPathMoved) {
			err = nil
		}
	}
	if slices.ContainsFunc(evsQueueInvalidErrors, func(invalid error) bool { return errors.Is(err, invalid) }) {
		return self.passLeft(store, record, "its path takes no such change here")
	}
	if evsQueueLeftRefused(err) {
		// one refusal may be of a race with what the person writes, which the next try is planned past
		if record.IslandFailures += 1; record.IslandFailures < self.client.settings.QueueFailureCount {
			return errors.Join(err, self.keep(record))
		}
		return self.passLeft(store, record, "the island's store refused it each time")
	}
	return err
}

// Whether err is the island's store refusing a change for good. One that is full, moving or busy says nothing of the
// change, nor does a conflict of paths that are none of its own.
func evsQueueLeftRefused(err error) bool {
	refusal, ok := EvsErrorOf(err)
	return ok && !evsQueueOvertaken(err) && !refusal.OutcomeUnknown && !refusal.RefusesNothing() && !refusal.storeFull() && !evsQueueStoreCutover(err) &&
		refusal.Code != protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED
}

// The write queue as store keeps it, for a device no evs client stands on. It delivers nothing.
func evsQueueKept(store SidecarStore, clock Clock, log Logger, settings *EvsSettings) *evsQueue {
	client := &EvsClient{args: &EvsClientArgs{Store: store}, clock: clock, log: log, settings: settings}
	return &evsQueue{client: client, wake: make(chan struct{}, 1)}
}

// This device's write queue as it is kept, nil before it is enrolled and where the Sidecar keeps no files.
func (self *Sidecar) keptWriteQueue() (*evsQueue, error) {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return nil, nil
	}
	store, err := self.instance.Store(networkId).Directory(evsComponentName, evsComponentName)
	if err != nil {
		return nil, err
	}
	return evsQueueKept(store, self.clock, self.log, self.settings.Evs), nil
}

// Whether changes noted for this device's island wait for it, by the queue as it is kept.
func (self *Sidecar) queueLeftWaits() bool {
	queue, err := self.keptWriteQueue()
	if err != nil || queue == nil {
		return false
	}
	store, err := queue.store()
	if err != nil {
		return false
	}
	left, err := evsCacheReadJson[evsQueueLeft](store, evsQueueLeftName)
	return err == nil && left != nil && 0 < len(left.Repos)
}

// Notes what of the queue goes along, on the clients of the store running leaves, or where none stand, as on a daemon
// that has just started, on the queue as it is kept.
func (self *storageLeaving) noteQueue(running *Sidecar) error {
	if self.state == nil {
		return nil
	}
	var queue *evsQueue
	if self.evs != nil {
		queue = self.evs.writeQueue()
	} else if kept, err := running.keptWriteQueue(); err != nil || kept == nil {
		return err
	} else {
		queue = kept
	}
	genesis, state := self.state.genesisChain, self.state
	return queue.noteLeft(genesis, func(repoId Id) (string, evsQueueLeftFate) {
		fate, row := evsQueueLeftStays, state.Repo(repoId)
		switch {
		case row.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS:
			fate = evsQueueLeftEnds
		case row.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && row.GetInbox() == protocol.RepoInbox_REPO_INBOX_NONE:
			fate = evsQueueLeftGoes
		}
		return self.names[repoId], fate
	})
}

// Has the store join look again at what waits for this device's own store, once the host made its evs client: a daemon
// makes it only after its follower stands, which the pass that went over does not wait for. What waits for the client
// itself looks again too (WatchMemberReplica).
func (self *Sidecar) StoreClientsStand() {
	self.memberReplicaChanged()
	if self.queueLeftWaits() {
		self.storageJoin().signal(false)
	}
}

// Puts what of the queue goes along onto this device's island, true once none is left.
func (self *Sidecar) takeQueueLeft(ctx context.Context) bool {
	client := self.EvsClient()
	state, err := self.verifiedConfigState()
	if client == nil || err != nil {
		// no clients on this leg, or none yet: the pass its follower wakes comes back, and a daemon, which makes them at the
		// first call, looks again while something waits
		return !self.queueLeftWaits()
	}
	gone := func(islandRepoId Id) bool { return teamRepoDeleted(state.Repo(islandRepoId)) }
	queue := client.writeQueue()
	wake := func() { self.storageJoin().signal(false) }
	queue.leftWake.Store(&wake)
	taken, err := queue.takeLeft(ctx, state.genesisChain, gone, func(ctx context.Context, repo *evsQueueLeftRepo) error {
		state, err := self.verifiedConfigState()
		if err != nil {
			return err
		}
		name := repo.islandName()
		// a daemon's client has no poster, so the filing is this one's own
		args := &EvsCreateRepoArgs{
			Kind: protocol.RepoKind_REPO_KIND_GENERAL, DisplayName: name, Confirmed: true, FileStatement: self.fileLeftRepo,
		}
		if row := state.Repo(repo.IslandRepoId); row == nil {
			args.proposedRepoId = &repo.IslandRepoId
		} else {
			args.ResumeRepoId = &repo.IslandRepoId
		}
		if _, err := client.CreateRepo(ctx, args); err != nil {
			return err
		}
		return self.saveRepoNames(ctx, map[Id]string{repo.IslandRepoId: name})
	})
	if err != nil && ctx.Err() == nil {
		self.log.Warningf("[storage]the changes this device held waiting are not all in its own storage yet: %v", err)
	}
	return taken && err == nil
}
