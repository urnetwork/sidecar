//go:build !sidecar_http && !ios_extension

// The page "Bring files back" over this device's own Sidecar (storage_bring_back_wire.go has its states): an export or a
// takeout that a person picked, brought in beside what the network's storage holds, wherever that storage is.
//
//	check    what was picked is read to its last byte before anything is written. An export is then copied onto this device's
//	         disk, so that nothing after it needs the picked folder: one of this storage into a store that only this device
//	         reads (storage_back_own.go), one of another storage of the network as a restore beside the store in use
//	         (storage_back_other.go). A takeout is read where it is (storage_back_takeout.go)
//	compare  each part against what is here (storage_back_compare.go). Nothing is written
//	bring    the chosen parts, each into something of its own or by the merge of its kind (storage_back_bring.go), a repo
//	         that was never here by a migration, which the join's driver runs (storage_join_bring.go)
//	end      the copy on this device goes once all that was chosen came in, else once the person has read what stayed. The
//	         picked files are the person's, and nothing here writes to them
//
// One thing runs at a time, in a goroutine that ends with the Sidecar. What is done stands in storage.back
// (storage_back_record.go), so a restart goes on from there, or is at the pick again where it needs the picked files: the
// Sidecar holds no path of the person's and opens none by itself. The 12 words are held by the act that brings them, and are
// erased at its end, whatever came of it.

package sidecar

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// The export was made in another network.
	errStorageBackNetwork = errors.New("storage: the export is of another network")
	// What was picked is being brought in, or some of it is in already.
	errStorageBackMoving = &StorageRefusalError{
		Code: StorageRefusalRefused, Message: "what was picked before is still coming in: stop it first, or let it finish",
	}
	// The act isn't one of this stage.
	errStorageBackStage = &StorageRefusalError{Code: StorageRefusalRefused, Message: "this can't be done now: open the page again"}
	// The storage has no room for the choice.
	errStorageBackNoRoom = &StorageRefusalError{Code: StorageRefusalNoRoom, Message: "the storage has no room for what is chosen"}
)

// What runs now.
type storageBackWork struct {
	stage  StorageBringBackStage
	cancel context.CancelFunc
	// closed at its end
	done chan struct{}
}

// One Sidecar's bringing back.
type storageBack struct {
	// held by an act that changes what is picked or runs
	actLock sync.Mutex

	// the record and the network it is of, nil until read
	recordLock sync.Mutex
	networkId  Id
	record     *storageBackRecord

	stateLock sync.Mutex
	// this device's stores are closed, so nothing begins
	locked bool
	work   *storageBackWork
	// a takeout stays open from its check until it came in or was let go of
	takeout      *storageBackTakeout
	closeTakeout func()
	// how much of the picked files was read, and how much there is to read
	readByteCount int64
	allByteCount  int64
	// by part, while it comes in
	doneByteCounts map[string]int64
	waits          string
	// why the last step did nothing, a StorageBringBackError*
	problem string
}

// This Sidecar's bringing back, made at first use.
func (self *Sidecar) storageBack() *storageBack {
	self.storageBringingBack.lock.Lock()
	defer self.storageBringingBack.lock.Unlock()
	back, ok := self.storageBringingBack.value.(*storageBack)
	if !ok {
		back = &storageBack{doneByteCounts: map[string]int64{}}
		self.storageBringingBack.value = back
	}
	return back
}

// What the work runs under: the Sidecar's life. A Sidecar with no run context is a test's.
func (self *Sidecar) storageBackContext() context.Context {
	if self.ctx == nil {
		return context.Background()
	}
	return self.ctx
}

// Says what the bringing back waits for, telling the storage's watchers when that changes.
func (self *storageBack) setWaits(sidecar *Sidecar, waits string) {
	self.stateLock.Lock()
	changed := self.waits != waits
	self.waits = waits
	self.stateLock.Unlock()
	if changed {
		sidecar.StorageChanged()
	}
}

// Keeps the problem that the page shows.
func (self *storageBack) setProblem(problem string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.problem = problem
}

// Sets how much of one part is done.
func (self *storageBack) setDone(key string, byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.doneByteCounts[key] = byteCount
}

// Adds to how much of one part is done.
func (self *storageBack) addDone(key string, byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.doneByteCounts[key] += byteCount
}

// Adds to how much of the picked files has been read.
func (self *storageBack) addRead(byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readByteCount += byteCount
}

// Begins to count what is read of allByteCount.
func (self *storageBack) beginRead(allByteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readByteCount, self.allByteCount = 0, allByteCount
}

// The open takeout, nil for none.
func (self *storageBack) openTakeout() *storageBackTakeout {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.takeout
}

// Whether this device's stores are closed, and whether a takeout is open, both at one moment: a close says the first before
// it lets go of the takeout.
func (self *storageBack) takeoutStands() (locked bool, isOpen bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.locked, self.takeout != nil
}

// Keeps takeout open, or lets go of the one that is for a nil one. Nothing reads that one any more.
func (self *storageBack) setTakeout(takeout *storageBackTakeout, close func()) {
	self.stateLock.Lock()
	closeOld := self.closeTakeout
	self.takeout, self.closeTakeout = takeout, close
	self.stateLock.Unlock()
	if closeOld != nil {
		closeOld()
	}
}

// The stage of what runs, "" for nothing.
func (self *storageBack) running() StorageBringBackStage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.work == nil {
		return ""
	}
	return self.work.stage
}

// Ends what runs and waits for its end.
func (self *storageBack) stop() {
	self.stateLock.Lock()
	work := self.work
	self.stateLock.Unlock()
	if work != nil {
		work.cancel()
		<-work.done
	}
}

// Runs run as the page's stage, in a goroutine. The caller holds actLock, and nothing runs. An error of run's is the page's
// problem, unless it was stopped. False where this device's stores are closed: what the record says goes on once they open.
func (self *Sidecar) runStorageBack(stage StorageBringBackStage, run func(ctx context.Context) error) bool {
	back := self.storageBack()
	ctx, cancel := context.WithCancel(self.storageBackContext())
	work := &storageBackWork{stage: stage, cancel: cancel, done: make(chan struct{})}
	begun := func() bool {
		back.stateLock.Lock()
		defer back.stateLock.Unlock()
		if back.locked {
			return false
		}
		back.work, back.waits, back.problem = work, StorageBringWaitsNone, StorageBringBackErrorNone
		back.doneByteCounts = map[string]int64{}
		return true
	}()
	if !begun {
		cancel()
		return false
	}
	go func() {
		defer close(work.done)
		err := run(ctx)
		stopped := ctx.Err() != nil
		cancel()
		back.stateLock.Lock()
		back.work, back.waits = nil, StorageBringWaitsNone
		if err != nil && !stopped {
			back.problem = storageBackProblem(err)
		}
		back.stateLock.Unlock()
		if err != nil && !stopped {
			self.log.Infof("[storage]bringing picked files back stopped: %s", err)
		}
		self.StorageChanged()
	}()
	self.StorageChanged()
	return true
}

// Runs run as one item of the process's work, which a phone may hold back while its app isn't in front.
func (self *Sidecar) storageBackItem(ctx context.Context, run func() error) error {
	release, err := self.awaitWorkItem(ctx)
	if err != nil {
		return err
	}
	defer release()
	return run()
}

// What a person is told of err.
func storageBackProblem(err error) string {
	switch {
	case err == nil:
		return StorageBringBackErrorNone
	case errors.Is(err, errStorageBackNetwork):
		return StorageBringBackErrorNetwork
	case errors.Is(err, errStorageBackRoom), errors.Is(err, syscall.ENOSPC):
		return StorageBringBackErrorRoom
	case errors.Is(err, errStorageBackNoRoom), storageMigrateRoomRefusal(err):
		return StorageBringBackErrorRoomThere
	case errors.Is(err, ErrStorageExportInvalid), errors.Is(err, errStorageBackNoTable), errors.Is(err, ErrSidecarRecoveryStopped),
		errors.Is(err, errStorageRestoreEmpty), errors.Is(err, zip.ErrFormat), errors.Is(err, zip.ErrChecksum), errors.Is(err, zip.ErrAlgorithm):
		return StorageBringBackErrorFiles
	case errors.Is(err, ErrStorageFolderName), errors.Is(err, fs.ErrPermission), errors.Is(err, fs.ErrNotExist):
		return StorageBringBackErrorFolder
	case errors.Is(err, ErrSidecarRecoveryUnbound), errors.Is(err, ErrSidecarRecoveryOtherCode), errors.Is(err, ErrSidecarRecoveryRefused):
		return StorageBringBackErrorWords
	case errors.Is(err, ErrConfigRefused):
		return StorageBringBackErrorRules
	}
	return StorageBringBackErrorRetry
}

// As the storage component opens, at a start and after a lock: what was under way goes on from the record.
func (self *Sidecar) installStorageBack() {
	back := self.storageBack()
	back.stateLock.Lock()
	back.locked = false
	back.stateLock.Unlock()
	if record, err := self.storageBackRecord(); err != nil {
		self.log.Warningf("[storage]what was picked to bring back does not read: %s", err)
	} else if record.Step != storageBackStepNone {
		// an act may hold the lock for as long as the storage takes to answer
		go self.resumeStorageBack()
	}
}

// After a restart, goes on with a bringing back that was underway, or forgets a takeout that is no longer open.
func (self *Sidecar) resumeStorageBack() {
	back := self.storageBack()
	back.actLock.Lock()
	defer back.actLock.Unlock()
	record, err := self.storageBackRecord()
	if err != nil || record.Step == storageBackStepNone || back.running() != "" {
		return
	}
	locked, isOpen := back.takeoutStands()
	if locked {
		// the stores closed again before this ran: what the record says goes on, or is told, once they open
		return
	}
	if record.SourceKind == StorageBringBackTakeout && !isOpen {
		// its files aren't open any more, and this device opens no picked folder by itself
		cut := record.Step == storageBackStepBringing
		if record.Step != storageBackStepDone {
			if err := self.updateStorageBackRecord(func(record *storageBackRecord) error { record.forget(); return nil }); err != nil {
				self.log.Warningf("[storage]a takeout that was cut off is still noted: %s", err)
				return
			}
			if cut {
				back.setProblem(StorageBringBackErrorRetry)
			}
		}
		return
	}
	switch record.Step {
	case storageBackStepCopying:
		self.runStorageBack(StorageBringBackChecking, func(ctx context.Context) error {
			return self.awaitStorageBackDrop(ctx)
		})
	case storageBackStepCopied:
		if record.Own || record.SourceKind == StorageBringBackTakeout {
			self.runStorageBack(StorageBringBackComparing, self.compareStorageBack)
		}
	case storageBackStepBringing:
		self.runStorageBack(StorageBringBackBringing, self.bringStorageBack)
	}
}

// As the storage component locks or closes: what runs ends, and goes on at the next open.
func (self *Sidecar) lockStorageBack() {
	back := self.storageBack()
	back.stateLock.Lock()
	back.locked = true
	back.stateLock.Unlock()
	back.stop()
}

// At the Sidecar's close: as at a lock, and a takeout's files close.
func (self *Sidecar) closeStorageBack() {
	self.lockStorageBack()
	self.storageBack().setTakeout(nil, nil)
}

// Lets go of a copy that a kill left part way, once this device's stores are open.
func (self *Sidecar) awaitStorageBackDrop(ctx context.Context) error {
	for wait := storageBringRetry; ; wait = min(2*wait, storageBringRetryMax) {
		err := self.storageBackItem(ctx, func() error { return self.dropStorageBack(ctx) })
		if err == nil || ctx.Err() != nil {
			return err
		}
		self.log.Infof("[storage]a copy of picked files that was cut off is still here: %s", err)
		if err := self.sleepStorageBack(ctx, wait); err != nil {
			return err
		}
	}
}

// Waits by this Sidecar's clock.
func (self *Sidecar) sleepStorageBack(ctx context.Context, wait time.Duration) error {
	woken := make(chan struct{})
	stop := clockOrReal(self.clock).AfterFunc(wait, func() { close(woken) })
	select {
	case <-ctx.Done():
		stop()
		return ctx.Err()
	case <-woken:
		return nil
	}
}

// Lets go of what was picked: the copy on this device's disk, then the record, all but the repos it made. The step says
// first that the copy is on its way out, so a kill between the two ends here again.
func (self *Sidecar) dropStorageBack(ctx context.Context) error {
	back := self.storageBack()
	record, err := self.storageBackRecord()
	if err != nil {
		return err
	}
	if record.SourceKind == StorageBringBackExport && record.Step != storageBackStepNone {
		if !record.Own {
			if err := self.checkStorageBackOther(record); err != nil {
				return err
			}
		}
		if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
			record.Step = storageBackStepCopying
			return nil
		}); err != nil {
			return err
		}
		testHookBarrier("storage_back.dropping", "")
		if record.Own {
			err = self.removeStorageBackCopy(ctx, record.SourceId)
		} else {
			err = self.dropStorageBackOther(ctx, record)
		}
		if err != nil {
			return err
		}
	}
	back.setTakeout(nil, nil)
	if record.Step == storageBackStepNone {
		return nil
	}
	return self.updateStorageBackRecord(func(record *storageBackRecord) error { record.forget(); return nil })
}

// A folder that tells how much of it is read.
type storageBackCounting struct {
	storageImportReadOnly
	folder StorageFolder
	told   func(byteCount int64)
}

// Opens a file of the folder, counting what is read from it.
func (self *storageBackCounting) OpenFile(name string) (io.ReadCloser, int64, error) {
	file, byteCount, err := self.folder.OpenFile(name)
	if err != nil {
		return nil, 0, err
	}
	return &storageBackCountingFile{ReadCloser: file, told: self.told}, byteCount, nil
}

// Lists the folder's files.
func (self *storageBackCounting) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	return self.folder.ListFiles(prefix, visit)
}

// A file that reports each read's size, for the page's progress.
type storageBackCountingFile struct {
	io.ReadCloser
	told func(byteCount int64)
}

// Reads on and reports how much was read.
func (self *storageBackCountingFile) Read(p []byte) (int, error) {
	count, err := self.ReadCloser.Read(p)
	self.told(int64(count))
	return count, err
}

// Checks what was picked, in place of anything picked before. close lets go of it, once however often it is called, and is
// called when nothing reads it any more.
func (self *Sidecar) checkStorageBack(ctx context.Context, picked StorageFolder, close func()) error {
	back := self.storageBack()
	held := false
	defer func() {
		if !held {
			close()
		}
	}()
	err := self.storageBackItem(ctx, func() error {
		if err := self.dropStorageBack(ctx); err != nil {
			return err
		}
		zips, err := openStorageBackZips(ctx, picked)
		if err != nil {
			return err
		}
		closeZips := func() {
			if zips != nil {
				if err := zips.Close(); err != nil {
					self.log.Infof("[storage]a picked archive closed with an error: %s", err)
				}
			}
		}
		defer func() {
			if !held {
				closeZips()
			}
		}()
		takeout, err := openStorageBackTakeout(ctx, picked, zips)
		if err != nil {
			return err
		}
		if takeout == nil {
			folder := picked
			if zips != nil {
				folder = zips
			}
			if storagePagesLocal == nil {
				return errStorageNoEngines
			}
			return storagePagesLocal.checkExport(self, ctx, folder)
		}
		allByteCount := int64(0)
		for _, byteCount := range takeout.sizes {
			allByteCount += byteCount
		}
		back.beginRead(allByteCount)
		if err := takeout.check(ctx, back.addRead); err != nil {
			return err
		}
		if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
			record.forget()
			record.Step, record.SourceKind = storageBackStepCopied, StorageBringBackTakeout
			record.SourceId, record.MadeAtMs = takeout.id, takeout.madeAtMs
			return nil
		}); err != nil {
			return err
		}
		held = true
		back.setTakeout(takeout, func() {
			closeZips()
			close()
		})
		return nil
	})
	if err == nil {
		// an export's copy or an open takeout: what follows needs no picked folder
		record, recordErr := self.storageBackRecord()
		if recordErr != nil {
			return recordErr
		}
		if !held {
			close()
		}
		if record.Own || record.SourceKind == StorageBringBackTakeout {
			back.stateLock.Lock()
			if back.work != nil {
				back.work.stage = StorageBringBackComparing
			}
			back.stateLock.Unlock()
			self.StorageChanged()
			return self.compareStorageBack(ctx)
		}
		return nil
	}
	if self.storageBackContext().Err() == nil {
		// what is part way goes now. After a kill it goes at the next start
		if record, recordErr := self.storageBackRecord(); recordErr == nil && record.Step == storageBackStepCopying {
			if dropErr := self.dropStorageBack(self.storageBackContext()); dropErr != nil {
				self.log.Infof("[storage]a copy of picked files that was cut off is still here: %s", dropErr)
			}
		}
	}
	return err
}

// Checks an export and copies it onto this device's disk.
func (self *Sidecar) checkStorageBackExport(ctx context.Context, picked StorageFolder) error {
	back, networkId := self.storageBack(), self.enrolledNetworkId()
	if networkId == nil {
		return ErrSidecarNoIdentity
	}
	folder, err := openStorageImportFolder(ctx, picked, nil)
	if err != nil {
		return err
	}
	byteCounts, others := map[string]int64{}, false
	if err := folder.ListFiles("", func(name string, byteCount int64) error {
		top, _, _ := strings.Cut(name, "/")
		if exportNetworkId, _, ok := ParseStorageExportDirectoryName(top); ok {
			byteCounts[top] += byteCount
			others = others || exportNetworkId != *networkId
			if exportNetworkId != *networkId {
				delete(byteCounts, top)
			}
		}
		return ctx.Err()
	}); err != nil {
		return err
	}
	if len(byteCounts) == 0 && others {
		return errStorageBackNetwork
	}
	allByteCount := int64(0)
	for _, byteCount := range byteCounts {
		allByteCount = max(allByteCount, byteCount)
	}
	// it is read once to check it and once to copy it
	back.beginRead(2 * allByteCount)
	offer, err := self.StorageImport(ctx, &storageBackCounting{folder: folder, told: back.addRead}, SidecarActConfirmed)
	if err != nil {
		return err
	}
	defer offer.Reader.Close()
	manifest := offer.Reader.Manifest()
	exportId, err := IdFromBytes(manifest.GetExportId())
	if err != nil {
		return fmt.Errorf("%w: the export names no id", ErrStorageExportInvalid)
	}
	signerId, err := IdFromBytes(offer.Reader.Signed().GetSignerId())
	if err != nil {
		return fmt.Errorf("%w: the export names no signer", ErrStorageExportInvalid)
	}
	own := !offer.AnotherLog
	if own {
		state, err := self.verifiedConfigState()
		if err != nil {
			return errors.Join(errStorageBackAway, err)
		}
		if err := storageBackOwnChain(state, offer); err != nil && !storageBackIsCopy(picked) {
			return err
		}
	}
	recoveryId := NewId()
	if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
		record.forget()
		record.Step, record.SourceKind, record.Own = storageBackStepCopying, StorageBringBackExport, own
		record.Copy = storageBackIsCopy(picked)
		record.SourceId, record.SignerId, record.RecoveryId = exportId, signerId, recoveryId
		record.GenesisSha256 = slices.Clone(manifest.GetGenesisSha256())
		record.MadeAtMs, record.DeviceName = manifest.GetTimeMs(), self.storageHolderConfigName(signerId)
		record.LeftOutCount, record.LeftOut = int64(manifest.GetLeftOutCount()), storageLeftOutOf(manifest.GetLeftOutKeys())
		record.LeftOut = record.LeftOut[:min(len(record.LeftOut), StorageCopyMissingNameMaxCount)]
		return nil
	}); err != nil {
		return err
	}
	testHookBarrier("storage_back.copying", exportId.String())
	if own {
		err = self.copyStorageBack(ctx, offer, recoveryId, byteCounts[offer.Reader.Directory()])
	} else {
		err = self.restoreStorageBack(ctx, offer, byteCounts[offer.Reader.Directory()])
	}
	if err != nil {
		return err
	}
	testHookBarrier("storage_back.copied", exportId.String())
	return self.updateStorageBackRecord(func(record *storageBackRecord) error {
		record.Step = storageBackStepCopied
		return nil
	})
}

// Compares what was picked with what is here, as often as it takes: the storage may be away. Parts that a person chose, or
// left out, before stay so.
func (self *Sidecar) compareStorageBack(ctx context.Context) error {
	back := self.storageBack()
	for wait := storageBringRetry; ; wait = min(2*wait, storageBringRetryMax) {
		err := self.storageBackItem(ctx, func() error { return self.compareStorageBackOnce(ctx) })
		if err == nil || ctx.Err() != nil {
			return err
		}
		if errors.Is(err, ErrStorageExportInvalid) {
			return errors.Join(err, self.dropStorageBack(ctx))
		}
		self.log.Infof("[storage]comparing picked files waits: %s", err)
		waits := storageBringWaitsFor(err)
		if errors.Is(err, errStorageBackAway) {
			waits = StorageBringWaitsHolder
		}
		back.setWaits(self, waits)
		if err := self.sleepStorageBack(ctx, wait); err != nil {
			return err
		}
	}
}

// Compares what was picked with what is here once, and records the parts that would be brought in.
func (self *Sidecar) compareStorageBackOnce(ctx context.Context) error {
	record, err := self.storageBackRecord()
	if err != nil {
		return err
	}
	parts, unknownCount := []*storageBackPart{}, int64(0)
	if record.SourceKind == StorageBringBackTakeout {
		takeout := self.storageBack().openTakeout()
		if takeout == nil {
			return fmt.Errorf("%w: the takeout isn't open", ErrStorageExportInvalid)
		}
		compare, err := self.newStorageBackCompare(ctx, record, nil)
		if err != nil {
			return err
		}
		if parts, err = compare.takeout(ctx, takeout); err != nil {
			return err
		}
		unknownCount = takeout.unknown
	} else {
		// first, so that a storage that is away opens no copy at each try
		compare, err := self.newStorageBackCompare(ctx, record, nil)
		if err != nil {
			return err
		}
		source, err := self.openStorageBackSource(ctx, record)
		if err != nil {
			return err
		}
		defer source.close()
		compare.setSource(source)
		acl, err := source.state.Acl()
		if err != nil {
			return err
		}
		repoIds := acl.RepoIds()
		slices.SortFunc(repoIds, Id.Cmp)
		for _, repoId := range repoIds {
			if storageBackKindUnknown(source.state.Repo(repoId).GetKind()) {
				unknownCount += 1
				continue
			}
			counted, err := compare.repo(ctx, repoId)
			if err != nil {
				return err
			}
			parts = append(parts, counted...)
		}
	}
	testHookBarrier("storage_back.compared", "")
	return self.updateStorageBackRecord(func(record *storageBackRecord) error {
		for _, part := range parts {
			if before := record.part(part.Key); before != nil {
				part.BeganMs = before.BeganMs
				if before.CanChoose && part.CanChoose {
					part.Chosen = before.Chosen
				}
			}
		}
		record.Parts, record.UnknownCount, record.Step = parts, unknownCount, storageBackStepChoose
		return nil
	})
}

// Whether kind is one that this app doesn't know.
func storageBackKindUnknown(kind protocol.RepoKind) bool {
	_, known := protocol.RepoKind_name[int32(kind)]
	return !known
}

// Brings the choice in: the copies first, then the repos that move.
func (self *Sidecar) bringStorageBack(ctx context.Context) error {
	if err := self.bringStorageBackParts(ctx, self.storageBack().openTakeout()); err != nil {
		return err
	}
	record, err := self.storageBackRecord()
	if err != nil {
		return err
	}
	moves := func(part *storageBackPart) bool {
		return part.Way == storageBackWayMove && part.Chosen && !part.Done && part.Stayed == ""
	}
	if slices.ContainsFunc(record.Parts, moves) {
		stayed, err := self.tryStorageBack(ctx, func() error {
			record, err := self.storageBackRecord()
			if err != nil {
				return err
			}
			return self.moveStorageBack(ctx, record)
		})
		if err != nil {
			return err
		}
		if stayed == "" {
			// the join's driver runs it, and says when it ended (endStorageBackMove)
			return nil
		}
		if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
			for _, part := range record.Parts {
				if moves(part) {
					part.Stayed = stayed
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return self.endStorageBack(ctx)
}

// All that was chosen came in, or can't. The copy goes by itself where nothing of it stayed: it is the person's to read what
// did, and to pick the files again.
func (self *Sidecar) endStorageBack(ctx context.Context) error {
	if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
		record.Step = storageBackStepDone
		return nil
	}); err != nil {
		return err
	}
	testHookBarrier("storage_back.done", "")
	record, err := self.storageBackRecord()
	if err != nil {
		return err
	}
	self.storageBack().setTakeout(nil, nil)
	if record.SourceKind != StorageBringBackExport || record.anyStayed() {
		return nil
	}
	if record.Own {
		err = self.removeStorageBackCopy(ctx, record.SourceId)
	} else {
		err = self.dropStorageBackOther(ctx, record)
	}
	if err != nil {
		// it goes once the person has read the end
		self.log.Infof("[storage]the copy of an export that came in is still here: %s", err)
	}
	return nil
}

// Whether something that was chosen isn't here.
func (self *storageBackRecord) anyStayed() bool {
	return slices.ContainsFunc(self.Parts, func(part *storageBackPart) bool { return part.Chosen && part.Stayed != "" })
}

// Whether this device can bring nothing in now: its storage isn't open, or a move that isn't this one's isn't done.
func (self *Sidecar) storageBackBusy() bool {
	if _, err := self.verifiedConfigState(); err != nil || self.EvsClient() == nil {
		return true
	}
	engine := self.StorageMigrations()
	if engine == nil {
		return false
	}
	migrations, err := engine.List()
	return err != nil || slices.ContainsFunc(migrations, func(migration *SidecarMigration) bool { return migration.State != SidecarMigrationDone })
}

// Bringing an export or a takeout back, now.
func (self *Sidecar) StorageBringBackPage(ctx context.Context) (*StorageBringBackPage, error) {
	if self.currentIdentity() == nil {
		return nil, ErrSidecarNoIdentity
	}
	record, err := self.storageBackRecord()
	if err != nil {
		return nil, err
	}
	state, err := self.storageStateRecord()
	if err != nil {
		return nil, err
	}
	back, copyAhead := self.storageBack(), storagePagesLocal != nil && self.keepsStorageCopyAhead()
	back.stateLock.Lock()
	page := &StorageBringBackPage{Parts: []*StorageBringBackPart{}, Error: back.problem, FreeByteCount: -1, CanPickCopy: copyAhead}
	if back.work != nil {
		page.Stage = back.work.stage
	}
	readByteCount, allByteCount, waits, doneByteCounts := back.readByteCount, back.allByteCount, back.waits, maps.Clone(back.doneByteCounts)
	back.stateLock.Unlock()
	if inUse := self.storageKeptInUse(state); !storageRefHosted(inUse) && inUse.HolderId != nil {
		page.HolderName = self.storageHolderConfigName(*inUse.HolderId)
	}
	if page.Stage == StorageBringBackChecking {
		// what was picked before is gone already
		page.Progress = StorageBringProgress{DoneByteCount: min(readByteCount, allByteCount), ByteCount: allByteCount}
		return page, nil
	}
	if page.Stage == "" {
		page.Stage = self.storageBackStage(record, state)
	}
	if page.Stage == StorageBringBackPick || page.Stage == StorageBringBackBusy {
		return page, nil
	}
	page.SourceKind, page.MadeAtMs, page.DeviceName = record.SourceKind, record.MadeAtMs, record.DeviceName
	page.Own, page.UnknownCount, page.LeftOutCount = record.Own, record.UnknownCount, record.LeftOutCount
	for _, each := range record.LeftOut {
		leftOut := *each
		page.LeftOut = append(page.LeftOut, &leftOut)
	}
	self.nameStorageLeftOut(page.LeftOut)
	page.Progress.Waits = waits
	switch page.Stage {
	case StorageBringBackLetIn:
		page.AdmitsAtMs = record.AdmitsAtMs
		return page, nil
	case StorageBringBackWords, StorageBringBackComparing:
		return page, nil
	}
	if migration := self.storageBackMigration(record); migration != nil && record.Step == storageBackStepBringing {
		bring, err := self.storageBringRecord()
		if err != nil {
			return nil, err
		}
		for _, part := range record.Parts {
			if part.Way == storageBackWayMove && part.Chosen {
				part.fromMigration(migration, bring)
			}
		}
		if waits == StorageBringWaitsNone {
			page.Progress.Waits = self.storageBringProgress(migration).Waits
		}
	}
	for _, part := range record.Parts {
		wire := part.StorageBringBackPart
		if !wire.Done && record.Step == storageBackStepBringing {
			wire.DoneByteCount = min(doneByteCounts[part.Key], wire.ByteCount)
		}
		page.Parts = append(page.Parts, &wire)
		if !part.Chosen {
			continue
		}
		if !part.Done {
			page.NeedByteCount += part.ByteCount
		}
		if part.Stayed != "" {
			continue
		}
		page.Progress.Count += 1
		page.Progress.ByteCount += part.ByteCount
		page.Progress.DoneByteCount += wire.DoneByteCount
		if part.Done {
			page.Progress.DoneCount += 1
		}
	}
	page.FreeByteCount = self.storageMigrationRoom(self.storageKeptInUse(state))
	return page, nil
}

// The stage while nothing runs.
func (self *Sidecar) storageBackStage(record *storageBackRecord, state *StorageStateRecord) StorageBringBackStage {
	switch record.Step {
	case storageBackStepCopied:
		if record.Own || record.SourceKind == StorageBringBackTakeout {
			return StorageBringBackComparing
		}
		if state.StoreRestored != nil && state.StoreRestored.ExportId == record.SourceId {
			switch status, _ := state.restoredStatus(); status {
			case StorageRestoredWords:
				return StorageBringBackWords
			case StorageRestoredWindow:
				return StorageBringBackLetIn
			}
		}
	case storageBackStepChoose:
		return StorageBringBackChoose
	case storageBackStepBringing:
		return StorageBringBackBringing
	case storageBackStepDone:
		return StorageBringBackDone
	}
	if self.storageBackBusy() {
		return StorageBringBackBusy
	}
	return StorageBringBackPick
}

// One act of the person's on that page. An error says that the act was none for the page as it is now; why one that was did
// nothing is the page's Error.
func (self *Sidecar) ActOnStorageBringBack(ctx context.Context, act *StorageBringBackAct, origin SidecarActOrigin) error {
	if act == nil {
		return errInvalidSettings
	}
	defer func() {
		// whatever came of the act, the words stand nowhere after it
		if act.Code != nil {
			act.Code.Erase()
		}
		clear(act.Words)
	}()
	closePicked := sync.OnceFunc(func() {
		if act.Close != nil {
			act.Close()
		}
	})
	taken := false
	defer func() {
		if !taken {
			closePicked()
		}
	}()
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	if self.currentIdentity() == nil {
		return ErrSidecarNoIdentity
	}
	back := self.storageBack()
	back.actLock.Lock()
	defer back.actLock.Unlock()
	record, err := self.storageBackRecord()
	if err != nil {
		return err
	}
	// a check and a comparison end for an act that lets go of them, and nothing else goes on beside them
	running := back.running()
	isBringing := running == StorageBringBackBringing || record.Step == storageBackStepBringing
	switch act.Act {
	case StorageBringBackActCheckCopy:
		if isBringing {
			return errStorageBackMoving
		}
		if err := self.checkStorageBackOther(record); err != nil {
			return err
		}
		if storagePagesLocal == nil || !self.keepsStorageCopyAhead() {
			return errStorageCopyNone
		}
		back.stop()
		if !self.runStorageBack(StorageBringBackChecking, func(ctx context.Context) error { return storagePagesLocal.checkCopy(self, ctx) }) {
			return errStorageBackAway
		}
	case StorageBringBackActCheck:
		if isBringing {
			return errStorageBackMoving
		}
		if err := self.checkStorageBackOther(record); err != nil {
			return err
		}
		picked := act.Folder
		if picked == nil {
			if picked, err = OpenStoragePicked(act.Dir); err != nil {
				return err
			}
		}
		back.stop()
		if taken = self.runStorageBack(StorageBringBackChecking, func(ctx context.Context) error {
			return self.checkStorageBack(ctx, picked, closePicked)
		}); !taken {
			return errStorageBackAway
		}
	case StorageBringBackActOpen:
		return self.openStorageBackWords(ctx, record, act)
	case StorageBringBackActChoose:
		if running != "" || record.Step != storageBackStepChoose {
			return errStorageBackStage
		}
		err = self.updateStorageBackRecord(func(record *storageBackRecord) error {
			for _, key := range act.Keys {
				part := record.part(key)
				if part == nil || !part.CanChoose {
					return errStorageBackStage
				}
				part.Chosen = act.On
			}
			return nil
		})
	case StorageBringBackActBring:
		if running != "" || record.Step != storageBackStepChoose {
			return errStorageBackStage
		}
		err = self.startStorageBack(record)
	case StorageBringBackActCancel:
		switch {
		case isBringing:
			back.stop()
			err = self.stopStorageBack()
		case running != "":
			back.stop()
			err = self.dropStorageBack(ctx)
		default:
			return nil
		}
	case StorageBringBackActGiveUp:
		if isBringing {
			return errStorageBackMoving
		}
		if err := self.checkStorageBackOther(record); err != nil {
			return err
		}
		back.stop()
		back.setProblem(StorageBringBackErrorNone)
		err = self.dropStorageBack(ctx)
	case StorageBringBackActSeen:
		if record.Step != storageBackStepDone {
			return nil
		}
		err = self.dropStorageBack(ctx)
	default:
		return errInvalidSettings
	}
	if err != nil {
		return err
	}
	self.StorageChanged()
	return nil
}

// Whether what was picked before can be let go of: a storage of the network that came in part way is whole nowhere else on
// this device, so it goes on.
func (self *Sidecar) checkStorageBackOther(record *storageBackRecord) error {
	if migration := self.storageBackMigration(record); migration != nil && migration.State != SidecarMigrationDone && migration.State != SidecarMigrationPending {
		return errStorageBackMoving
	}
	return nil
}

// The act Bring, the caller holding actLock.
func (self *Sidecar) startStorageBack(record *storageBackRecord) error {
	if record.SourceKind == StorageBringBackTakeout && self.storageBack().openTakeout() == nil {
		return errStorageBackStage
	}
	needByteCount, count := int64(0), 0
	for _, part := range record.Parts {
		if part.Chosen {
			needByteCount += part.ByteCount
			count += 1
		}
	}
	if count == 0 {
		return errStorageBackStage
	}
	state, err := self.storageStateRecord()
	if err != nil {
		return err
	}
	if freeByteCount := self.storageMigrationRoom(self.storageKeptInUse(state)); 0 <= freeByteCount && freeByteCount < needByteCount {
		self.storageBack().setProblem(StorageBringBackErrorRoomThere)
		return errStorageBackNoRoom
	}
	if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
		for _, part := range record.Parts {
			if part.Chosen {
				part.Stayed, part.Done, part.DoneByteCount = "", false, 0
			}
		}
		record.Step = storageBackStepBringing
		return nil
	}); err != nil {
		return err
	}
	testHookBarrier("storage_back.started", "")
	self.runStorageBack(StorageBringBackBringing, self.bringStorageBack)
	return nil
}

// The act Cancel while the choice comes in, the caller holding actLock and nothing running: what came in stays, and the
// person chooses again.
func (self *Sidecar) stopStorageBack() error {
	record, err := self.storageBackRecord()
	if err != nil {
		return err
	}
	if record.Step != storageBackStepBringing {
		return nil
	}
	if record.Own || record.SourceKind == StorageBringBackTakeout {
		if err := self.updateStorageBackRecord(func(record *storageBackRecord) error {
			record.Step = storageBackStepCopied
			return nil
		}); err != nil {
			return err
		}
		self.runStorageBack(StorageBringBackComparing, self.compareStorageBack)
		return nil
	}
	migration := self.storageBackMigration(record)
	if migration != nil && migration.State == SidecarMigrationDone {
		self.endStorageBackMove(migration)
		return nil
	}
	if migration != nil {
		if err := self.stopStorageBackMove(migration); err != nil {
			return err
		}
	}
	return self.updateStorageBackRecord(func(record *storageBackRecord) error {
		if record.Step != storageBackStepBringing {
			// it ended meanwhile
			return nil
		}
		for _, part := range record.Parts {
			if part.Done {
				// a copy that is whole
				part.State, part.CanChoose, part.Chosen, part.Done, part.DoneByteCount = StorageBringBackSame, false, false, false, 0
				part.Count, part.ByteCount = 0, 0
			}
			if part.Way == storageBackWayMove && migration != nil {
				// which repos move is said once. The others can be brought once these are here
				part.CanChoose = false
			}
			if part.Chosen {
				part.Stayed = ""
			}
		}
		record.Step = storageBackStepChoose
		return nil
	})
}

// The act Open, the caller holding actLock.
func (self *Sidecar) openStorageBackWords(ctx context.Context, record *storageBackRecord, act *StorageBringBackAct) error {
	back := self.storageBack()
	restored, err := self.storageBackRestored(record)
	if err != nil {
		return err
	}
	// with no such store beside, the words would go to a recovery of this device itself
	if back.running() != "" || !record.waitsForWords() || restored == nil || !restored.Restored {
		return errStorageBackStage
	}
	code := act.Code
	if code == nil {
		if code, err = ParseRecoveryCode(strings.Join(act.Words, " ")); err != nil {
			back.setProblem(StorageBringBackErrorWords)
			self.StorageChanged()
			return nil
		}
		defer code.Erase()
	}
	back.setProblem(StorageBringBackErrorNone)
	result, err := self.RecoverWithCode(ctx, code, SidecarActConfirmed)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		// what it says of the words is nothing for a log
		self.log.Infof("[storage]a picked export did not open: %s", storageBackProblem(err))
		back.setProblem(storageBackProblem(err))
	case result.Phase == SidecarRecoveryPending:
		err = self.updateStorageBackRecord(func(record *storageBackRecord) error {
			record.AdmitsAtMs = 0
			if !result.ActivatesAfter.IsZero() {
				record.AdmitsAtMs = result.ActivatesAfter.UnixMilli()
			}
			return nil
		})
		if err != nil {
			return err
		}
	default:
		if record, err := self.storageBackRecord(); err != nil {
			return err
		} else if record.waitsForWords() {
			// let in, and a key is still on its way
			back.setProblem(StorageBringBackErrorRetry)
		}
	}
	self.StorageChanged()
	return nil
}
