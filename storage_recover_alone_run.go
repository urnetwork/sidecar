//go:build !sidecar_http && !ios_extension

// The check and the restore of an export (storage_recover_alone_act.go) as this device runs them for a person: one at a
// time, and for as long as the Sidecar is open, whatever page or command asked for it. A page that opens again, or a second
// command, finds what runs, how far it is and what the check found.
//
//	Check    replaces a check before it, and what that found
//	Restore  the export that was checked last. A refusal keeps it, so that the words can be entered again
//	Cancel   ends what runs. A check leaves nothing; a restore stops as a kill would stop it, and goes on with Restore
//	GiveUp   removes what a stopped restore wrote (storage_recover_alone_stopped.go). A checked export stays
//	Standing all of it in one answer, for a page or a command. What a stopped restore left is counted once
//	still    ends what runs or works on the disk, waits for it, and lets nothing begin: at the store's lock, at the
//	         Sidecar's close, and while a sign-out lands (identity_logout_storage.go)
//
// The 12 words come in with Restore and go out with it: nothing here keeps them, or anything made of them.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"time"
)

var (
	// A restore runs already.
	ErrStorageRestoreAloneRuns = errors.New("storage: an export is being restored")
	// No export was checked since the last restore, or another one than the caller names.
	ErrStorageRestoreAloneNoExport = errors.New("storage: no export was checked")
)

// What runs.
type StorageRestoreAloneAct string

const (
	StorageRestoreAloneActNone    StorageRestoreAloneAct = ""
	StorageRestoreAloneActCheck   StorageRestoreAloneAct = "check"
	StorageRestoreAloneActRestore StorageRestoreAloneAct = "restore"
)

// Where the run stands.
type StorageRestoreAloneRunState struct {
	Act StorageRestoreAloneAct
	// How far Act is.
	Progress StorageImportProgress
	// What a restore that runs began from: StorageRestoreAloneReady or StorageRestoreAloneStopped.
	Phase StorageRestoreAlonePhase
	// The export that was checked last, nil for none.
	Export *StorageRestoreAloneExport
	// Why the last act ended without its end, nil for one that ended well or was cancelled.
	ErrAct StorageRestoreAloneAct
	Err    error
}

// What a checked export says of itself, and what it costs. Read-only.
type StorageRestoreAloneExport struct {
	ExportId  Id
	Summary   *StorageImportAloneSummary
	ByteCount int64
	Room      *StorageRestoreAloneRoom
	// If it is restored now: from when this device may be let in, and the time by which its store has to have been open
	// once after that.
	AdmitsAt time.Time
	LapsesAt time.Time
}

// One act under way.
type storageRestoreAloneRunning struct {
	cancel context.CancelFunc
	// closed at its end, after err was set
	done chan struct{}
	err  error
	// the export goes with its end
	letsGo bool
}

// All that a page or a command shows of a restore.
type StorageRestoreAloneStanding struct {
	Phase StorageRestoreAlonePhase
	// With StorageRestoreAloneLocked, nil otherwise.
	Alone *StorageAloneStatus
	// With StorageRestoreAloneStopped, nil otherwise.
	Unfinished *StorageRestoreAloneUnfinished
	Run        StorageRestoreAloneRunState
}

// See the file header. Safe for concurrent use.
type StorageRestoreAloneRun struct {
	sidecar   *Sidecar
	callbacks *CallbackList[func()]
	// held by whoever works on the disk of a stopped restore, or restores (holdDisk)
	disk chan struct{}
	// what a stopped restore left, nil while nobody looked. Guarded by disk
	unfinished *StorageRestoreAloneUnfinished

	stateLock sync.Mutex
	closed    bool
	// how many keep it still
	stillCount int
	// ends what holds the disk, nil while nobody does
	endDisk context.CancelFunc
	running *storageRestoreAloneRunning
	state   StorageRestoreAloneRunState
	// the export of state.Export
	offer  *StorageImportOffer
	toldAt time.Time
}

// How often a run tells its progress.
const storageRestoreAloneProgressInterval = 200 * time.Millisecond

// A run with no restore under way.
func newStorageRestoreAloneRun(sidecar *Sidecar) *StorageRestoreAloneRun {
	return &StorageRestoreAloneRun{sidecar: sidecar, callbacks: NewCallbackList[func()](), disk: make(chan struct{}, 1)}
}

// This device's run, nil on a host that holds no store.
func (self *Sidecar) StorageRestoreAloneRun() *StorageRestoreAloneRun {
	storage := self.storageComponent()
	if storage == nil || !storage.holdsStores() {
		return nil
	}
	return storage.restoreRun
}

// Calls callback after each change of State, on the run's goroutine, until remove.
func (self *StorageRestoreAloneRun) AddCallback(callback func()) (remove func()) {
	callbackId := self.callbacks.Add(callback)
	return func() { self.callbacks.Remove(callbackId) }
}

// Calls everyone who watches the run.
func (self *StorageRestoreAloneRun) tell() {
	for _, callback := range self.callbacks.Get() {
		callback()
	}
}

// Where the run stands now.
func (self *StorageRestoreAloneRun) State() StorageRestoreAloneRunState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.state
}

// See StorageRestoreAloneStanding. While a restore runs its store is closed, and Phase is the one it began from.
func (self *StorageRestoreAloneRun) Standing(ctx context.Context) (*StorageRestoreAloneStanding, error) {
	standing := &StorageRestoreAloneStanding{Run: self.State()}
	if standing.Run.Act == StorageRestoreAloneActRestore {
		standing.Phase = standing.Run.Phase
		return standing, nil
	}
	var err error
	if standing.Phase, standing.Alone, err = self.sidecar.StorageRestoreAloneStatus(ctx); err != nil {
		return nil, err
	}
	if standing.Phase == StorageRestoreAloneStopped {
		if standing.Unfinished, err = self.stopped(ctx); err != nil {
			return nil, err
		}
	}
	return standing, nil
}

// Waits for the disk, until release. held is ctx, and ends too where the work has to (still).
func (self *StorageRestoreAloneRun) holdDisk(ctx context.Context) (held context.Context, release func(), err error) {
	select {
	case self.disk <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}
	held, cancel := context.WithCancel(ctx)
	release = func() {
		self.stateLock.Lock()
		self.endDisk = nil
		self.stateLock.Unlock()
		cancel()
		<-self.disk
	}
	self.stateLock.Lock()
	refused := self.closed || 0 < self.stillCount
	self.endDisk = cancel
	self.stateLock.Unlock()
	if refused {
		release()
		return nil, nil, ErrSidecarClosed
	}
	return held, release, nil
}

// What a stopped restore left, counted once. ErrStorageRecoveryAbsent where none stopped.
func (self *StorageRestoreAloneRun) stopped(ctx context.Context) (*StorageRestoreAloneUnfinished, error) {
	ctx, release, err := self.holdDisk(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if self.unfinished == nil {
		if self.unfinished, err = self.sidecar.StorageRestoreAloneUnfinished(ctx); err != nil {
			return nil, err
		}
	}
	return self.unfinished, nil
}

// Removes what a stopped restore wrote: see StorageRestoreAloneGiveUp. An export that was checked can be restored then.
func (self *StorageRestoreAloneRun) GiveUp(ctx context.Context, origin SidecarActOrigin) error {
	if self.State().Act == StorageRestoreAloneActRestore {
		return ErrStorageRestoreAloneRuns
	}
	ctx, release, err := self.holdDisk(ctx)
	if err != nil {
		return err
	}
	defer release()
	if self.State().Act == StorageRestoreAloneActRestore {
		// it began while this waited, and waits for the disk now
		return ErrStorageRestoreAloneRuns
	}
	self.unfinished = nil
	if err := self.sidecar.StorageRestoreAloneGiveUp(ctx, origin); err != nil {
		return err
	}
	self.gaveUp()
	return nil
}

// The checked export needs its whole room again, and what refused it for the stopped restore's sake is over.
func (self *StorageRestoreAloneRun) gaveUp() {
	self.stateLock.Lock()
	offer, export := self.offer, self.state.Export
	self.stateLock.Unlock()
	if offer != nil {
		renewed := *export
		if room, err := self.sidecar.storageRestoreAloneRoom(offer, 0); err == nil {
			renewed.Room = room
		}
		export = &renewed
	}
	self.stateLock.Lock()
	if self.offer == offer {
		self.state.Export = export
	}
	self.state.ErrAct, self.state.Err = StorageRestoreAloneActNone, nil
	self.stateLock.Unlock()
	self.tell()
}

// Checks the export in what the person picked, whole, and writes nothing: see StorageImport. It goes on after this returns.
func (self *StorageRestoreAloneRun) Check(folder StorageFolder, origin SidecarActOrigin) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		return err
	}
	return self.begin(StorageRestoreAloneActCheck, StorageRestoreAloneRunState{Act: StorageRestoreAloneActCheck}, func(ctx context.Context, running *storageRestoreAloneRunning) error {
		offer, err := self.sidecar.storageImport(ctx, folder, origin, self.progressOf(running))
		if err != nil {
			return err
		}
		export := self.exportOf(ctx, offer)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if ctx.Err() != nil || export == nil {
			// nobody waits for it any more
			offer.Reader.Close()
			return ErrStorageExportInvalid
		}
		self.offer, self.state.Export = offer, export
		return nil
	})
}

// Nil for an export not checked whole. A disk that doesn't say its room is no reason to refuse one: the restore looks again.
func (self *StorageRestoreAloneRun) exportOf(ctx context.Context, offer *StorageImportOffer) *StorageRestoreAloneExport {
	summary := offer.AloneSummary()
	if summary == nil {
		return nil
	}
	exportId, err := IdFromBytes(offer.Reader.Manifest().GetExportId())
	if err != nil {
		return nil
	}
	export := &StorageRestoreAloneExport{ExportId: exportId, Summary: summary, ByteCount: offer.Reader.ByteCount()}
	if export.Room, err = self.roomOf(ctx, offer); err != nil {
		export.Room = &StorageRestoreAloneRoom{NeedByteCount: export.ByteCount, FreeByteCount: -1}
	}
	export.AdmitsAt, export.LapsesAt = self.sidecar.StorageRestoreAloneTimes()
	return export
}

// The room that the restore needs and the room free, counting what a stopped restore already wrote.
func (self *StorageRestoreAloneRun) roomOf(ctx context.Context, offer *StorageImportOffer) (*StorageRestoreAloneRoom, error) {
	writtenByteCount := int64(0)
	switch unfinished, err := self.stopped(ctx); {
	case err == nil:
		writtenByteCount = unfinished.WrittenByteCount
	case !errors.Is(err, ErrStorageRecoveryAbsent):
		return nil, err
	}
	return self.sidecar.storageRestoreAloneRoom(offer, writtenByteCount)
}

// Restores the export that was checked last, by the person's 12 words: see StorageRestoreAlone. It goes on after this
// returns. The code is erased whatever happens.
func (self *StorageRestoreAloneRun) Restore(ctx context.Context, code *RecoveryCode, origin SidecarActOrigin) error {
	return self.RestoreExport(ctx, nil, code, origin)
}

// Restore where the person was shown the export of exportId, nil for whichever was checked last: their yes counts for
// that one alone, and ErrStorageRestoreAloneNoExport says that another check came between.
func (self *StorageRestoreAloneRun) RestoreExport(ctx context.Context, exportId *Id, code *RecoveryCode, origin SidecarActOrigin) error {
	if err := storageMigrateConfirmed(origin); err != nil {
		code.Erase()
		return err
	}
	phase, _, err := self.sidecar.StorageRestoreAloneStatus(ctx)
	if err != nil {
		code.Erase()
		return err
	}
	self.stateLock.Lock()
	offer, export := self.offer, self.state.Export
	self.stateLock.Unlock()
	if offer == nil || exportId != nil && export.ExportId != *exportId {
		code.Erase()
		return ErrStorageRestoreAloneNoExport
	}
	begun := StorageRestoreAloneRunState{Act: StorageRestoreAloneActRestore, Phase: phase, Export: export}
	err = self.begin(StorageRestoreAloneActRestore, begun, func(ctx context.Context, running *storageRestoreAloneRunning) error {
		ctx, release, err := self.holdDisk(ctx)
		if err != nil {
			code.Erase()
			return err
		}
		defer release()
		self.unfinished = nil
		offer.Progress = self.progressOf(running)
		_, err = self.sidecar.StorageRestoreAlone(ctx, offer, code, origin)
		if err == nil || errors.Is(err, ErrStorageRecoverUnfiled) {
			// restored: the words alone go on from here
			self.dropOffer(offer)
		}
		return err
	})
	if err != nil {
		code.Erase()
	}
	return err
}

// Begins act in the state begun, once what a check before it does has ended.
func (self *StorageRestoreAloneRun) begin(act StorageRestoreAloneAct, begun StorageRestoreAloneRunState, work func(ctx context.Context, running *storageRestoreAloneRunning) error) error {
	running := &storageRestoreAloneRunning{done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	running.cancel = cancel

	self.stateLock.Lock()
	previous := self.running
	refusal := error(nil)
	switch {
	case self.closed, 0 < self.stillCount:
		refusal = ErrSidecarClosed
	case self.state.Act == StorageRestoreAloneActRestore:
		refusal = ErrStorageRestoreAloneRuns
	case act == StorageRestoreAloneActRestore && self.offer == nil:
		// a check that began meanwhile took its place
		refusal = ErrStorageRestoreAloneNoExport
	}
	if refusal != nil {
		self.stateLock.Unlock()
		cancel()
		return refusal
	}
	var replaced *StorageImportOffer
	if act == StorageRestoreAloneActCheck {
		replaced, self.offer = self.offer, nil
	}
	self.running, self.state, self.toldAt = running, begun, time.Time{}
	self.stateLock.Unlock()

	if previous != nil {
		previous.cancel()
	}
	if replaced != nil {
		replaced.Reader.Close()
	}
	self.tell()
	go func() {
		defer cancel()
		if previous != nil {
			<-previous.done
		}
		err := work(ctx, running)
		if err != nil && ctx.Err() != nil && !errors.Is(err, context.Canceled) {
			// whatever the cut was read as
			err = errors.Join(ctx.Err(), err)
		}
		self.stateLock.Lock()
		if self.running == running {
			self.state.Act, self.state.Progress = StorageRestoreAloneActNone, StorageImportProgress{}
			if err != nil && ctx.Err() == nil {
				self.state.ErrAct, self.state.Err = act, err
			}
		}
		running.err = err
		var left *StorageImportOffer
		if running.letsGo {
			left, self.offer, self.state.Export = self.offer, nil, nil
		}
		close(running.done)
		self.stateLock.Unlock()
		if left != nil {
			left.Reader.Close()
		}
		self.tell()
	}()
	return nil
}

// The callback that keeps a running restore's progress and tells the watchers at most once an interval, and at the end.
func (self *StorageRestoreAloneRun) progressOf(running *storageRestoreAloneRunning) func(progress StorageImportProgress) {
	return func(progress StorageImportProgress) {
		now := self.sidecar.clock.Now()
		self.stateLock.Lock()
		isTold := self.running == running && (storageRestoreAloneProgressInterval <= now.Sub(self.toldAt) || progress.DoneByteCount == progress.TotalByteCount)
		if self.running == running {
			self.state.Progress = progress
		}
		if isTold {
			self.toldAt = now
		}
		self.stateLock.Unlock()
		if isTold {
			self.tell()
		}
	}
}

// Waits until what runs has ended, and answers how: nil at once for a run that does nothing.
func (self *StorageRestoreAloneRun) Wait(ctx context.Context) error {
	self.stateLock.Lock()
	running := self.running
	self.stateLock.Unlock()
	if running == nil {
		return nil
	}
	select {
	case <-running.done:
		return running.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Ends what runs, without waiting for it.
func (self *StorageRestoreAloneRun) Cancel() {
	self.stateLock.Lock()
	running := self.running
	self.stateLock.Unlock()
	if running != nil {
		running.cancel()
	}
}

// Ends what runs, a restore too, and lets go of the export: for a host whose files go with its page.
func (self *StorageRestoreAloneRun) End() {
	self.stateLock.Lock()
	if self.state.Act == StorageRestoreAloneActRestore {
		self.running.letsGo = true
		self.running.cancel()
		self.stateLock.Unlock()
		return
	}
	self.stateLock.Unlock()
	self.LetGo()
}

// Lets go of the export that was checked and ends a check, as the page that asked for it closes. A restore goes on.
func (self *StorageRestoreAloneRun) LetGo() {
	self.stateLock.Lock()
	if self.state.Act == StorageRestoreAloneActRestore {
		self.stateLock.Unlock()
		return
	}
	if self.running != nil {
		// with the lock held, so that a check that just ended keeps nothing
		self.running.cancel()
	}
	offer := self.offer
	self.offer, self.state = nil, StorageRestoreAloneRunState{}
	self.stateLock.Unlock()
	if offer != nil {
		offer.Reader.Close()
	}
	self.tell()
}

// Forgets the offer if it is still the current one, and closes its reader.
func (self *StorageRestoreAloneRun) dropOffer(offer *StorageImportOffer) {
	self.stateLock.Lock()
	if self.offer == offer {
		self.offer, self.state.Export = nil, nil
	}
	self.stateLock.Unlock()
	offer.Reader.Close()
}

// Ends what runs or works on the disk, and waits for it. Nothing begins until release. ended says whether anything did.
func (self *StorageRestoreAloneRun) still() (release func(), ended bool) {
	self.stateLock.Lock()
	self.stillCount += 1
	running := self.running
	ended = self.state.Act != StorageRestoreAloneActNone || self.endDisk != nil
	if running != nil {
		running.cancel()
	}
	if self.endDisk != nil {
		self.endDisk()
	}
	self.stateLock.Unlock()
	if running != nil {
		<-running.done
	}
	// whoever takes the disk from now on gives it back at once
	self.disk <- struct{}{}
	<-self.disk
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.stillCount -= 1
	}, ended
}

// The store is locked: what runs ends. Where the network ended here too, nothing of what was checked or counted stays for
// whoever signs in next.
func (self *StorageRestoreAloneRun) locked(networkEnded bool) {
	release, _ := self.still()
	defer release()
	if networkEnded {
		self.forget()
	}
}

// Lets go of the export and of what a stopped restore left. With the run still.
func (self *StorageRestoreAloneRun) forget() {
	self.disk <- struct{}{}
	self.unfinished = nil
	<-self.disk
	self.LetGo()
}

// Ends what runs, waits for it and lets the export go. Nothing begins after it.
func (self *StorageRestoreAloneRun) close() {
	self.stateLock.Lock()
	self.closed = true
	self.stateLock.Unlock()
	release, _ := self.still()
	defer release()
	self.forget()
}
