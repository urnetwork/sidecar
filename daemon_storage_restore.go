//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's methods for a restore from an export by a person who has no other device left (storage_recover_alone_act.go),
// as `ur storage restore` sends them. The daemon runs it, so a command that ends leaves it running, and the next one finds it
// (storage_recover_alone_run.go):
//
//	storage.restore.status    plain: where the restore stands, what runs and how far it is, the export that was checked, and
//	                          what a stopped one left. Every method answers this
//	storage.restore.check     Confirm: {dir}, an absolute directory. Starts the check of the export there and answers at once
//	storage.restore.start     Confirm: {export_id, words}. Starts the restore of the export that was checked, which export_id
//	                          names, so that a person's yes counts for the one they were shown. Answers at once
//	storage.restore.continue  Confirm: {words}, entered again: files what a stop left unfiled, or, once this device is let in,
//	                          opens the store and removes every other device. Answers at its end
//	storage.restore.cancel    Confirm: ends what runs. A restore stops, and goes on with the same export and start
//	storage.restore.give_up   Confirm: removes what a stopped restore wrote, and nothing else
//	storage.restore.start_new Confirm: the person restores no export here after all, so a device that signed in for one
//	                          (SidecarEnrollCredential.HoldsStart) starts new storage as any other
//
// The acts are the person's (D-CORE-13), as storage.import's. A refusal is an answer: {refusal: {code}} with a
// StorageRestoreAloneReason or DaemonStorageRestoreUnchecked, and for what ran, reason and reason_act in the status. The words are cleared with the request
// that carried them, and no reply, error or log line holds one.

package sidecar

import (
	"context"
	"errors"
)

// The methods.
const (
	DaemonMethodStorageRestoreStatus   = "storage.restore.status"
	DaemonMethodStorageRestoreCheck    = "storage.restore.check"
	DaemonMethodStorageRestoreStart    = "storage.restore.start"
	DaemonMethodStorageRestoreContinue = "storage.restore.continue"
	DaemonMethodStorageRestoreCancel   = "storage.restore.cancel"
	DaemonMethodStorageRestoreGiveUp   = "storage.restore.give_up"
	DaemonMethodStorageRestoreStartNew = "storage.restore.start_new"
)

// start's refusal where no export was checked, or another one than the call names.
const DaemonStorageRestoreUnchecked = "unchecked"

// The params of status, cancel, give_up and start_new.
type DaemonStorageRestoreParams struct {
	Network string `json:"network,omitempty"`
}

// start's params, and continue's, which names no export: the code's 12 words as one text, in base64 as json carries bytes,
// so that they can be cleared.
type DaemonStorageRestoreWordsParams struct {
	Network  string `json:"network,omitempty"`
	ExportId *Id    `json:"export_id,omitempty"`
	Words    []byte `json:"words"`
}

// Marks params that carry a secret.
func (self *DaemonStorageRestoreWordsParams) daemonSecret() {}

// One device that an export knows.
type DaemonStorageRestoreDevice struct {
	SidecarId  Id    `json:"sidecar_id"`
	AdmittedMs int64 `json:"admitted_ms"`
	Ephemeral  bool  `json:"ephemeral,omitempty"`
	Tagged     bool  `json:"tagged,omitempty"`
}

// The export that was checked.
type DaemonStorageRestoreExport struct {
	ExportId    Id                            `json:"export_id"`
	TimeMs      int64                         `json:"time_ms"`
	ByteCount   int64                         `json:"byte_count"`
	Devices     []*DaemonStorageRestoreDevice `json:"devices"`
	MemberCount int                           `json:"member_count"`
	HasCode     bool                          `json:"has_code"`
	// what the restore still writes, and what the disk has free, -1 where it doesn't say
	NeedByteCount int64 `json:"need_byte_count"`
	FreeByteCount int64 `json:"free_byte_count"`
	// if it is restored now: from when this device may be let in, and the time by which the daemon has to have run once
	// after that
	AdmitsAtMs int64 `json:"admits_at_ms"`
	LapsesAtMs int64 `json:"lapses_at_ms"`
}

// Where a restore stands, by the phases of StorageRestoreAloneStatus.
type DaemonStorageRestoreStatus struct {
	Phase StorageRestoreAlonePhase `json:"phase"`
	// with no phase: this device is known to have no empty store of its own. Without it, its store isn't read yet: the
	// store opens a while after the sign-in, and an act closes it for its time
	InUse bool `json:"in_use,omitempty"`
	// with the phase locked
	Admitted   bool  `json:"admitted,omitempty"`
	Lapsed     bool  `json:"lapsed,omitempty"`
	AdmitsAtMs int64 `json:"admits_at_ms,omitempty"`
	LapsesAtMs int64 `json:"lapses_at_ms,omitempty"`
	// with the phase stopped: when the export was made that goes on with it, and what a give-up removes
	StoppedExportTimeMs int64 `json:"stopped_export_time_ms,omitempty"`
	StoppedByteCount    int64 `json:"stopped_byte_count,omitempty"`
	// what runs, and how far it is
	Act            StorageRestoreAloneAct `json:"act,omitempty"`
	DoneByteCount  int64                  `json:"done_byte_count,omitempty"`
	TotalByteCount int64                  `json:"total_byte_count,omitempty"`
	// why the last act that ran did nothing
	Reason    string                      `json:"reason,omitempty"`
	ReasonAct StorageRestoreAloneAct      `json:"reason_act,omitempty"`
	Export    *DaemonStorageRestoreExport `json:"export,omitempty"`
}

// Every method's reply: where the restore stands after the call, or why the call did nothing.
type DaemonStorageRestoreReply struct {
	Restore *DaemonStorageRestoreStatus `json:"restore,omitempty"`
	Refusal *DaemonStorageRefusal       `json:"refusal,omitempty"`
}

// The restore's methods on daemon.
func DaemonStorageRestoreMethods(daemon *Daemon) []*DaemonMethod {
	jobs := daemonStorageJobsOf(daemon)
	// act refuses with an error, and the status is its answer otherwise
	method := func(name string, confirm bool, act func(ctx context.Context, call *DaemonCall) error) *DaemonMethod {
		return &DaemonMethod{Name: name, Network: true, Confirm: confirm, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if call.Sidecar == nil {
				return nil, ErrSidecarNoIdentity
			}
			err := act(ctx, call)
			if errors.Is(err, errDaemonStorageParams) || errors.Is(err, errDaemonStorageRestoreWords) {
				return nil, err
			}
			reply := &DaemonStorageRestoreReply{}
			if errors.Is(err, ErrStorageRestoreAloneNoExport) {
				reply.Refusal = &DaemonStorageRefusal{Code: DaemonStorageRestoreUnchecked}
			} else if err != nil {
				reply.Refusal = &DaemonStorageRefusal{Code: StorageRestoreAloneReasonOf(err)}
			}
			reply.Restore, err = daemonStorageRestoreStatus(ctx, call.Sidecar)
			return reply, err
		}}
	}
	plain := func(act func(ctx context.Context, call *DaemonCall) error) func(ctx context.Context, call *DaemonCall) error {
		return func(ctx context.Context, call *DaemonCall) error {
			if err := decodeDaemonStorageParams(call, &DaemonStorageRestoreParams{}); err != nil {
				return err
			}
			return act(ctx, call)
		}
	}
	return []*DaemonMethod{
		method(DaemonMethodStorageRestoreStatus, false, plain(func(ctx context.Context, call *DaemonCall) error { return nil })),
		method(DaemonMethodStorageRestoreCheck, true, jobs.checkRestore),
		method(DaemonMethodStorageRestoreStart, true, jobs.startRestore),
		method(DaemonMethodStorageRestoreContinue, true, func(ctx context.Context, call *DaemonCall) error {
			_, code, err := daemonStorageRestoreCode(call)
			if err != nil {
				return err
			}
			defer code.Erase()
			var check SidecarPresenceCheck
			if provider := daemon.PresenceProvider(); provider != nil {
				check = newPresencePromptWithin(ctx, call.Sidecar, provider)
			}
			_, err = call.Sidecar.StorageRestoreAloneGoOn(ctx, code, daemonStorageOrigin(call), check)
			return err
		}),
		method(DaemonMethodStorageRestoreCancel, true, plain(func(ctx context.Context, call *DaemonCall) error {
			run := call.Sidecar.StorageRestoreAloneRun()
			if run == nil {
				return ErrStorageStoreUnreachable
			}
			run.Cancel()
			// the status then says what it left
			run.Wait(ctx)
			return nil
		})),
		method(DaemonMethodStorageRestoreGiveUp, true, plain(func(ctx context.Context, call *DaemonCall) error {
			run := call.Sidecar.StorageRestoreAloneRun()
			if run == nil {
				return ErrStorageStoreUnreachable
			}
			return run.GiveUp(ctx, daemonStorageOrigin(call))
		})),
		method(DaemonMethodStorageRestoreStartNew, true, plain(func(ctx context.Context, call *DaemonCall) error {
			return call.Sidecar.ReleaseNetworkStart(daemonStorageOrigin(call))
		})),
	}
}

// Words that are no recovery code. Which one was wrong is not said.
var errDaemonStorageRestoreWords = errors.New("a restore takes the code's 12 words")

// The export and the code of a call, whose words are cleared with it.
func daemonStorageRestoreCode(call *DaemonCall) (*Id, *RecoveryCode, error) {
	defer clear(call.Params)
	params := &DaemonStorageRestoreWordsParams{}
	defer func() { clear(params.Words) }()
	if err := harnessDaemonParams(call, params); err != nil || len(params.Words) == 0 {
		return nil, nil, errDaemonStorageRestoreWords
	}
	code, err := ParseRecoveryCode(string(params.Words))
	if err != nil {
		return nil, nil, errDaemonStorageRestoreWords
	}
	return params.ExportId, code, nil
}

// storage.restore.check.
func (self *daemonStorageJobs) checkRestore(ctx context.Context, call *DaemonCall) error {
	params := &DaemonStorageFolderParams{}
	if err := decodeDaemonStorageParams(call, params); err != nil {
		return err
	}
	dir, err := daemonStorageDir(params.Dir)
	if err != nil {
		return err
	}
	run := call.Sidecar.StorageRestoreAloneRun()
	if run == nil {
		return ErrStorageStoreUnreachable
	}
	folder, err := self.newFolder(dir)
	if err != nil {
		return err
	}
	if err := run.Check(folder, daemonStorageOrigin(call)); err != nil {
		return err
	}
	self.holdRestore(run)
	return nil
}

// storage.restore.start.
func (self *daemonStorageJobs) startRestore(ctx context.Context, call *DaemonCall) error {
	exportId, code, err := daemonStorageRestoreCode(call)
	if err != nil {
		return err
	}
	if exportId == nil {
		code.Erase()
		return errDaemonStorageParams
	}
	run := call.Sidecar.StorageRestoreAloneRun()
	if run == nil {
		code.Erase()
		return ErrStorageStoreUnreachable
	}
	if err := run.RestoreExport(ctx, exportId, code, daemonStorageOrigin(call)); err != nil {
		return err
	}
	self.holdRestore(run)
	return nil
}

// Keeps the daemon from idling out until what run does has ended.
func (self *daemonStorageJobs) holdRestore(run *StorageRestoreAloneRun) {
	self.stateLock.Lock()
	self.restoreCount += 1
	self.stateLock.Unlock()
	self.group.Add(1)
	go func() {
		defer self.group.Done()
		run.Wait(self.ctx)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.restoreCount -= 1
	}()
}

// Where the restore of running's store stands.
func daemonStorageRestoreStatus(ctx context.Context, running *Sidecar) (*DaemonStorageRestoreStatus, error) {
	run := running.StorageRestoreAloneRun()
	if run == nil {
		return &DaemonStorageRestoreStatus{InUse: running.holdsNoEmptyStore()}, nil
	}
	standing, err := run.Standing(ctx)
	if errors.Is(err, ErrStorageStoreUnreachable) {
		// not open yet, or an act has it
		standing = &StorageRestoreAloneStanding{Run: run.State()}
	} else if err != nil {
		return nil, err
	}
	state := standing.Run
	status := &DaemonStorageRestoreStatus{
		Phase: standing.Phase, Act: state.Act, DoneByteCount: state.Progress.DoneByteCount, TotalByteCount: state.Progress.TotalByteCount,
		Reason: StorageRestoreAloneReasonOf(state.Err), ReasonAct: state.ErrAct, Export: newDaemonStorageRestoreExport(state.Export),
	}
	if standing.Phase == StorageRestoreAloneNone {
		status.InUse = running.holdsNoEmptyStore()
	}
	if alone := standing.Alone; alone != nil {
		status.Admitted, status.Lapsed = alone.Admitted, alone.Lapsed
		if alone.AdmitsAt != nil && alone.LapsesAt != nil {
			status.AdmitsAtMs, status.LapsesAtMs = alone.AdmitsAt.UnixMilli(), alone.LapsesAt.UnixMilli()
		}
	}
	if unfinished := standing.Unfinished; unfinished != nil {
		status.StoppedByteCount = unfinished.WrittenByteCount
		if !unfinished.ExportTime.IsZero() {
			status.StoppedExportTimeMs = unfinished.ExportTime.UnixMilli()
		}
	}
	return status, nil
}

// Whether it is known that this device has no empty store of its own: the network keeps its storage elsewhere, or its log
// stands or was asked for here. False while the plan, the store or the log isn't read yet.
func (self *Sidecar) holdsNoEmptyStore() bool {
	mode, holderId, _ := self.knownStorageModeAndHolder()
	identity := self.currentIdentity()
	switch {
	case mode == "" || identity == nil:
		return false
	case mode != StorageModeIsland, holderId != nil && *holderId != identity.SidecarId, self.NetworkStart() == SidecarNetworkStartAsked:
		return true
	}
	_, err := self.Anchor()
	return err == nil
}

// The wire form of an export that storage can be restored from, or nil.
func newDaemonStorageRestoreExport(export *StorageRestoreAloneExport) *DaemonStorageRestoreExport {
	if export == nil {
		return nil
	}
	answer := &DaemonStorageRestoreExport{
		ExportId: export.ExportId, TimeMs: export.Summary.Time.UnixMilli(), ByteCount: export.ByteCount, Devices: []*DaemonStorageRestoreDevice{},
		MemberCount: export.Summary.MemberCount, HasCode: export.Summary.HasCode,
		NeedByteCount: export.Room.NeedByteCount, FreeByteCount: export.Room.FreeByteCount,
		AdmitsAtMs: export.AdmitsAt.UnixMilli(), LapsesAtMs: export.LapsesAt.UnixMilli(),
	}
	for _, device := range export.Summary.Devices {
		answer.Devices = append(answer.Devices, &DaemonStorageRestoreDevice{
			SidecarId: device.SidecarId, AdmittedMs: device.AdmittedTime.UnixMilli(), Ephemeral: device.Ephemeral, Tagged: device.Tagged,
		})
	}
	return answer
}
