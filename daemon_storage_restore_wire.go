//go:build !ios_extension && !sidecar_http && !js

// The wire of a restore from an export over the daemon (daemon_storage_restore.go), for `ur storage restore` and for the page
// of a desktop app whose own process runs the services. Sizes, times and public ids; the words cross once per act.

package sidecar

import (
	"time"
)

// The methods.
const (
	DaemonMethodStorageRestoreStatus   = "storage.restore.status"
	DaemonMethodStorageRestoreCheck    = "storage.restore.check"
	DaemonMethodStorageRestoreStart    = "storage.restore.start"
	DaemonMethodStorageRestoreContinue = "storage.restore.continue"
	DaemonMethodStorageRestoreCancel   = "storage.restore.cancel"
	DaemonMethodStorageRestoreLetGo    = "storage.restore.let_go"
	DaemonMethodStorageRestoreGiveUp   = "storage.restore.give_up"
	DaemonMethodStorageRestoreStartNew = "storage.restore.start_new"
)

// start's refusal where no export was checked, or another one than the call names.
const DaemonStorageRestoreUnchecked = "unchecked"

// The params of status, cancel, let_go, give_up and start_new.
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
	Admitted     bool  `json:"admitted,omitempty"`
	NeedsNewCode bool  `json:"needs_new_code,omitempty"`
	Lapsed       bool  `json:"lapsed,omitempty"`
	AdmitsAtMs   int64 `json:"admits_at_ms,omitempty"`
	LapsesAtMs   int64 `json:"lapses_at_ms,omitempty"`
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

// A storage refusal as a reply carries it.
type DaemonStorageRefusal struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// Every method's reply: where the restore stands after the call, or why the call did nothing.
type DaemonStorageRestoreReply struct {
	Restore *DaemonStorageRestoreStatus `json:"restore,omitempty"`
	Refusal *DaemonStorageRefusal       `json:"refusal,omitempty"`
}

// The status of where a restore stands. InUse is the daemon's to add.
func newDaemonStorageRestoreStatus(standing *StorageRestoreAloneStanding) *DaemonStorageRestoreStatus {
	state := standing.Run
	status := &DaemonStorageRestoreStatus{
		Phase: standing.Phase, Act: state.Act, DoneByteCount: state.Progress.DoneByteCount, TotalByteCount: state.Progress.TotalByteCount,
		Reason: StorageRestoreAloneReasonOf(state.Err), ReasonAct: state.ErrAct, Export: newDaemonStorageRestoreExport(state.Export),
	}
	if alone := standing.Alone; alone != nil {
		status.Admitted, status.NeedsNewCode, status.Lapsed = alone.Admitted, alone.NeedsNewCode, alone.Lapsed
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
	return status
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

// Where the restore stands as the core has it. An error in it is only a StorageRestoreAloneRefused.
func (self *DaemonStorageRestoreStatus) Standing() *StorageRestoreAloneStanding {
	standing := &StorageRestoreAloneStanding{Phase: self.Phase, Run: StorageRestoreAloneRunState{
		Act: self.Act, Progress: StorageImportProgress{DoneByteCount: self.DoneByteCount, TotalByteCount: self.TotalByteCount},
		Export: self.Export.export(), ErrAct: self.ReasonAct, Err: storageRestoreAloneRefusedOf(self.Reason),
	}}
	switch self.Phase {
	case StorageRestoreAloneLocked:
		standing.Alone = &StorageAloneStatus{Locked: true, Admitted: self.Admitted, NeedsNewCode: self.NeedsNewCode, Lapsed: self.Lapsed}
		if self.AdmitsAtMs != 0 && self.LapsesAtMs != 0 {
			admitsAt, lapsesAt := time.UnixMilli(self.AdmitsAtMs), time.UnixMilli(self.LapsesAtMs)
			standing.Alone.AdmitsAt, standing.Alone.LapsesAt = &admitsAt, &lapsesAt
		}
	case StorageRestoreAloneStopped:
		standing.Unfinished = &StorageRestoreAloneUnfinished{WrittenByteCount: self.StoppedByteCount}
		if self.StoppedExportTimeMs != 0 {
			standing.Unfinished.ExportTime = time.UnixMilli(self.StoppedExportTimeMs)
		}
	}
	return standing
}

// Why the call did nothing, nil where it did what it was for: a StorageRestoreAloneRefused.
func (self *DaemonStorageRestoreReply) Err() error {
	switch {
	case self.Refusal == nil:
		return nil
	case self.Refusal.Code == DaemonStorageRestoreUnchecked:
		// the daemon was started again since the check: the export is checked anew
		return storageRestoreAloneRefusedOf(StorageRestoreAloneReasonRetry)
	}
	return storageRestoreAloneRefusedOf(self.Refusal.Code)
}

// The export as an app in the same process reads it, nil where none was checked.
func (self *DaemonStorageRestoreExport) export() *StorageRestoreAloneExport {
	if self == nil {
		return nil
	}
	export := &StorageRestoreAloneExport{
		ExportId: self.ExportId, ByteCount: self.ByteCount,
		Summary:  &StorageImportAloneSummary{Time: time.UnixMilli(self.TimeMs), MemberCount: self.MemberCount, HasCode: self.HasCode},
		Room:     &StorageRestoreAloneRoom{NeedByteCount: self.NeedByteCount, FreeByteCount: self.FreeByteCount},
		AdmitsAt: time.UnixMilli(self.AdmitsAtMs), LapsesAt: time.UnixMilli(self.LapsesAtMs),
	}
	for _, device := range self.Devices {
		export.Summary.Devices = append(export.Summary.Devices, &StorageImportAloneDevice{
			SidecarId: device.SidecarId, AdmittedTime: time.UnixMilli(device.AdmittedMs), Ephemeral: device.Ephemeral, Tagged: device.Tagged,
		})
	}
	return export
}
