//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"
)

// What a page reads over the daemon is what it reads of a core in its own process, whatever stands.
func TestARestoresStandingCrossesTheDaemonWhole(t *testing.T) {
	at := func(hours int) time.Time {
		return time.UnixMilli(1_790_000_000_000).Add(time.Duration(hours) * time.Hour)
	}
	admitsAt, lapsesAt := at(72), at(168)
	export := &StorageRestoreAloneExport{
		ExportId: NewId(), ByteCount: 900,
		Summary: &StorageImportAloneSummary{Time: at(-1), MemberCount: 1, HasCode: true, Devices: []*StorageImportAloneDevice{
			{SidecarId: NewId(), AdmittedTime: at(-50)}, {SidecarId: NewId(), AdmittedTime: at(-2), Ephemeral: true, Tagged: true},
		}},
		Room:     &StorageRestoreAloneRoom{NeedByteCount: 700, FreeByteCount: -1},
		AdmitsAt: admitsAt, LapsesAt: lapsesAt,
	}
	for name, standing := range map[string]*StorageRestoreAloneStanding{
		"nothing": {},
		"ready":   {Phase: StorageRestoreAloneReady, Run: StorageRestoreAloneRunState{Export: export}},
		"a check that failed": {Phase: StorageRestoreAloneReady, Run: StorageRestoreAloneRunState{
			ErrAct: StorageRestoreAloneActCheck, Err: storageRestoreAloneRefusedOf(StorageRestoreAloneReasonFiles),
		}},
		"a restore that runs": {Phase: StorageRestoreAloneReady, Run: StorageRestoreAloneRunState{
			Act: StorageRestoreAloneActRestore, Progress: StorageImportProgress{DoneByteCount: 3, TotalByteCount: 700}, Export: export,
		}},
		"stopped":                {Phase: StorageRestoreAloneStopped, Unfinished: &StorageRestoreAloneUnfinished{ExportTime: at(-1), WrittenByteCount: 5}},
		"stopped, no time known": {Phase: StorageRestoreAloneStopped, Unfinished: &StorageRestoreAloneUnfinished{WrittenByteCount: 5}},
		"unfiled":                {Phase: StorageRestoreAloneLocked, Alone: &StorageAloneStatus{Locked: true}},
		"waiting":                {Phase: StorageRestoreAloneLocked, Alone: &StorageAloneStatus{Locked: true, AdmitsAt: &admitsAt, LapsesAt: &lapsesAt}},
		"lapsed":                 {Phase: StorageRestoreAloneLocked, Alone: &StorageAloneStatus{Locked: true, Lapsed: true}},
		"admitted":               {Phase: StorageRestoreAloneLocked, Alone: &StorageAloneStatus{Locked: true, Admitted: true}},
		"a new code is left":     {Phase: StorageRestoreAloneLocked, Alone: &StorageAloneStatus{Locked: true, Admitted: true, NeedsNewCode: true}},
	} {
		encoded, err := json.Marshal(newDaemonStorageRestoreStatus(standing))
		if err != nil {
			t.Fatal(err)
		}
		status := &DaemonStorageRestoreStatus{}
		if err := json.Unmarshal(encoded, status); err != nil {
			t.Fatal(err)
		}
		if read := status.Standing(); !reflect.DeepEqual(read, standing) {
			t.Errorf("%s: read as %+v from %s", name, read, encoded)
		}
	}
}

// A refusal is the reason that the core has for it, and nothing for a call that did what it was for.
func TestARestoresRefusalCrossesTheDaemonAsItsReason(t *testing.T) {
	if err := (&DaemonStorageRestoreReply{}).Err(); err != nil {
		t.Fatalf("a call that worked: %v", err)
	}
	for code, want := range map[string]string{
		StorageRestoreAloneReasonWordsOther: StorageRestoreAloneReasonWordsOther,
		StorageRestoreAloneReasonNoRoom:     StorageRestoreAloneReasonNoRoom,
		DaemonStorageRestoreUnchecked:       StorageRestoreAloneReasonRetry,
	} {
		err := (&DaemonStorageRestoreReply{Refusal: &DaemonStorageRefusal{Code: code}}).Err()
		var refused *StorageRestoreAloneRefused
		if !errors.As(err, &refused) || StorageRestoreAloneReasonOf(err) != want {
			t.Errorf("%s: %v", code, err)
		}
	}
}
