//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"slices"
)

// The programs with a schedule in state active over one synced view of the vault, in id order: what every reader that
// starts a scheduled run goes on from, before it asks whose runner it is.
func ProgramSchedulesActiveForTest(ctx context.Context, record *SidecarRecord, store *ProgramStore) ([]Id, error) {
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		return nil, err
	}
	programIds := []Id{}
	for _, head := range view.history.heads {
		if head.body.GetState() == programScheduleStateActive {
			programIds = append(programIds, recordIdOf(head.body.GetProgramId()))
		}
	}
	slices.SortFunc(programIds, Id.Cmp)
	return programIds, nil
}
