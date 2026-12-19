//go:build !ios_extension && !sidecar_http

// Verify that the native run preserves the signed schedule origin through approval.
package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A restart reads the scheduled origin from the native file. Reusing
// an earlier interactive run id must not discard that restriction.
func TestScheduledOriginSurvivesNativeRun(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	args := &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: runs}
	ctx := context.WithValue(t.Context(), approvalScheduleContextKey{}, args.RunId)
	run, err := NewHarnessRun(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	file, err := runs.Get(run.Id())
	if err != nil || !file.Scheduled || !file.NativeHarness {
		t.Fatal(file, err)
	}
	if _, err := NewHarnessRun(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	file, err = runs.Get(run.Id())
	if err != nil || !file.Scheduled {
		t.Fatal(file, err)
	}
	args.RunId = NewId()
	if _, err := NewHarnessRun(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHarnessRun(ctx, args); !errors.Is(err, ErrHarnessRunInvalid) {
		t.Fatal(err)
	}
}
