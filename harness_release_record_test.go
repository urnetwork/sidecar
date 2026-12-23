//go:build !ios_extension && !sidecar_http && !js

// The proofs of a release over the device's own record: a run whose entries still wait to be sent, and one that
// recorded nothing.

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The list of held versions is asked for a moment after a run wrote. It sends what the run recorded before it reads,
// and a run with nothing recorded does not end it.
func TestHarnessReleaseReadsARunJustRecorded(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	written, silent := testSessionRun(), testSessionRun()
	written.Tainted = true
	world.journalNodes(written, testSessionMessage("ask", "", "user", "Put it in the note."))
	vault, sessions := world.world.vaultId, world.record.SessionReader()
	if _, err := sessions.Open(t.Context(), vault, written.RunId); !errors.Is(err, sidecar.ErrSessionRunUnknown) {
		t.Fatalf("the run's entries were sent before the list asked for them: %v", err)
	}
	files := []*sidecar.RunFile{}
	for _, run := range []*sidecar.SessionRun{silent, written} {
		files = append(files, &sidecar.RunFile{RunId: run.RunId, NativeHarness: true, Tainted: true, TaintReasons: []sidecar.RunTaintReason{sidecar.RunTaintUntrustedData}})
	}
	proven, err := world.record.HarnessReleaseWritesForTest(t.Context(), vault, world.world.memberId, world.device.sidecarId, files)
	if err != nil || proven != 0 {
		t.Fatalf("two runs that wrote no file prove %d writes, %v", proven, err)
	}
	if view, err := sessions.Open(t.Context(), vault, written.RunId); err != nil || len(view.Nodes) != 1 {
		t.Fatalf("the list read the run without what it had just recorded: %v", err)
	}
	if _, err := sessions.Open(t.Context(), vault, silent.RunId); !errors.Is(err, sidecar.ErrSessionRunUnknown) {
		t.Fatalf("the run that recorded nothing reads as %v", err)
	}
}
