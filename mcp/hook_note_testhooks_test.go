//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"runtime"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon that stops while it takes a note, before it counted anything or after it did and before the note's file is
// gone, counts it once: the next daemon takes the note that stands.
func TestHookNoteOfAStoppedDaemonIsCountedOnce(t *testing.T) {
	for _, barrier := range []string{"hook.notes.read", "hook.notes.counted"} {
		env := newHookNoteTestEnv(t)
		claude, runId := env.startedSession("s1")
		if err := claude.SessionEnd("s1", "exit"); err != nil {
			t.Fatal(err)
		}
		env.miss(claude, claude.ToolPayload("s1", false, "WebFetch", map[string]any{"url": "https://example.com/"}))
		reached := false
		sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name, key string) {
			if name == barrier && key == env.networkId.String() {
				reached = true
				// nothing after the barrier runs, as in a process that is gone
				runtime.Goexit()
			}
		}})
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			env.server.Binder().TakeHookNotes(context.Background(), env.network)
		}()
		<-stopped
		sidecar.SetTestHooks(nil)
		if left := env.left(); !reached || len(left) != 1 {
			t.Fatalf("%s: reached %t, and the notes %v stand", barrier, reached, left)
		}
		if counted := env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent); counted != (barrier == "hook.notes.counted") {
			t.Errorf("%s: the stopped daemon counted: %t", barrier, counted)
		}
		env.startAgain()
		env.startAgain()
		env.checkMissed(runId, "missed_event")
		if left := env.left(); len(left) != 0 {
			t.Errorf("%s: a counted note stands: %v", barrier, left)
		}
		if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 2 {
			t.Errorf("%s: %d coverages", barrier, len(coverages))
		}
	}
}
