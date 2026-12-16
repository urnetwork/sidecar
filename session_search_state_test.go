//go:build !ios_extension && !sidecar_http && !js

// Verifies query snapshots against changes in the complete flag independently of entry revisions.

package sidecar

import (
	"errors"
	"testing"
)

// A failed sync withdraws the snapshot even if no entry changed.
func TestSessionSearchRejectsAnIncompleteLogAtTheSameRevision(t *testing.T) {
	vault := NewId()
	log := &recordReadLog{logId: vault, complete: true}
	reader := &RecordReader{logs: map[Id]*recordReadLog{vault: log}}
	snapshot := sessionSearchSnapshot{sessionSearchWitness: sessionSearchWitness{log: log, revision: log.searchRevision}}
	scope := sessionSearchScope{vault: vault}
	run := &sessionSearchRun{}
	remaining := 1

	if _, _, err := snapshot.readRun(t.Context(), reader, run, sessionSearchRetention{}, &remaining); err != nil || !snapshot.valid(reader, scope) {
		t.Fatalf("complete snapshot was unavailable: %v", err)
	}

	// Sync can fail after marking the log incomplete before any change advances the search revision.
	log.syncLock.Lock()
	reader.stateLock.Lock()
	log.complete = false
	reader.stateLock.Unlock()
	log.syncLock.Unlock()

	if _, _, err := snapshot.readRun(t.Context(), reader, run, sessionSearchRetention{}, &remaining); !errors.Is(err, errSessionSearchSnapshot) {
		t.Fatalf("reading an incomplete snapshot returned %v", err)
	}
	if snapshot.valid(reader, scope) {
		t.Fatal("an incomplete snapshot kept its publication authority")
	}
}
