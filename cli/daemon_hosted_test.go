package main

import (
	"context"
	"testing"
)

// A signal ends the daemon, and its open runs' coverage is still sealed by Sidecars that run, once, and then their records
// sent, once, before they stop. Without a signal they run on, so each sends its record and releases its claims as it is
// closed. Either way what the daemon hosts is closed last, once, while the instance's lock is held.
func TestDaemonSealsRunsBeforeItsSidecarsStop(t *testing.T) {
	for _, signalled := range []bool{true, false} {
		ctx, signal := context.WithCancel(t.Context())
		hosted := newUrDaemonHosted(ctx)
		sealed := 0
		hosted.sealRuns = func() {
			sealed += 1
			if err := hosted.ctx.Err(); err != nil {
				t.Errorf("signalled %v: the runs are sealed by stopped sidecars: %v", signalled, err)
			}
		}
		flushed := 0
		hosted.flushRecords = func() {
			flushed += 1
			if err := hosted.ctx.Err(); err != nil || sealed != 1 {
				t.Errorf("signalled %v: the records are sent after %d seals by sidecars that ended with %v", signalled, sealed, err)
			}
		}
		closed := 0
		hosted.closeHosted = func() {
			closed += 1
			if stopped := hosted.ctx.Err() != nil; sealed != 1 || stopped != signalled {
				t.Errorf("signalled %v: what the daemon hosts is closed after %d seals, its context ended %v", signalled, sealed, stopped)
			}
		}
		if signalled {
			signal()
		}
		if err := hosted.ctx.Err(); err != nil {
			t.Errorf("signalled %v: the sidecars stopped before the runs were sealed: %v", signalled, err)
		}
		// under the lock, and again as the daemon returns
		hosted.end()
		hosted.end()
		if sealed != 1 {
			t.Errorf("signalled %v: the runs were sealed %d times", signalled, sealed)
		}
		if closed != 1 {
			t.Errorf("signalled %v: what the daemon hosts was closed %d times", signalled, closed)
		}
		if sent := flushed == 1; sent != signalled || 1 < flushed {
			t.Errorf("signalled %v: the records were sent %d times", signalled, flushed)
		}
		if stopped := hosted.ctx.Err() != nil; stopped != signalled {
			t.Errorf("signalled %v: the sidecars stopped is %v", signalled, stopped)
		}
		hosted.stop()
		if hosted.ctx.Err() == nil {
			t.Errorf("signalled %v: the sidecars run on after the daemon", signalled)
		}
		signal()
	}
}
