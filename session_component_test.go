//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// DESIGN-COMPUTE §24.10's caps row, at the end of the component that runs it: its checks end with it.

package sidecar

import "testing"

// A check that falls due as its component closes reads nothing: no close is left to end a read that nobody answers.
func TestSessionCheckDueAsItsComponentClosesReadsNothing(t *testing.T) {
	hold := newTestSessionHold(t)
	hold.status = &SessionStoreStatus{HolderId: Id{1}, DiskBytes: 1024 * 1024 * 1024 * 1024, FreeBytes: 512 * 1024 * 1024 * 1024}
	hold.arm()
	due := hold.clock.next(t, "at the start", hold.settings.HolderCheckDelay)
	// its timer has fired, so the close stops it no more
	due.stopped = true
	hold.component.close()
	due.function()
	if !hold.component.caps.awaited() {
		t.Error("a check read the store after its component closed")
	}
	for _, tick := range hold.clock.ticks {
		if !tick.stopped {
			t.Errorf("a check is armed in %s after the close", tick.delay)
		}
	}
}
