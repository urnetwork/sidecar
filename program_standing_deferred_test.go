//go:build !ios_extension && !sidecar_http

// The scheduled approval fixture uses signed journal entries. A synchronized
// envelope alone cannot prove a run's origin.
package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
)

// A fresh sync authenticates headers. The scheduler still needs the selected bodies.
func TestProgramStandingDeferredRoot(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	sidecar.CheckScheduledJournalForTest(t, world.record, world.journal, testOpenProgramStore(t, world.record))
}

// A scheduled run in a store that takes no push still has its standing approval: what it may do without a question, a
// fetch from an approved host among it, goes on until the network pays (PAY-3; DESIGN-COMPUTE 29.10, 48.11).
func TestProgramStandingUnpushedRoot(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	sidecar.CheckScheduledUnpushedRootForTest(t, world.record, world.journal, testOpenProgramStore(t, world.record), func(refused bool) {
		world.device.tap.setRepoRefused(world.world.vaultId, refused)
	})
}
