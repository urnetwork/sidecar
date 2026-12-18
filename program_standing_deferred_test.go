//go:build !ios_extension && !sidecar_http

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
