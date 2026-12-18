//go:build !ios_extension && !sidecar_http

// Check the mailbox threshold for a larger indexer and the fallback when that shape is unavailable.
package sidecar

import (
	"testing"
)

// The indexer starts on cpu-1, and the setup offers cpu-2s, the step up, to a network past 5 mailboxes (§48.14).
func TestEnclaveIndexerShapeStepsUpPastFiveMailboxes(t *testing.T) {
	cases := []struct {
		mailboxCount int
		shapeId      string
		stepUp       bool
	}{
		{mailboxCount: 0, shapeId: "cpu-1"},
		{mailboxCount: 1, shapeId: "cpu-1"},
		{mailboxCount: 5, shapeId: "cpu-1"},
		{mailboxCount: 6, shapeId: "cpu-2s", stepUp: true},
		{mailboxCount: 40, shapeId: "cpu-2s", stepUp: true},
	}
	for _, c := range cases {
		offer := EnclaveIndexerShapeFor(nil, c.mailboxCount)
		if offer.ShapeId != c.shapeId || offer.StepUp != c.stepUp {
			t.Errorf("%d mailboxes: %+v", c.mailboxCount, offer)
		}
	}
	settings := DefaultEnclaveIndexerShapeSettings()
	settings.StepUpShapeId = ""
	if offer := EnclaveIndexerShapeFor(settings, 40); offer.ShapeId != "cpu-1" || offer.StepUp {
		t.Errorf("no step up: %+v", offer)
	}
}
