//go:build !ios_extension && !sidecar_http && !js

// A reviewed provider version covers a scheduled model without changing personal acknowledgments.
package sidecar

import (
	"errors"
	"testing"
	"time"
)

// Unlike an ordinary acknowledgment, a standing disclosure applies to
// only the approved version and selected model. It changes no personal
// acknowledgment, and a later grace period cannot expand its scope.
func TestScheduledDisclosureExactVersion(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	run := testScheduledOrigin().origin()
	ctx := run.modelContext(t.Context(), "provider/model")
	if err := world.check.Require(ctx, "inference:engy", ""); err != nil {
		t.Fatal(err)
	}
	if err := world.check.Require(t.Context(), "inference:engy", ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("personal acknowledgment changed = %v", err)
	}
	if err := world.check.Require(run.modelContext(t.Context(), "other"), "inference:engy", ""); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("other model = %v", err)
	}
	if err := world.acks.Ack(t.Context(), testDisclosureConfirmed("inference:engy", 1)); err != nil {
		t.Fatal(err)
	}
	testDisclosureSetVersion(world.source.policy, "inference:engy", 2, world.clock.Now().Add(-time.Hour), 14)
	world.source.policy = testDisclosurePolicyCopy(world.source.policy)
	ordinary, err := world.check.Check(t.Context(), "inference:engy")
	if err != nil || !ordinary.Covered || !ordinary.InGrace {
		t.Fatalf("ordinary acknowledgment = %+v, %v", ordinary, err)
	}
	scheduled, err := world.check.Check(ctx, "inference:engy")
	if err != nil || scheduled.Covered || scheduled.InGrace || scheduled.Askable {
		t.Fatalf("standing acknowledgment = %+v, %v", scheduled, err)
	}
}
