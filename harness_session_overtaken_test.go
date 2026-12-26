//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// PROG-3. The vault's other writers move an index file under every plan one write makes. Nothing of the claim was sent or
// refused, so a session is still claimed, a claim that is due is still renewed, and one that comes to no write in its
// time is asked again within its term. It ended the start, and the run whose renewal it met.
func TestSessionClaimOutlastsTheVaultsOtherWriters(t *testing.T) {
	runId := NewId()
	writer, claims, _ := testSessionClaimPair(t, runId)
	clock, settings := claims.clock.(*harnessTestClock), claims.settings
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// how many more plans are overtaken, and how many were
	var left, overtaken atomic.Int64
	writer.test.client.SetWritePlanHook(func(context.Context, *EvsWritePlan) error {
		if left.Add(-1) < 0 {
			return nil
		}
		overtaken.Add(1)
		return errEvsIndexMoved
	})
	t.Cleanup(func() { writer.test.client.SetWritePlanHook(nil) })
	// more than one write plans
	many := int64(2*writer.test.client.settings.PushRebuildCount + 3)

	left.Store(many)
	lease, err := claims.acquire(ctx, runId)
	if err != nil {
		t.Fatalf("a claim whose first %d plans were overtaken: %v", overtaken.Load(), err)
	}
	defer lease.release()
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	version := lease.version

	left.Store(many)
	clock.Advance(settings.SessionClaimRenewAfter)
	version = awaitSessionClaimRenewal(t, ctx, lease, version)
	if count := overtaken.Load(); count != 2*many {
		t.Fatalf("%d plans were overtaken, not %d", count, 2*many)
	}

	// every plan of one renewal, until its time is over
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimRenewAfter))
	left.Store(1 << 60)
	clock.Advance(settings.SessionClaimRenewAfter)
	awaitTestState(t, "the renewal's plans are overtaken", func() bool { return 3*many < overtaken.Load() })
	clock.Advance(settings.SessionClaimTimeout)
	awaitSessionExpiryTimer(t, ctx, clock, clock.Now().Add(settings.SessionClaimTimeout))
	if !lease.live() || lease.ctx.Err() != nil {
		t.Fatal("a renewal that came to no write ended the lease within its term")
	}
	left.Store(0)
	clock.Advance(settings.SessionClaimTimeout)
	awaitSessionClaimRenewal(t, ctx, lease, version)

	// another writer's claim of the same session is an answer, however often the plans before it were overtaken
	left.Store(many)
	var held *SessionClaimHeldError
	if _, err := claims.acquire(ctx, runId); !errors.As(err, &held) {
		t.Fatalf("a session that is held was claimed again: %v", err)
	}
}
