//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A call that waits for its person outlives CallTimeout and holds no slot meanwhile, and has a whole CallTimeout once
// they decided, never more (IMP-8, IMP-10; DESIGN-COMPUTE K-126).
func TestCallWaitsForPersonOutsideItsTime(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := sidecar.DefaultSidecarSettings().Mcp
	limits := newMcpSessionLimits(settings, clock)
	waits, decided, resumed := make(chan context.Context, 1), make(chan struct{}), make(chan error, 1)
	answered := make(chan error, 1)
	go func() {
		_, err := limits.run(t.Context(), func(ctx context.Context) (any, error) {
			resume := mcpCallTimeOf(ctx).pause(ctx)
			waits <- ctx
			<-decided
			resumed <- resume()
			// a second answer changes nothing
			if err := resume(); err != nil {
				return nil, err
			}
			<-ctx.Done()
			return nil, ctx.Err()
		})
		answered <- err
	}()
	ctx := <-waits
	clock.Advance(24 * time.Hour)
	if ctx.Err() != nil || limits.inFlightCount() != 0 {
		t.Fatalf("a day into the person's wait the call ended with %v and holds %d slots", ctx.Err(), limits.inFlightCount())
	}
	close(decided)
	if err := <-resumed; err != nil || limits.inFlightCount() != 1 {
		t.Fatalf("the decided call went on with %v and %d slots", err, limits.inFlightCount())
	}
	clock.Advance(settings.CallTimeout - time.Nanosecond)
	if ctx.Err() != nil {
		t.Fatal("the decided call had less than its whole time")
	}
	clock.Advance(time.Nanosecond)
	if code, _ := mcpErrorCode(t, <-answered); code != McpCodeTimeout {
		t.Fatalf("the decided call ended with %d", code)
	}
}

// A call whose time ran out before it asked anybody is not brought back by the wait.
func TestEndedCallDoesNotWaitForPerson(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := sidecar.DefaultSidecarSettings().Mcp
	limits := newMcpSessionLimits(settings, clock)
	entered, late := make(chan struct{}), make(chan error, 1)
	answered := make(chan error, 1)
	go func() {
		_, err := limits.run(t.Context(), func(ctx context.Context) (any, error) {
			close(entered)
			<-ctx.Done()
			late <- mcpCallTimeOf(ctx).pause(ctx)()
			return nil, ctx.Err()
		})
		answered <- err
	}()
	<-entered
	clock.Advance(settings.CallTimeout)
	if code, _ := mcpErrorCode(t, <-answered); code != McpCodeTimeout {
		t.Fatalf("the call ended with %d", code)
	}
	if <-late == nil {
		t.Fatal("a call past its time went on")
	}
}
