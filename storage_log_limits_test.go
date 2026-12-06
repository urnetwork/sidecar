//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestConfigSequencerRateLimitsAndCommunityGate(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	settings := sidecar.DefaultConfigSequencerMemoryLimitSettings()
	settings.Clock = clock
	limits := &sidecar.QuotaLimits{Tier: "free", Limits: map[string]int64{
		sidecar.ConfigStatementsPerMinuteLimit: 1,
		sidecar.ConfigStatementsBurstLimit:     2,
		sidecar.ConfigStatementsPerDayLimit:    3,
		sidecar.ConfigBasesPerMinuteLimit:      1,
		sidecar.ConfigBasesPerDayLimit:         1,
	}}
	limiter := sidecar.NewConfigSequencerMemoryLimiter(func(context.Context, sidecar.Id) (*sidecar.QuotaLimits, error) {
		return limits, nil
	}, settings)
	id := sidecar.NewId()
	for range 3 {
		if err := limiter.ChargeStatement(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	limits.Enforced = true
	for range 2 {
		if err := limiter.ChargeStatement(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	var refusal *sidecar.ConfigSequencerLimitError
	if err := limiter.ChargeStatement(ctx, id); !errors.As(err, &refusal) || refusal.RetryAfterMs != uint32(time.Minute/time.Millisecond) {
		t.Fatalf("the minute bucket refused with %v", err)
	}
	clock.Advance(time.Minute)
	if err := limiter.ChargeStatement(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := limiter.ChargeStatement(ctx, id); !errors.As(err, &refusal) || refusal.RetryAfterMs <= uint32(time.Minute/time.Millisecond) {
		t.Fatalf("the daily counter refused with %v", err)
	}
	if err := limiter.ChargeBase(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := limiter.ChargeBase(ctx, id); !errors.As(err, &refusal) {
		t.Fatalf("the second base was not limited: %v", err)
	}
	limits.Tier = "team"
	if err := limiter.ChargeBase(ctx, id); err != nil {
		t.Fatalf("Community counters affected Team: %v", err)
	}
	limits.Tier = "free"
	clock.Advance(24 * time.Hour)
	if err := limiter.ChargeBase(ctx, id); err != nil {
		t.Fatalf("the next day did not reset the base counter: %v", err)
	}
}

func TestConfigRevokeReasonStrength(t *testing.T) {
	ordered := []bridge.SidecarRevokeReason{
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED,
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED,
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
		bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE,
	}
	for i := 1; i < len(ordered); i++ {
		if sidecar.ConfigRevokeReasonStrength(ordered[i]) <= sidecar.ConfigRevokeReasonStrength(ordered[i-1]) {
			t.Fatalf("wrong precedence for %v and %v", ordered[i-1], ordered[i])
		}
	}
	if sidecar.ConfigRevokeReasonStrength(bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED) != sidecar.ConfigRevokeReasonStrength(ordered[2]) {
		t.Fatal("lost and removed must have the same strength")
	}
}
