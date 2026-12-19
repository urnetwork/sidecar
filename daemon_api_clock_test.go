//go:build !js && !ios && !android && !sdk_mobile_bind

// Compare hosted api receipts independently of network order and daemon enrollment.
package sidecar

import (
	"testing"
	"time"
)

// The last answer wins even if it has an earlier Date. Removing its network immediately withdraws it.
func TestDaemonApiClockUsesLatestReceipt(t *testing.T) {
	daemon := &Daemon{}
	first := newTestApiClockWorld(t, 0)
	second := newTestApiClockWorld(t, 2*time.Hour)
	firstId, secondId := NewId(), NewId()
	if err := daemon.AddSidecar(firstId, &Sidecar{sidecarApi: first.api}); err != nil {
		t.Fatal(err)
	}
	if err := daemon.AddSidecar(secondId, &Sidecar{sidecarApi: second.api}); err != nil {
		t.Fatal(err)
	}
	check := func(date time.Time, age time.Duration) {
		t.Helper()
		got, elapsed := daemon.LastApiTime()
		if !got.Equal(date) || elapsed != age {
			t.Fatalf("api Date %v age %v, want %v age %v", got, elapsed, date, age)
		}
	}
	check(time.Time{}, 0)
	first.advance(time.Hour)
	for _, world := range []*testApiClockWorld{first, second} {
		if err := world.api.RemoveClient(t.Context(), NewId()); err != nil {
			t.Fatal(err)
		}
	}
	firstDate, secondDate := first.apiNow, second.apiNow
	first.advance(time.Hour)
	check(secondDate, 0)
	second.advance(time.Minute)
	first.advance(time.Minute)
	check(secondDate, time.Minute)
	second.setDeviceOffset(0)
	check(firstDate, time.Hour+time.Minute)
	second.setDeviceOffset(2 * time.Hour)
	check(secondDate, time.Minute)
	daemon.RemoveSidecar(secondId)
	check(firstDate, time.Hour+time.Minute)
	daemon.RemoveSidecar(firstId)
	check(time.Time{}, 0)
}
