//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
	"time"
)

// What failed is tried again after waits that double up to their bound, and after the first wait again once something
// changed. A try that is set stays the only one, and one taken back leaves no timer.
func TestAgentsUpkeepTriesAgainAfterGrowingWaits(t *testing.T) {
	clock := newHarnessTestClock()
	settings := DefaultSkillSettings()
	settings.WatchRetryWait, settings.OutboxRetryMaxWait = 30*time.Second, 100*time.Second
	retry := &agentsUpkeepRetry{upkeep: &agentsUpkeep{sidecar: &Sidecar{clock: clock}, settings: settings}}
	isDue := func() bool {
		select {
		case <-retry.due:
			return true
		default:
			return false
		}
	}
	expect := func(wait time.Duration) {
		t.Helper()
		retry.again()
		retry.again()
		if count := clock.TimerCount(); count != 1 {
			t.Fatalf("%d timers are set", count)
		}
		clock.Advance(wait - time.Second)
		if isDue() {
			t.Fatalf("the try came before %s", wait)
		}
		clock.Advance(time.Second)
		if !isDue() {
			t.Fatalf("no try after %s", wait)
		}
		retry.clear()
	}
	for _, wait := range []time.Duration{30 * time.Second, 60 * time.Second, 100 * time.Second, 100 * time.Second} {
		expect(wait)
	}
	retry.reset()
	expect(30 * time.Second)

	retry.again()
	retry.clear()
	if count := clock.TimerCount(); count != 0 || retry.due != nil {
		t.Fatalf("%d timers are left", count)
	}
}
