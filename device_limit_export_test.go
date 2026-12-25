//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"runtime"
	"testing"
	"time"
)

// Waits until count calls wait at limit.
func awaitDeviceWaiters(t *testing.T, limit *DeviceLimit, count int) {
	t.Helper()
	deadline := time.After(ScaledForTest(10 * time.Second))
	for limit.WaiterCount() != count {
		select {
		case <-deadline:
			t.Fatalf("%d calls wait, wanted %d", limit.WaiterCount(), count)
		default:
		}
		runtime.Gosched()
	}
}

// ctx carrying a call of agentId in runId that began on clock and has timeout, and its end.
func DeviceCallContextForTest(ctx context.Context, agentId Id, runId Id, timeout time.Duration, clock Clock) (context.Context, func()) {
	call := newDeviceCall(&DeviceCallArgs{AgentId: agentId, RunId: runId, Timeout: timeout, Clock: clock})
	return call.context(ctx), call.end
}

// Waits until count sessions use the window egress keeps for keep, or wait for it to open.
func AwaitKeptEgressSessionsForTest(t *testing.T, egress *SidecarEgress, keep Id, count int) {
	t.Helper()
	used := func() int {
		egress.stateLock.Lock()
		defer egress.stateLock.Unlock()
		if kept := egress.keepWindows[keep]; kept != nil {
			return kept.useCount
		}
		return 0
	}
	deadline := time.After(ScaledForTest(10 * time.Second))
	for used() != count {
		select {
		case <-deadline:
			t.Fatalf("%d sessions use the kept window, not %d", used(), count)
		default:
			runtime.Gosched()
		}
	}
}

// Waits until count fetches of client wait their turn on the device.
func AwaitFetchTurnsForTest(t *testing.T, client *FetchClient, count int) {
	t.Helper()
	awaitDeviceWaiters(t, client.rate, count)
}

// Waits until count sessions of egress wait for a window.
func AwaitEgressWindowsForTest(t *testing.T, egress *SidecarEgress, count int) {
	t.Helper()
	awaitDeviceWaiters(t, egress.windows, count)
}

// Waits until count model calls wait for a window of egress.
func AwaitEgressModelWindowsForTest(t *testing.T, egress *SidecarEgress, count int) {
	t.Helper()
	awaitDeviceWaiters(t, egress.modelWindows, count)
}

// Waits until count searches of client wait their turn in the device's pace.
func AwaitWebSearchTurnsForTest(t *testing.T, client *WebSearchClient, count int) {
	t.Helper()
	awaitDeviceWaiters(t, client.pace, count)
}

// Waits until count calendar calls of transport wait their turn on the device.
func AwaitCalendarTurnsForTest(t *testing.T, transport *CalendarTransport, count int) {
	t.Helper()
	awaitDeviceWaiters(t, transport.device, count)
}

// Waits until count service calls of component wait their turn on the device.
func AwaitServiceTurnsForTest(t *testing.T, component *ServiceComponent, count int) {
	t.Helper()
	awaitDeviceWaiters(t, component.rates.device, count)
}

// Waits until count calls of transport wait for a feed's read in flight, all of them for one.
func AwaitCalendarFeedCallsForTest(t *testing.T, transport *CalendarTransport, count int) {
	t.Helper()
	callerCount := func() int {
		transport.icsReads.stateLock.Lock()
		defer transport.icsReads.stateLock.Unlock()
		callerCount := 0
		for _, works := range transport.icsReads.keyWorks {
			for _, work := range works {
				callerCount += work.callerCount
			}
		}
		return callerCount
	}
	deadline := time.After(ScaledForTest(10 * time.Second))
	for callerCount() != count {
		select {
		case <-deadline:
			t.Fatalf("%d calls wait for the feed, not %d", callerCount(), count)
		default:
			runtime.Gosched()
		}
	}
}
