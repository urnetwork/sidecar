//go:build !sidecar_http && !js

package sidecar

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testDeviceLimitPlatform with an api that answers how many devices the network has connected, of 4. Lifted, it answers
// no limit and no count, as while the limits are switched off or the count can't be read. An older api knows neither.
type testDeviceRoomPlatform struct {
	*testDeviceLimitPlatform
	connectedCount atomic.Int64
	lifted         atomic.Bool
	older          atomic.Bool
	askCount       atomic.Int64
}

// See SidecarApiPlatform.
func (self *testDeviceRoomPlatform) ApiTransport() http.RoundTripper {
	return &scriptedApiTransport{answer: func(request *http.Request, requestBody []byte) (*http.Response, error) {
		if request.URL.Path != "/sidecar/limits" {
			return syntheticResponse(request, http.StatusNotFound, `{}`, nil), nil
		}
		self.askCount.Add(1)
		if self.lifted.Load() {
			return syntheticResponse(request, http.StatusOK, `{"tier":"free","enforced":false,"limits":{"concurrent_clients":-1}}`, nil), nil
		}
		if self.older.Load() {
			return syntheticResponse(request, http.StatusOK, `{"tier":"free","enforced":true,"limits":{}}`, nil), nil
		}
		return syntheticResponse(request, http.StatusOK, fmt.Sprintf(
			`{"tier":"free","enforced":true,"limits":{"concurrent_clients":4},"devices_connected":%d}`, self.connectedCount.Load()), nil), nil
	}}
}

func newTestDeviceRoomPlatform(connectedCount int64) *testDeviceRoomPlatform {
	platform := &testDeviceRoomPlatform{testDeviceLimitPlatform: &testDeviceLimitPlatform{
		testSidecarPlatform: newTestSidecarPlatform(), retryTime: NewMonitorValue(time.Time{}),
	}}
	platform.connectedCount.Store(connectedCount)
	return platform
}

// Waits until every watch of a hold stands in its own select again: it has then taken each change that was made before, and
// looks no more until another comes. What must not happen has no event of its own to wait for.
func testAwaitDeviceLimitWatch(t *testing.T) {
	t.Helper()
	const watch = "(*sidecarConnectGeneration).watchDeviceLimit("
	testAwaitDone(t, "the watch of the hold to rest", func() bool {
		stacks := make([]byte, 16*1024*1024)
		watches := 0
		for _, stack := range strings.Split(string(stacks[:runtime.Stack(stacks, true)]), "\n\n") {
			// goroutine 7 [select, 2 minutes]:, then the function that it stands in
			header, frames, _ := strings.Cut(stack, "\n")
			if !strings.Contains(frames, watch) {
				continue
			}
			function, _, _ := strings.Cut(frames, "\n")
			if !strings.Contains(header, "[select") || !strings.Contains(function, watch) {
				return false
			}
			watches += 1
		}
		return 0 < watches
	})
}

// A device held off at the network's number of devices says how many of how many are connected, tells its host, and is
// let try again as soon as another device left, long before the hold ends by itself.
func TestADeviceHeldOffAtTheLimitSaysItsNumbersAndTriesOnceThereIsRoom(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestDeviceRoomPlatform(4)
	settings := testSidecarSettings(platform)
	settings.DeviceLimitRoomInterval = 20 * time.Millisecond
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	told := make(chan struct{}, 64)
	t.Cleanup(sidecar.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventDeviceLimit {
			told <- struct{}{}
		}
	}))
	platform.awaitOpened(t, 1)
	if status := awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1)); status.DeviceLimit != nil {
		t.Fatalf("a device that nothing holds off says %+v", status.DeviceLimit)
	}

	platform.retryTime.Set(time.Now().Add(15 * time.Minute))
	awaitTold := func(what string) {
		t.Helper()
		select {
		case <-told:
		case <-time.After(30 * time.Second):
			t.Fatalf("the host isn't told %s", what)
		}
	}
	awaitTold("of the limit")
	want := QuotaRefusal{LimitKey: QuotaLimitKeyConcurrentClients, Limit: 4, Used: 4, Upgrade: true}
	if status := sidecar.Status(); status.DeviceLimit == nil || *status.DeviceLimit != want {
		t.Fatalf("held off by %+v, want %+v", status.DeviceLimit, want)
	}

	platform.connectedCount.Store(3)
	awaitTold("that there is room")
	if status := sidecar.Status(); status.DeviceLimit != nil || !status.DeviceLimitRetryAt.IsZero() {
		t.Fatalf("still held off until %s by %+v", status.DeviceLimitRetryAt, status.DeviceLimit)
	}
}

// The platform refused at its own count. Where a device left before api answers, the limit still says what refused, and
// the first look ends nothing.
func TestADeviceHeldOffReadsAsRefusedAtThePlatformsCount(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestDeviceRoomPlatform(3)
	settings := testSidecarSettings(platform)
	settings.DeviceLimitRoomInterval = time.Hour
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	platform.awaitOpened(t, 1)
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1))
	platform.retryTime.Set(time.Now().Add(15 * time.Minute))
	status := awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.DeviceLimit != nil })
	if status.DeviceLimit.Used != 4 || status.DeviceLimit.Limit != 4 || status.DeviceLimitRetryAt.IsZero() {
		t.Fatalf("held off until %s by %+v", status.DeviceLimitRetryAt, status.DeviceLimit)
	}
}

// A second connection of the same client that is refused moves the hold's end. Though api says that there is room, the
// device doesn't try again before the interval is over.
func TestADeviceRefusedTwiceWaitsForItsNextLook(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestDeviceRoomPlatform(3)
	settings := testSidecarSettings(platform)
	settings.DeviceLimitRoomInterval = time.Hour
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	platform.awaitOpened(t, 1)
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1))
	platform.retryTime.Set(time.Now().Add(15 * time.Minute))
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.DeviceLimit != nil })
	retryTime := time.Now().Add(20 * time.Minute)
	platform.retryTime.Set(retryTime)
	testAwaitDeviceLimitWatch(t)
	if status := sidecar.Status(); status.DeviceLimit == nil || !status.DeviceLimitRetryAt.Equal(retryTime) {
		t.Fatalf("held off until %s by %+v, want until %s", status.DeviceLimitRetryAt, status.DeviceLimit, retryTime)
	}
}

// Once the limit is lifted nobody is refused any more, so a device still held off tries at the next look, though api says
// no count.
func TestADeviceHeldOffTriesOnceTheLimitIsLifted(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestDeviceRoomPlatform(4)
	settings := testSidecarSettings(platform)
	settings.DeviceLimitRoomInterval = 20 * time.Millisecond
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	platform.awaitOpened(t, 1)
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1))
	platform.retryTime.Set(time.Now().Add(15 * time.Minute))
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool { return status.DeviceLimit != nil })
	platform.lifted.Store(true)
	awaitSidecarStatus(t, sidecar, func(status SidecarStatus) bool {
		return status.DeviceLimit == nil && status.DeviceLimitRetryAt.IsZero()
	})
}

// The device that holds the network's own storage tries as soon as it is registered as the one that serves it, long before
// its next look and though the count shows no room, and at each look while it is held off again.
func TestTheStoragesDeviceHeldOffTriesOnceItServesTheStorage(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestDeviceRoomPlatform(4)
	settings := testSidecarSettings(platform)
	settings.DeviceLimitRoomInterval = time.Hour
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	platform.awaitOpened(t, 1)
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1))
	held := func(status SidecarStatus) bool { return status.DeviceLimit != nil }
	free := func(status SidecarStatus) bool {
		return status.DeviceLimit == nil && status.DeviceLimitRetryAt.IsZero()
	}
	platform.retryTime.Set(time.Now().Add(15 * time.Minute))
	awaitSidecarStatus(t, sidecar, held)
	sidecar.storageJoin().serves.Set(true)
	awaitSidecarStatus(t, sidecar, free)

	// refused while it is registered already: it waits for its next look, as any device
	platform.retryTime.Set(time.Now().Add(15 * time.Minute))
	awaitSidecarStatus(t, sidecar, held)
	testAwaitDeviceLimitWatch(t)
	if status := sidecar.Status(); !held(status) {
		t.Fatalf("a refused device tried again at once: %+v", status)
	}
	// the storage moved away, and came back
	sidecar.storageJoin().serves.Set(false)
	testAwaitDeviceLimitWatch(t)
	if status := sidecar.Status(); !held(status) {
		t.Fatalf("a device that no longer holds the storage tried again: %+v", status)
	}
	sidecar.storageJoin().serves.Set(true)
	awaitSidecarStatus(t, sidecar, free)
}

// Held off again though it serves the storage, as while another device has the one place past the limit, it tries at each
// look.
func TestTheStoragesDeviceTriesAtEachLook(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestDeviceRoomPlatform(4)
	settings := testSidecarSettings(platform)
	settings.DeviceLimitRoomInterval = 20 * time.Millisecond
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	platform.awaitOpened(t, 1)
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1))
	sidecar.storageJoin().serves.Set(true)
	for range 3 {
		platform.retryTime.Set(time.Now().Add(15 * time.Minute))
		testAwaitDone(t, "the hold to end", func() bool { return platform.retryTime.Value().IsZero() })
	}
}

// An api that knows no such limit says nothing of room: the hold ends by itself.
func TestADeviceHeldOffWaitsWhereApiKnowsNoDeviceLimit(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestDeviceRoomPlatform(4)
	platform.older.Store(true)
	settings := testSidecarSettings(platform)
	settings.DeviceLimitRoomInterval = 5 * time.Millisecond
	sidecar := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	platform.awaitOpened(t, 1)
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1))
	retryTime := time.Now().Add(15 * time.Minute)
	platform.retryTime.Set(retryTime)
	before := platform.askCount.Load()
	testAwaitDone(t, "the device's looks for room", func() bool { return before+5 <= platform.askCount.Load() })
	if status := sidecar.Status(); status.DeviceLimit != nil || !status.DeviceLimitRetryAt.Equal(retryTime) {
		t.Fatalf("held off until %s by %+v, want until %s", status.DeviceLimitRetryAt, status.DeviceLimit, retryTime)
	}
}
