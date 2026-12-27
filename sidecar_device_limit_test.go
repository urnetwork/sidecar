//go:build !sidecar_http

package sidecar

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// testDeviceLimitPlatform with an api that answers how many devices the network has connected, of 4.
type testDeviceRoomPlatform struct {
	*testDeviceLimitPlatform
	connectedCount atomic.Int64
}

// See SidecarApiPlatform.
func (self *testDeviceRoomPlatform) ApiTransport() http.RoundTripper {
	return &scriptedApiTransport{answer: func(request *http.Request, requestBody []byte) (*http.Response, error) {
		if request.URL.Path != "/sidecar/limits" {
			return syntheticResponse(request, http.StatusNotFound, `{}`, nil), nil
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
