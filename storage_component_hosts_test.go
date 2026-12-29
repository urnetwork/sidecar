//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// The storage component on every host (QD-1887): a Sidecar composed with no StorageEngines, as the sdk's local
// backend composes an app's, still asks api for the limits at each generation and each LimitsRefreshInterval, so it
// learns its tier: T56's store selection becomes known at the next read of Current and a hosted history body may leave
// the device, D-PROTO-25's restricted sessions follow the mode, and no store opens. The api is in process and the
// clock is a test's: its waits of the refresh interval fire when the test releases them, every other wait never.
// Synthetic values only.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"
)

// A refresh interval no other wait of a running Sidecar uses.
const storageLimitsHostTestInterval = 7*time.Hour + 13*time.Minute + 17*time.Second

// A fixed clock whose waits of the refresh interval the test releases, oldest first; every other wait never fires.
type storageLimitsHostTestClock struct {
	fixedClock
	armed *MonitorValue[int]
	// the shorter waits that count as the refresh interval's do, none where empty
	shorter []time.Duration

	stateLock sync.Mutex
	waits     []chan time.Time
	// how long each armed wait is, released or not
	lengths []time.Duration
}

func (self *storageLimitsHostTestClock) After(timeout time.Duration) <-chan time.Time {
	if timeout != storageLimitsHostTestInterval && !slices.Contains(self.shorter, timeout) {
		return self.fixedClock.After(timeout)
	}
	fire := make(chan time.Time, 1)
	self.stateLock.Lock()
	self.waits = append(self.waits, fire)
	self.lengths = append(self.lengths, timeout)
	self.stateLock.Unlock()
	self.armed.Update(func(count int) int { return count + 1 })
	return fire
}

// Waits until count refresh waits were armed: the loop has kept, or failed to get, count answers and run what follows.
func (self *storageLimitsHostTestClock) awaitArmed(t *testing.T, count int) {
	t.Helper()
	deadline := time.After(sidecarTestTimeout)
	for {
		armed, changed := self.armed.Get()
		if count <= armed {
			return
		}
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("%d limits refresh waits armed, want %d", armed, count)
		}
	}
}

// Fires the oldest refresh wait still armed.
func (self *storageLimitsHostTestClock) release(t *testing.T) {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.waits) == 0 {
		t.Fatal("no limits refresh wait is armed")
	}
	self.waits[0] <- self.Now()
	self.waits = self.waits[1:]
}

// api in process: GET /sidecar/limits answers the tier the test set, or 404 while none is set; every other route 404.
type storageLimitsHostTestApi struct {
	stateLock sync.Mutex
	tier      string
	// whether the network's storage is with our servers, unsaid while nil
	hosted *bool
	asks   int
}

// Answers tier, with the network's storage at our servers or at home.
func (self *storageLimitsHostTestApi) setStored(tier string, hosted bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tier, self.hosted = tier, &hosted
}

func (self *storageLimitsHostTestApi) setTier(tier string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tier = tier
}

func (self *storageLimitsHostTestApi) askCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.asks
}

func (self *storageLimitsHostTestApi) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Body != nil {
		request.Body.Close()
	}
	status, answer := http.StatusNotFound, any(map[string]string{"error": "not found"})
	if request.Method == http.MethodGet && request.URL.Path == "/sidecar/limits" {
		self.stateLock.Lock()
		self.asks += 1
		if self.tier != "" {
			status, answer = http.StatusOK, &QuotaLimits{Tier: self.tier, Limits: map[string]int64{}, StorageHosted: self.hosted}
		}
		self.stateLock.Unlock()
	}
	body, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    request,
	}, nil
}

// The test's platform, with its api.
type storageLimitsHostTestPlatform struct {
	*testSidecarPlatform
	api *storageLimitsHostTestApi
}

func (self storageLimitsHostTestPlatform) ApiTransport() http.RoundTripper {
	return self.api
}

// An app host's composition, no StorageEngines: its generation asks api for the limits, a refused ask keeps the mode
// unknown and the history hold, Pro makes the mode hosted so the next read of Current places the store in use and a
// history body leaves the device, and Community's island turns restricted sessions on; no store opens on any answer.
func TestStorageLimitsReachAHostWithNoEngines(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	clock := &storageLimitsHostTestClock{fixedClock: fixedClock{at: time.Now()}, armed: NewMonitorValue(0)}
	api := &storageLimitsHostTestApi{}
	settings := testSidecarSettings(storageLimitsHostTestPlatform{testSidecarPlatform: newTestSidecarPlatform(), api: api})
	settings.Clock = clock
	settings.Storage.Device.LimitsRefreshInterval = storageLimitsHostTestInterval
	if settings.Connect.StorageEngines != nil {
		t.Fatal("the test's host sets storage engines")
	}
	running := newTestRunningSidecar(t, instance, &enrollment.networkId, settings)
	component := running.storageComponent()
	if component == nil || component.holdsStores() {
		t.Fatal("a host with no engines has no limits-only storage component")
	}

	// the first generation asks at once; api refuses, so nothing is known and history stays held
	clock.awaitArmed(t, 1)
	if asks := api.askCount(); asks != 1 {
		t.Fatalf("%d limits asks at the first generation", asks)
	}
	if _, ok := running.StorageLimits(); ok {
		t.Fatal("a refused ask kept limits")
	}
	if mode := running.PairedBridgeStorageMode(); mode != "" {
		t.Fatalf("a refused ask made the mode %q", mode)
	}
	// a read of Current, as the session's cap check makes, cannot place the store in use with no tier
	running.CurrentStore()
	if mode, _ := running.sessionStoreSelection(); mode != "" {
		t.Fatalf("history's store selection reads %q with no tier", mode)
	}
	if running.RestrictedSessions() {
		t.Fatal("restricted sessions are on with no tier")
	}

	// Pro at the next refresh: hosted, the selection known, a history body free to leave
	api.setTier("pro")
	clock.release(t)
	clock.awaitArmed(t, 2)
	if limits, ok := running.StorageLimits(); !ok || limits.Tier != "pro" {
		t.Fatalf("the kept limits %+v, %t", limits, ok)
	}
	if mode := running.PairedBridgeStorageMode(); mode != StorageModeHosted {
		t.Fatalf("Pro reads %q", mode)
	}
	// the first read of Current with the tier known places the store in use (storageRefreshMoves)
	if ref := running.CurrentStore().Ref(); ref.Mode != StorageModeHosted {
		t.Fatalf("the store in use is %q on Pro", ref.Mode)
	}
	if mode, selection := running.sessionStoreSelection(); mode != StorageModeHosted || selection == 0 {
		t.Fatalf("history's store selection reads %q, %d on Pro", mode, selection)
	}
	if recordSidecarHistoryRoom != nil {
		if room := recordSidecarHistoryRoom(running, NewId()); room != -1 {
			t.Fatalf("a hosted history body's room is %d, want no limit", room)
		}
	}
	if running.RestrictedSessions() {
		t.Fatal("restricted sessions are on for Pro")
	}

	// Community, no store indexer: this device's island, which a host with no engines does not open
	api.setTier(storageTierCommunity)
	clock.release(t)
	clock.awaitArmed(t, 3)
	if mode := running.StorageMode(); mode != StorageModeIsland {
		t.Fatalf("Community reads %q", mode)
	}
	if !running.RestrictedSessions() {
		t.Fatal("restricted sessions stayed off for Community")
	}
	if component.Service() != nil {
		t.Fatal("a host with no engines opened its island")
	}
	if asks := api.askCount(); asks != 3 {
		t.Fatalf("%d limits asks after two refreshes", asks)
	}
}
