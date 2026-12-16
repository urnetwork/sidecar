//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// A Sidecar's wake for the store it holds (Sidecar.storageWakeEngines, storage_component.go's openStore and
// closeStore; D-PROTO-24): the store's service opens with engines whose Push asks api, through the Sidecar's own
// SidecarApi on its own token, for a subscriber no open hints stream serves, never for the holder's own sidecar; a
// Sidecar with no token sends nothing and its wakes wait; and the wake ends with the store, at a lock. On the config
// tests' clock, which the test moves, and a scripted api. Synthetic values only.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
)

// The batch and retry intervals these tests set, which no other part of a store's service waits: the waits the tests
// look for.
const (
	storageWakeComponentTestBatchInterval = 1237 * time.Millisecond
	storageWakeComponentTestRetryInterval = 31007 * time.Millisecond
)

// Waits until the clock holds a wait of timeout, failing after 30 s, which no outcome depends on.
func storageWakeComponentTestArmed(t *testing.T, clock *testConfigClock, timeout time.Duration) {
	t.Helper()
	failed := time.After(30 * time.Second)
	for {
		select {
		case armed := <-clock.armed:
			if armed == timeout {
				return
			}
		case <-failed:
			t.Fatalf("no wait of %s was armed", timeout)
		}
	}
}

// Waits until wake's stats satisfy done, failing after 30 s, which no outcome depends on.
func storageWakeComponentTestAwait(t *testing.T, wake *StorageWake, what string, done func(stats StorageWakeStats) bool) {
	t.Helper()
	failed := time.After(30 * time.Second)
	for {
		stats, changed := wake.Stats()
		if done(stats) {
			return
		}
		select {
		case <-changed:
		case <-failed:
			t.Fatalf("no %s: %+v", what, stats)
		}
	}
}

// A Sidecar holding the network store on the test's clock, its component, and the wake of the store it opened.
func newStorageWakeComponentTest(t *testing.T, api *SidecarApi) (*Sidecar, *testConfigClock, *storageComponent, *StorageWake) {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	clock := newTestConfigClock()
	sidecar.clock = clock
	sidecar.sidecarApi = api
	sidecar.settings.Storage = DefaultSidecarStorageSettings()
	sidecar.settings.Storage.Hints.WakeBatchInterval = storageWakeComponentTestBatchInterval
	sidecar.settings.Storage.Hints.WakeRetryInterval = storageWakeComponentTestRetryInterval
	sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &thisId, "desk", true })
	component := newTestStorageComponent(t, sidecar, false)
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.Service() == nil {
		t.Fatal("the network store did not open")
	}
	component.stateLock.Lock()
	wake := component.wake
	component.stateLock.Unlock()
	if wake == nil {
		t.Fatal("the held store has no wake")
	}
	return sidecar, clock, component, wake
}

// The holder's store hints a sleeping subscriber and its own sidecar: api is asked for the subscriber alone, by the
// Sidecar's own client, with the content-free item; the store's lock ends the wake.
func TestStorageComponentWakesASleepingSubscriberThroughTheSidecarsApi(t *testing.T) {
	transport := answerWith(http.StatusOK, `{"results":[{"status":200}]}`)
	sidecar, clock, component, wake := newStorageWakeComponentTest(t, newTestSidecarApi(t, transport))
	service := component.Service()
	push, ok := service.Host().Push.(*StorageWakePush)
	if !ok || push.Router() != service.Push() {
		t.Fatalf("the engines' Push is %T", service.Host().Push)
	}

	phoneSidecarId := NewId()
	ownSidecarId := sidecar.currentIdentity().SidecarId
	repoId := NewId()
	hint := &ClientHint{Topic: PushTopicEvs(repoId), Version: 7, Kind: uint32(protocol.MessageType_EVS_HEAD_CHANGED), Body: []byte("delta")}
	if err := service.Host().Push.HintSidecars(context.Background(), []connect.Id{connect.Id(phoneSidecarId), connect.Id(ownSidecarId)}, hint); err != nil {
		t.Fatal(err)
	}
	if stats, _ := wake.Stats(); stats.PendingCount != 1 {
		t.Fatalf("%d wakes wait, want the phone's alone", stats.PendingCount)
	}
	storageWakeComponentTestArmed(t, clock, storageWakeComponentTestBatchInterval)
	clock.Advance(storageWakeComponentTestBatchInterval)
	storageWakeComponentTestAwait(t, wake, "the call", func(stats StorageWakeStats) bool { return stats.CallCount == 1 })

	request, body := transport.onlyRequest(t)
	if request.Method != "POST" || request.URL.String() != validSidecarSettings().ApiUrl+"/sidecar/hint" {
		t.Errorf("request %s %s", request.Method, request.URL)
	}
	if request.Header.Get("Authorization") != "Bearer "+testByJwt {
		t.Errorf("authorization %q", request.Header.Get("Authorization"))
	}
	var sent struct {
		Hints []map[string]any `json:"hints"`
	}
	if err := json.Unmarshal(body, &sent); err != nil {
		t.Fatal(err)
	}
	if len(sent.Hints) != 1 {
		t.Fatalf("%d hints sent", len(sent.Hints))
	}
	item := sent.Hints[0]
	if item["sidecar_id"] != phoneSidecarId.String() || item["topic"] != "evs:"+repoId.String() || item["version"] != "7" ||
		item["kind"] != "EVS_HEAD_CHANGED" || len(item) != 4 {
		t.Errorf("item %v", item)
	}

	// the store's lock ends its wake: nothing more is kept, and a store opened again has a wake of its own
	component.Locked()
	wake.Wake(phoneSidecarId, hint.Topic, 8)
	if stats, _ := wake.Stats(); stats.PendingCount != 0 {
		t.Fatalf("a closed store's wake keeps %d", stats.PendingCount)
	}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	component.stateLock.Lock()
	reopened := component.wake
	component.stateLock.Unlock()
	if reopened == nil || reopened == wake {
		t.Fatal("the store opened again with no wake of its own")
	}
	if transport.requestCount() != 1 {
		t.Errorf("%d requests", transport.requestCount())
	}
}

// A Sidecar that holds no token yet sends nothing: the call fails before any request, and its wakes wait the retry
// interval to be asked for again.
func TestStorageComponentWakeWaitsWhileTheSidecarHasNoToken(t *testing.T) {
	transport := answerWith(http.StatusOK, `{"results":[{"status":200}]}`)
	api := newTestSidecarApi(t, transport)
	api.SetByJwt("")
	_, clock, component, wake := newStorageWakeComponentTest(t, api)
	hint := &ClientHint{Topic: PushTopicEvs(NewId()), Version: 3, Kind: uint32(protocol.MessageType_EVS_HEAD_CHANGED)}
	if err := component.Service().Host().Push.HintSidecars(context.Background(), []connect.Id{connect.Id(NewId())}, hint); err != nil {
		t.Fatal(err)
	}
	storageWakeComponentTestArmed(t, clock, storageWakeComponentTestBatchInterval)
	clock.Advance(storageWakeComponentTestBatchInterval)
	storageWakeComponentTestAwait(t, wake, "the failed call", func(stats StorageWakeStats) bool { return stats.FailedCount == 1 })
	if stats, _ := wake.Stats(); stats.PendingCount != 1 || stats.DroppedCount != 0 || transport.requestCount() != 0 {
		t.Fatalf("stats %+v after %d requests", stats, transport.requestCount())
	}

	// with its token, the wake that waited goes at the retry
	api.SetByJwt(testByJwt)
	storageWakeComponentTestArmed(t, clock, storageWakeComponentTestRetryInterval)
	clock.Advance(storageWakeComponentTestRetryInterval)
	storageWakeComponentTestAwait(t, wake, "the call", func(stats StorageWakeStats) bool { return stats.CallCount == 1 })
	if transport.requestCount() != 1 {
		t.Errorf("%d requests", transport.requestCount())
	}
}
