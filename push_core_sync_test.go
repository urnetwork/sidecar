//go:build !ios_extension

// The authenticated core read, including a previous read finishing after its invalidation, on both client legs.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"
)

// A generation can accept an explicitly empty list. A missing gate list or an incomplete core response is unknown.
func TestSyncCoreRequiresTheCompleteNetworkGateReply(t *testing.T) {
	for _, body := range []string{
		`{"version":"8","gates":null,"min_secure_version":0,"revoked":false}`,
		`{"version":"8","min_secure_version":0,"revoked":false}`,
		`{"version":"08","gates":["format2"],"min_secure_version":0,"revoked":false}`,
		`{"version":"8","gates":["format2"]}`,
	} {
		api := newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
			return syntheticResponse(request, http.StatusOK, body, nil), nil
		}})
		if core, err := api.SyncCore(t.Context()); core != nil || !errors.Is(err, ErrSidecarSyncReply) {
			t.Fatalf("incomplete core: %+v, %v", core, err)
		}
	}
}

// A page whose socket is refused reads api's gates by its requests, and anew as its socket falls, so what the person
// does there is written as at any device of the network. A native client reads them while it is connected alone.
func TestCoreOfAPageIsReadWhereItsSocketIsRefused(t *testing.T) {
	for _, byRequests := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		clock := newTokenTestClock()
		settings := validSidecarSettings()
		identity := &SidecarIdentity{NetworkId: NewId(), SidecarId: NewId(), ClientId: NewId(), Generation: 1}
		transport := &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
			return syntheticResponse(request, http.StatusOK, `{"version":"8","gates":["format2"],"min_secure_version":0,"revoked":false}`, nil), nil
		}}
		api, err := newSidecarApi(settings, transport, clock.Now)
		if err != nil {
			t.Fatal(err)
		}
		api.SetByJwt(testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"exp":%d}`, identity.NetworkId, identity.ClientId,
			clock.Now().Add(3*settings.ProtocolSettings.SyncRefetchInterval).Unix())))
		generation := &sidecarGeneration{
			ctx: ctx, networkId: identity.NetworkId, identity: identity, generation: identity.Generation,
			sidecar:        &Sidecar{sidecarApi: api, settings: settings, clock: clock, log: NewNoopLogger()},
			core:           sidecarCoreSync{requests: NewMonitorValue(sidecarCoreRequest{})},
			coreByRequests: byRequests,
		}
		func() {
			defer func() { cancel(); <-generation.core.done }()
			generation.startCoreSyncWithLock()
			// each answer arms two waits, its own bound and the next hourly read
			armed, admittedOffline := 0, byRequests
			for _, connected := range []bool{false, true, false} {
				generation.core.requests.Update(func(request sidecarCoreRequest) sidecarCoreRequest {
					if request.online != connected {
						request.online = connected
						request.revision++
					}
					return request
				})
				if connected || byRequests {
					armed += 2
					clock.awaitArmed(t, armed)
				}
				if want := connected || admittedOffline; testCoreListsTheGate(generation.currentCore()) != want {
					t.Errorf("by requests %t, connected %t: the gate is held %t, want %t", byRequests, connected, !want, want)
				}
			}
			if want := armed / 2; transport.requestCount() != want {
				t.Errorf("by requests %t: %d reads of core, want %d", byRequests, transport.requestCount(), want)
			}
		}()
	}
}

// Each accepted core answer hands its secure floor to the leg, and Status asks for an update while the newest one is past
// this release. A read that failed asserts nothing, so the floor stands through it, and an answer with none drops it
// (§6.4).
func TestCoreSyncAppliesTheSecureFloorItReads(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	clock := newTokenTestClock()
	settings := validSidecarSettings()
	identity := &SidecarIdentity{NetworkId: NewId(), SidecarId: NewId(), ClientId: NewId(), Generation: 1}
	body := NewMonitorValue("")
	transport := &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
		return syntheticResponse(request, http.StatusOK, body.Value(), nil), nil
	}}
	api, err := newSidecarApi(settings, transport, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"exp":%d}`, identity.NetworkId, identity.ClientId,
		clock.Now().Add(3*settings.ProtocolSettings.SyncRefetchInterval).Unix())))
	generation := &sidecarGeneration{
		ctx: ctx, networkId: identity.NetworkId, identity: identity, generation: identity.Generation,
		sidecar: &Sidecar{sidecarApi: api, settings: settings, clock: clock, log: NewNoopLogger()},
		core:    sidecarCoreSync{requests: NewMonitorValue(sidecarCoreRequest{online: true})},
	}
	generation.sidecar.generation = generation
	// appended on the reader's goroutine before it arms its next wait, which each step below waits for
	floors := []uint32{}
	generation.applySecureFloor = func(floor uint32) bool {
		floors = append(floors, floor)
		return 1 < floor
	}
	defer func() {
		cancel()
		if generation.core.done != nil {
			<-generation.core.done
		}
	}()
	for i, step := range []struct {
		body   string
		floors []uint32
		due    bool
	}{
		{body: `{"version":"8","gates":[],"min_secure_version":3,"revoked":false}`, floors: []uint32{3}, due: true},
		{body: `{"version":"8"}`, floors: []uint32{3}, due: true},
		{body: `{"version":"8","gates":[],"min_secure_version":0,"revoked":false}`, floors: []uint32{3, 0}},
	} {
		body.Set(step.body)
		if i == 0 {
			generation.startCoreSyncWithLock()
		} else {
			generation.refreshCore()
		}
		// each read arms its own bound and the next read
		clock.awaitArmed(t, 2*(i+1))
		if !slices.Equal(floors, step.floors) || generation.sidecar.secureUpdateDue() != step.due {
			t.Errorf("after %s: the leg took %v, an update due %t, want %v and %t", step.body, floors, !step.due, step.floors, step.due)
		}
	}
}

// A newer hint invalidates immediately, a version older than that hint waits for a retry, and the current
// generation's positive and negative answers both expire. A replacement credential cannot reuse either one.
func TestCoreRolloutInvalidatesInFlightExpiredAndReplacedAnswers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	clock := newTokenTestClock()
	settings := validSidecarSettings()
	identity := &SidecarIdentity{NetworkId: NewId(), SidecarId: NewId(), ClientId: NewId(), Generation: 1}
	token := func(networkId Id) string {
		return testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q,"exp":%d}`, networkId, identity.ClientId, clock.Now().Add(3*settings.ProtocolSettings.SyncRefetchInterval).Unix()))
	}
	bearer := token(identity.NetworkId)
	requests := make(chan *http.Request)
	replies := make(chan string)
	transport := &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
		select {
		case requests <- request:
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
		select {
		case body := <-replies:
			return syntheticResponse(request, http.StatusOK, body, nil), nil
		case <-request.Context().Done():
			return nil, request.Context().Err()
		}
	}}
	api, err := newSidecarApi(settings, transport, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	api.SetByJwt(bearer)
	generation := &sidecarGeneration{
		ctx: ctx, networkId: identity.NetworkId, identity: identity, generation: identity.Generation,
		sidecar: &Sidecar{sidecarApi: api, settings: settings, clock: clock, log: NewNoopLogger()},
		core:    sidecarCoreSync{requests: NewMonitorValue(sidecarCoreRequest{online: true, revision: 1})},
	}
	generation.startCoreSyncWithLock()
	defer func() { cancel(); <-generation.core.done }()
	waitRequest := func() {
		t.Helper()
		select {
		case request := <-requests:
			if request.Method != http.MethodGet || request.URL.Path != "/sidecar/sync/core" ||
				request.Header.Get("Authorization") != "Bearer "+bearer {
				t.Fatal("core did not use the enrolled client's authenticated route")
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	reply := func(version uint64, gates string) {
		t.Helper()
		select {
		case replies <- fmt.Sprintf(`{"version":"%d","gates":%s,"min_secure_version":0,"revoked":false}`, version, gates):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	waitRequest()
	generation.receiveCoreNotice(PushNotice{Topic: PushTopicCore, Version: 20, Resync: true})
	reply(10, `["format2"]`)
	waitRequest()
	if generation.currentCore() != nil {
		t.Fatal("a positive response arriving after a newer hint opened the gate")
	}
	reply(19, `["format2"]`)
	backoff := clock.awaitArmed(t, 4)
	if backoff != DefaultPushClientSettings().RetryMinInterval || generation.currentCore() != nil {
		t.Fatal("a response below the requested version opened the gate")
	}
	clock.Advance(backoff)
	waitRequest()
	reply(20, `["format2"]`)
	interval := clock.awaitArmed(t, 6)
	if interval != settings.ProtocolSettings.SyncRefetchInterval || !testCoreListsTheGate(generation.currentCore()) {
		t.Fatal("a current authenticated response did not open the network")
	}
	clock.Advance(interval)
	waitRequest()
	if generation.currentCore() != nil {
		t.Fatal("the old gate outlived its hourly refetch")
	}
	reply(20, `[]`)
	clock.awaitArmed(t, 8)
	if core := generation.currentCore(); core == nil || testCoreListsTheGate(core) {
		t.Fatal("the explicit closed rollout became unknown")
	}
	api.SetByJwt(token(NewId()))
	if generation.currentCore() != nil {
		t.Fatal("replacement credentials inherited the previous gate")
	}
	generation.refreshCore()
	clock.awaitArmed(t, 10)
	if transport.requestCount() != 4 || generation.currentCore() != nil {
		t.Fatal("a core request used a different network's credential")
	}
	api.SetByJwt(bearer)
	generation.refreshCore()
	waitRequest()
	reply(19, `["format2"]`)
	clock.awaitArmed(t, 12)
	if generation.currentCore() != nil {
		t.Fatal("refresh accepted a response behind the last core notice")
	}
}

// Whether core's answer lists the one gate these tests' answers open.
func testCoreListsTheGate(core *SidecarSyncCore) bool {
	return core != nil && slices.Contains(core.Gates, "format2")
}
