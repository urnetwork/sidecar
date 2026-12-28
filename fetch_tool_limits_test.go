//go:build !ios_extension && !sidecar_http && !js

// web_fetch at the device's limits (fetch_tool.go's rates row; DESIGN-THIRD-PASS §53.6 and §53.9's MANY-7; R-MANY-4):
// a real fetcher over an in-process site, its time the test clock's. What a refused call leaves is read from the
// counts themselves.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// A tool's fetcher over client, its sessions open's: what webFetchSidecarFetcher is over a Sidecar's.
type testWebFetchClientFetcher struct {
	client *FetchClient
	open   FetchSessionOpener
}

// See webFetchTurns.
func (self *testWebFetchClientFetcher) Turn(ctx context.Context, rawUrl string) error {
	return self.client.Turn(ctx, rawUrl)
}

// See WebFetchFetcher.
func (self *testWebFetchClientFetcher) Fetch(ctx context.Context, rawUrl string, route *ComputeRoutePolicy) (*FetchedPage, error) {
	return self.client.GetOpening(ctx, rawUrl, self.open)
}

// A web_fetch world whose tool fetches from a site answering any path, at the limits of one device.
type testWebFetchLimitsWorld struct {
	*testWebFetchWorld
	clock  *harnessTestClock
	client *FetchClient
	// the device's windows, one place each session takes and gives back
	windows *DeviceLimit
}

func newTestWebFetchLimitsWorld(t *testing.T, windowMaxCount int, edit func(settings *FetchSettings)) *testWebFetchLimitsWorld {
	t.Helper()
	site := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(writer, "the text at %s", request.URL.Path)
	}))
	t.Cleanup(site.Close)
	world := &testWebFetchLimitsWorld{testWebFetchWorld: newTestWebFetchWorld(t, edit), clock: newHarnessTestClock()}
	client, err := NewFetchClient(&FetchClientArgs{Settings: world.settings, Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	world.client = client
	world.windows = NewDeviceLimit(&DeviceLimitArgs{On: "test windows", MaxCount: windowMaxCount, Clock: world.clock})
	session := &testWebFetchSession{listener: site.Listener.Addr().String(), settings: world.settings, check: &EgressAddressCheck{},
		names: map[string][]netip.Addr{"site.example": {netip.MustParseAddr("203.0.113.80")}}}
	world.tool, err = NewWebFetchTool(&WebFetchToolArgs{
		Settings: world.settings,
		Policy:   world.policy,
		Fetcher: &testWebFetchClientFetcher{client: client, open: func(ctx context.Context) (FetchSession, error) {
			call, _ := deviceCallOf(ctx, &DeviceCallArgs{Clock: world.clock})
			place, err := world.windows.takeWindow(ctx, call)
			if err != nil {
				return nil, sidecarEgressRefusal(SidecarEgressCodeBusy, err, "every window is in use")
			}
			return &testWebFetchPlacedSession{testWebFetchSession: session, place: place}, nil
		}},
		View:    world.view,
		Secrets: func() (SafetySecretMatcher, error) { return &testFetchSecrets{}, nil },
		Clock:   world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return world
}

// A session that gives its place among the windows back at its end.
type testWebFetchPlacedSession struct {
	*testWebFetchSession
	place *DevicePlace
}

func (self *testWebFetchPlacedSession) Close() error {
	self.place.GiveBack()
	return nil
}

// Starts count fetches of the run, one each of a new agent, answering on answers.
func (self *testWebFetchLimitsWorld) start(count int, answers chan error) {
	for i := range count {
		go func() {
			_, err := self.tool.fetch(self.t.Context(), webFetchCaller{runId: self.run.Id(), agentId: NewId(), tainted: self.run.Tainted}, fmt.Sprintf("http://site.example/%d", i), nil)
			answers <- err
		}()
	}
}

// The fetches counted against the run, against its agents, and the turns taken at the device's rate.
func (self *testWebFetchLimitsWorld) counts() (int, int, int) {
	self.tool.stateLock.Lock()
	defer self.tool.stateLock.Unlock()
	agentCount := 0
	for _, times := range self.tool.agentFetchTimes {
		agentCount += len(times)
	}
	self.client.rate.stateLock.Lock()
	defer self.client.rate.stateLock.Unlock()
	return self.tool.runFetchCounts[self.run.Id()], agentCount, len(self.client.rate.places)
}

// MANY-7: thirty fetches at once all succeed, five a second, none waiting past half its time.
func TestWebFetchesPastTheRateAllSucceed(t *testing.T) {
	world := newTestWebFetchLimitsWorld(t, 30, nil)
	start := world.clock.Now()
	answers := make(chan error, 30)
	world.start(30, answers)
	for waitingCount := 25; ; waitingCount -= 5 {
		awaitDeviceWaiters(t, world.client.rate, waitingCount)
		for range 5 {
			if err := <-answers; err != nil {
				t.Fatal(err)
			}
		}
		if waitingCount == 0 {
			break
		}
		world.clock.Advance(world.settings.DeviceFetchWindow)
	}
	if waited := world.clock.Now().Sub(start); world.settings.FetchTimeout/2 < waited {
		t.Errorf("the last waited %s", waited)
	}
	if runCount, agentCount, _ := world.counts(); runCount != 30 || agentCount != 30 {
		t.Errorf("counted %d for the run and %d for its agents", runCount, agentCount)
	}
}

// MANY-7: with the rate held shut, fetches past it are refused at half their time, each with a time of its own to try
// again, and count against nothing.
func TestWebFetchRefusedAtTheRateCountsNothing(t *testing.T) {
	world := newTestWebFetchLimitsWorld(t, 30, func(settings *FetchSettings) { settings.DeviceFetchWindow = time.Hour })
	answers := make(chan error, 8)
	world.start(5, answers)
	for range 5 {
		if err := <-answers; err != nil {
			t.Fatal(err)
		}
	}
	world.start(3, answers)
	awaitDeviceWaiters(t, world.client.rate, 3)
	world.clock.Advance(world.settings.FetchTimeout / 2)
	retries := map[time.Duration]bool{}
	for range 3 {
		err := <-answers
		refusal := (*FetchError)(nil)
		if !errors.As(err, &refusal) || refusal.Code != FetchCodeRateLimited || refusal.RetryAfter <= 0 {
			t.Fatalf("a fetch past the rate: %v", err)
		}
		retries[refusal.RetryAfter] = true
	}
	if len(retries) != 3 {
		t.Errorf("three refused at once are told to try again at %d times", len(retries))
	}
	if runCount, agentCount, turnCount := world.counts(); runCount != 5 || agentCount != 5 || turnCount != 5 {
		t.Errorf("counted %d for the run, %d for its agents and %d at the rate, not 5", runCount, agentCount, turnCount)
	}
}

// A fetch that passed the run's, the agent's and the device's rates and got no window gives all three back. One that
// got a window and failed at its site keeps them, since it left.
func TestWebFetchRefusedAWindowCountsNothing(t *testing.T) {
	world := newTestWebFetchLimitsWorld(t, 1, nil)
	held, err := world.windows.Take(t.Context(), &DeviceCall{Until: world.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	answers := make(chan error, 3)
	world.start(3, answers)
	awaitDeviceWaiters(t, world.windows, 3)
	if runCount, agentCount, turnCount := world.counts(); runCount != 3 || agentCount != 3 || turnCount != 3 {
		t.Fatalf("on their way: %d for the run, %d for its agents and %d at the rate", runCount, agentCount, turnCount)
	}
	world.clock.Advance(world.settings.FetchTimeout / 2)
	for range 3 {
		if err := <-answers; FetchCodeOf(err) != string(SidecarEgressCodeBusy) {
			t.Fatalf("a fetch with no window: %v", err)
		}
	}
	if runCount, agentCount, turnCount := world.counts(); runCount != 0 || agentCount != 0 || turnCount != 0 {
		t.Errorf("counted %d for the run, %d for its agents and %d at the rate for fetches that never left", runCount, agentCount, turnCount)
	}
	held.GiveBack()
	if _, err := world.tool.fetch(t.Context(), webFetchCaller{runId: world.run.Id(), agentId: NewId(), tainted: world.run.Tainted}, "http://gone.example/", nil); FetchCodeOf(err) != string(SidecarEgressCodeNoSuchHost) {
		t.Fatalf("a site with no address: %v", err)
	}
	if runCount, agentCount, turnCount := world.counts(); runCount != 1 || agentCount != 1 || turnCount != 1 {
		t.Errorf("a fetch that left counted %d, %d and %d", runCount, agentCount, turnCount)
	}
}

// The agents' fetches past the rate go in turns, so one agent's burst stands before no other's single fetch.
func TestWebFetchAgentsTakeTurns(t *testing.T) {
	world := newTestWebFetchLimitsWorld(t, 30, func(settings *FetchSettings) { settings.DeviceFetchSecondMaxCount = 1 })
	busy, quiet := NewId(), NewId()
	fetch := func(agentId Id) error {
		_, err := world.tool.fetch(t.Context(), webFetchCaller{runId: world.run.Id(), agentId: agentId, tainted: world.run.Tainted}, "http://site.example/", nil)
		return err
	}
	if err := fetch(busy); err != nil {
		t.Fatal(err)
	}
	// one more in line
	wait := func(agentId Id) chan error {
		answered := make(chan error, 1)
		count := world.client.rate.WaiterCount()
		go func() { answered <- fetch(agentId) }()
		awaitDeviceWaiters(t, world.client.rate, count+1)
		return answered
	}
	busyAnswers := []chan error{wait(busy), wait(busy), wait(busy)}
	quietAnswer := wait(quiet)
	world.clock.Advance(world.settings.DeviceFetchWindow)
	if err := <-busyAnswers[0]; err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.settings.DeviceFetchWindow)
	if err := <-quietAnswer; err != nil {
		t.Fatal(err)
	}
	awaitDeviceWaiters(t, world.client.rate, 2)
	for _, answer := range busyAnswers[1:] {
		world.clock.Advance(world.settings.DeviceFetchWindow)
		if err := <-answer; err != nil {
			t.Fatal(err)
		}
	}
}

// A run tainted while its fetch waited its turn asks again at its new tier: the fetch is not sent and counts nothing.
func TestWebFetchTaintedAsItWaits(t *testing.T) {
	world := newTestWebFetchLimitsWorld(t, 30, func(settings *FetchSettings) { settings.DeviceFetchSecondMaxCount = 1 })
	if _, err := world.client.rate.Take(t.Context(), &DeviceCall{Until: world.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	call := world.newCall()
	args := []byte(`{"url":"http://site.example/composed"}`)
	if tier := world.tool.RunTier(call, args); tier != HarnessToolTierRead {
		t.Fatalf("tier %s", tier)
	}
	answered := make(chan error, 1)
	go func() {
		_, err := world.tool.Execute(harnessCallContext(t.Context(), call), call.ToolCallId(), args, nil)
		answered <- err
	}()
	awaitDeviceWaiters(t, world.client.rate, 1)
	if err := world.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.settings.DeviceFetchWindow)
	if err := <-answered; !errors.Is(err, ErrWebFetchAskAgain) {
		t.Fatalf("a fetch whose run was tainted as it waited: %v", err)
	}
	if runCount, agentCount, turnCount := world.counts(); runCount != 0 || agentCount != 0 || turnCount != 0 {
		t.Errorf("counted %d for the run, %d for its agents and %d at the rate", runCount, agentCount, turnCount)
	}
}
