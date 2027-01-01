//go:build !ios_extension && !sidecar_http && !js

// The conversation's gates and events determine support readiness. Barriers hold a read across a newer credential,
// a source replacement, or a client close.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// A credential provider a test can hold at a barrier or fail on demand.
type testSupportStateToken func(ctx context.Context) (string, error)

// Calls the test's credential provider.
func (self testSupportStateToken) SupportToken(ctx context.Context) (string, error) {
	return self(ctx)
}

// A test's network support policy source.
type testSupportStateNetwork func() (*SupportNetworkSettings, error)

// Reads the test's policy.
func (self testSupportStateNetwork) SupportNetwork() (*SupportNetworkSettings, error) {
	return self()
}

// Fails promptly if a test barrier or operation stalls.
func testSupportStateAwait[T any](t *testing.T, values <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(testScaled(5 * time.Second)):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// Exercises the release and network gates through a passive state read.
func TestSupportStateReadsThePersonsGatesWithoutRequestingAToken(t *testing.T) {
	world := newTestSupportWorld(t)
	for _, test := range []struct {
		release bool
		host    bool
		token   bool
		egress  string
		paused  bool
		reason  SupportStateReason
	}{
		{release: false, host: false, token: false, egress: SupportEgressOff, paused: true, reason: SupportStateReleaseOff},
		{release: true, host: false, token: false, egress: SupportEgressOn, paused: false, reason: SupportStateNoHost},
		{release: true, host: true, token: false, egress: SupportEgressOn, paused: false, reason: SupportStateNoToken},
		{release: true, host: true, token: true, egress: SupportEgressOff, paused: false, reason: SupportStateOff},
		{release: true, host: true, token: true, egress: SupportEgressAutoOnly, paused: false, reason: SupportStateOff},
		{release: true, host: true, token: true, egress: SupportEgressOff, paused: true, reason: SupportStatePaused},
		{release: true, host: true, token: true, egress: SupportEgressPersons, paused: false, reason: ""},
		{release: true, host: true, token: true, egress: SupportEgressOn, paused: false, reason: ""},
	} {
		world.client.settings.ServiceEnabled = test.release
		world.sources.network = &SupportNetworkSettings{Egress: test.egress, Paused: test.paused}
		sources := world.sources.all()
		if !test.host {
			sources.Policy = nil
		}
		if test.token {
			sources.Tokens = testSupportStateToken(func(ctx context.Context) (string, error) {
				t.Fatal("State requested a token")
				return "", nil
			})
		} else {
			sources.Tokens = nil
		}
		world.client.SetSources(sources)
		want := SupportStateView{Version: 1, Open: test.reason == "", Reason: test.reason, Unasked: test.reason == ""}
		if got, err := world.client.State(); err != nil || got == nil || *got != want {
			t.Fatalf("state with %+v: %+v, %v", test, got, err)
		}
	}
	world.client.Close()
	if got, err := world.client.State(); !errors.Is(err, ErrSupportUnavailable) || got != nil {
		t.Fatalf("closed state: %+v, %v", got, err)
	}
}

// Keeps an unreadable installed policy from yielding a readiness view.
func TestSupportStateRequiresAReadableInstalledNetworkPolicy(t *testing.T) {
	world := newTestSupportWorld(t)
	sources := world.sources.all()
	sources.Network = testSupportStateNetwork(func() (*SupportNetworkSettings, error) {
		return nil, ErrComputePolicyUnread
	})
	world.client.SetSources(sources)
	if got, err := world.client.State(); !errors.Is(err, ErrComputePolicyUnread) || got != nil {
		t.Fatalf("state without a verified network policy: %+v, %v", got, err)
	}
}

// A test transport that selects which endpoint results to deliver.
type testSupportStateTransport func(request *http.Request) (*http.Response, error)

// Delivers the test's endpoint result.
func (self testSupportStateTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return self(request)
}

// Observes endpoint results and local credential failures on the ordinary events path.
func TestSupportStateSeparatesAnOutageFromAnUnavailableToken(t *testing.T) {
	world := newTestSupportWorld(t)
	transport := world.client.service.client.Transport
	unreachable := errors.New("test service unreachable")
	tokenUnavailable := errors.New("test token source unavailable")
	serviceErr := unreachable
	var tokenErr error
	var serviceStatus int
	serviceCalls := 0
	world.client.service.client.Transport = testSupportStateTransport(func(request *http.Request) (*http.Response, error) {
		serviceCalls += 1
		if serviceErr != nil {
			return nil, serviceErr
		}
		if serviceStatus != 0 {
			return &http.Response{StatusCode: serviceStatus, Body: http.NoBody}, nil
		}
		return transport.RoundTrip(request)
	})
	sources := world.sources.all()
	sources.Tokens = testSupportStateToken(func(ctx context.Context) (string, error) {
		if tokenErr != nil {
			return "", tokenErr
		}
		return world.sources.SupportToken(ctx)
	})
	world.client.SetSources(sources)
	stateIs := func(want SupportStateView) {
		t.Helper()
		if got, err := world.client.State(); err != nil || got == nil || *got != want {
			t.Fatalf("state: %+v, %v, want %+v", got, err, want)
		}
	}
	stateIs(SupportStateView{Version: 1, Open: true, Unasked: true})
	if err := world.client.pass(); !errors.Is(err, unreachable) {
		t.Fatalf("first read: %v", err)
	}
	stateIs(SupportStateView{Version: 1, Open: true})

	serviceErr = nil
	if err := world.client.pass(); err != nil {
		t.Fatalf("the recovered service: %v", err)
	}
	reachedAtMillis := world.clock.Now().UnixMilli()
	stateIs(SupportStateView{Version: 1, Open: true, Reached: true, ReachedAtMillis: reachedAtMillis})

	world.sources.network = &SupportNetworkSettings{Egress: SupportEgressOn, Paused: true}
	stateIs(SupportStateView{Version: 1, Reason: SupportStatePaused, Reached: true, ReachedAtMillis: reachedAtMillis})
	world.sources.network = nil

	world.clock.advance(time.Second)
	tokenErr = tokenUnavailable
	before := serviceCalls
	if err := world.client.pass(); supportServiceResultOf(err) != SupportLogPostResultUnauthorized {
		t.Fatalf("the token source failed: %v", err)
	}
	if serviceCalls != before {
		t.Fatalf("the failed credential caused %d service calls", serviceCalls-before)
	}
	stateIs(SupportStateView{Version: 1, Reason: SupportStateNoToken, Reached: true, ReachedAtMillis: reachedAtMillis})

	tokenErr = nil
	if _, _, err := world.client.hostAndToken(t.Context()); err != nil {
		t.Fatal(err)
	}
	stateIs(SupportStateView{Version: 1, Open: true, Reached: true, ReachedAtMillis: reachedAtMillis})

	serviceErr = unreachable
	if err := world.client.pass(); !errors.Is(err, unreachable) {
		t.Fatalf("later read: %v", err)
	}
	stateIs(SupportStateView{Version: 1, Open: true, ReachedAtMillis: reachedAtMillis})

	serviceErr = nil
	serviceStatus = http.StatusUnauthorized
	if err := world.client.pass(); supportServiceResultOf(err) != SupportLogPostResultUnauthorized {
		t.Fatalf("the service refused the read: %v", err)
	}
	stateIs(SupportStateView{Version: 1, Open: true, ReachedAtMillis: reachedAtMillis})

	world.sources.host = "other.example"
	stateIs(SupportStateView{Version: 1, Open: true, Unasked: true})
	world.client.SetSources(world.sources.all())
	stateIs(SupportStateView{Version: 1, Open: true, Unasked: true})
}

// Preserves newer credential observations and isolates reinstalled sources from older polls.
func TestSupportStateDiscardsLateCredentialResults(t *testing.T) {
	for _, replaceSources := range []bool{false, true} {
		world := newTestSupportWorld(t)
		entered := make(chan struct{})
		release := make(chan struct{})
		var holdCredential atomic.Bool
		sources := world.sources.all()
		sources.Tokens = testSupportStateToken(func(ctx context.Context) (string, error) {
			if holdCredential.CompareAndSwap(true, false) {
				close(entered)
				select {
				case <-release:
					return "", errors.New("test token source unavailable")
				case <-ctx.Done():
					return "", ctx.Err()
				}
			}
			return world.sources.SupportToken(ctx)
		})
		world.client.SetSources(sources)
		if err := world.client.pass(); err != nil {
			t.Fatalf("the first events read: %v", err)
		}
		reachedAtMillis := world.clock.Now().UnixMilli()
		done := make(chan error, 1)
		holdCredential.Store(true)
		go func() {
			done <- world.client.pass()
		}()
		testSupportStateAwait(t, entered, "the older poll's credential request")
		newer := make(chan error, 1)
		go func() {
			if replaceSources {
				world.client.SetSources(world.sources.all())
				world.client.SetSources(sources)
			}
			_, _, err := world.client.hostAndToken(t.Context())
			newer <- err
		}()
		if err := testSupportStateAwait(t, newer, "the newer credential request"); err != nil {
			t.Fatal(err)
		}
		close(release)
		if err := testSupportStateAwait(t, done, "the older poll"); supportServiceResultOf(err) != SupportLogPostResultUnauthorized {
			t.Fatalf("the older call's result: %v", err)
		}
		want := SupportStateView{Version: 1, Open: true, Unasked: replaceSources}
		if !replaceSources {
			want.Reached = true
			want.ReachedAtMillis = reachedAtMillis
		}
		if got, err := world.client.State(); err != nil || got == nil || *got != want {
			t.Fatalf("state after retired credential read, replace sources %t: %+v, %v, want %+v", replaceSources, got, err, want)
		}
	}
}

// Holds the view's network read across a credential change, source replacement, or client close.
func TestSupportStateRefusesChangesDuringThePolicyRead(t *testing.T) {
	for _, change := range []string{"credential", "sources", "close"} {
		world := newTestSupportWorld(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		entered := make(chan struct{})
		release := make(chan struct{})
		var holdPolicy, paused, tokenUnavailable atomic.Bool
		paused.Store(true)
		sources := world.sources.all()
		sources.Network = testSupportStateNetwork(func() (*SupportNetworkSettings, error) {
			if holdPolicy.CompareAndSwap(true, false) {
				close(entered)
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return &SupportNetworkSettings{Egress: SupportEgressOn, Paused: paused.Load()}, nil
		})
		sources.Tokens = testSupportStateToken(func(ctx context.Context) (string, error) {
			if tokenUnavailable.Load() {
				return "", errors.New("test token source unavailable")
			}
			return world.sources.SupportToken(ctx)
		})
		world.client.SetSources(sources)
		if _, _, err := world.client.hostAndToken(ctx); err != nil {
			t.Fatal(err)
		}
		if got, err := world.client.State(); err != nil || got == nil || got.Reason != SupportStatePaused {
			t.Fatalf("initial paused state: %+v, %v", got, err)
		}

		type stateResult struct {
			state *SupportStateView
			err   error
		}
		done := make(chan stateResult, 1)
		holdPolicy.Store(true)
		go func() {
			state, err := world.client.State()
			done <- stateResult{state: state, err: err}
		}()
		testSupportStateAwait(t, entered, "the state read's policy callback")
		changed := make(chan error, 1)
		go func() {
			var err error
			switch change {
			case "credential":
				tokenUnavailable.Store(true)
				_, _, err = world.client.hostAndToken(ctx)
				paused.Store(false)
			case "sources":
				world.client.SetSources(&SupportSources{})
			case "close":
				world.client.Close()
			}
			changed <- err
		}()
		if err := testSupportStateAwait(t, changed, change); change == "credential" && supportServiceResultOf(err) != SupportLogPostResultUnauthorized {
			t.Fatalf("the current credential result: %v", err)
		}
		close(release)
		if result := testSupportStateAwait(t, done, "the state read"); !errors.Is(result.err, ErrSupportUnavailable) || errors.Is(result.err, ErrSupportBusy) == (change == "close") || result.state != nil {
			t.Fatalf("state across %s change: %+v, %v", change, result.state, result.err)
		}

		got, err := world.client.State()
		switch change {
		case "credential":
			if err != nil || got == nil || got.Open || got.Reason != SupportStateNoToken {
				t.Fatalf("state after unpausing: %+v, %v", got, err)
			}
		case "sources":
			if err != nil || got == nil || got.Open || got.Reason != SupportStateNoHost {
				t.Fatalf("state after replacing the sources: %+v, %v", got, err)
			}
		case "close":
			if !errors.Is(err, ErrSupportUnavailable) || got != nil {
				t.Fatalf("state after closing: %+v, %v", got, err)
			}
		}
	}
}

// A manual client with an in-process transport, so the passive reads never need a listener.
func newTestPassiveSupportWorld(t *testing.T) *testSupportWorld {
	t.Helper()
	clock := newSupportLogTestClock()
	world := &testSupportWorld{
		t: t, clock: clock, host: &testSupportHost{},
		sources: &testSupportSources{host: testSupportServiceHost, current: 2, acknowledged: 2},
	}
	settings := DefaultSupportSettings()
	settings.ServiceEnabled = true
	store := newTestMemoryStore()
	client, err := NewSupportClient(&SupportClientArgs{
		Host: world.host, Settings: settings, Clock: clock, Sources: world.sources.all(), manual: true,
		Store: func() (SidecarStore, error) { return store, nil },
		HttpClient: &http.Client{Transport: testSupportStateTransport(func(_ *http.Request) (*http.Response, error) {
			t.Error("unexpected support transport call")
			return nil, errors.New("unexpected support transport call")
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	world.client = client
	return world
}

// Network restrictions stay separate from the person's switches and close without a current verified policy.
func TestSupportPersonSettingsProjectsTheNetworkRestrictions(t *testing.T) {
	world := newTestPassiveSupportWorld(t)
	person := SupportPersonKey{Agents: false, AgentLogs: true}
	if err := world.client.SetPersonKey(&person); err != nil {
		t.Fatal(err)
	}
	policy := func(network *SupportNetworkSettings) SupportNetworkSource {
		return testSupportStateNetwork(func() (*SupportNetworkSettings, error) { return network, nil })
	}
	unread := testSupportStateNetwork(func() (*SupportNetworkSettings, error) { return nil, ErrComputePolicyUnread })
	replaced := testSupportStateNetwork(func() (*SupportNetworkSettings, error) {
		world.client.SetSources(&SupportSources{})
		return defaultSupportNetworkSettings(), nil
	})
	for _, test := range []struct {
		name   string
		source SupportNetworkSource
		agents bool
		logs   bool
	}{
		{name: "verified defaults", source: policy(defaultSupportNetworkSettings()), agents: true, logs: true},
		{name: "logs off", source: policy(&SupportNetworkSettings{Egress: SupportEgressOn, Agents: true}), agents: true},
		{name: "agents off", source: policy(&SupportNetworkSettings{Egress: SupportEgressOn, Logs: true})},
		{name: "persons only", source: policy(&SupportNetworkSettings{Egress: SupportEgressPersons, Agents: true, Logs: true})},
		{name: "paused", source: policy(&SupportNetworkSettings{Egress: SupportEgressOn, Agents: true, Logs: true, Paused: true})},
		{name: "unread policy", source: unread},
		{name: "missing source"},
		{name: "replaced source", source: replaced},
	} {
		sources := world.sources.all()
		sources.Network = test.source
		world.client.SetSources(sources)
		got, err := world.client.PersonSettings()
		want := SupportSettingsView{SupportPersonKey: person, NetworkAgents: test.agents, NetworkLogs: test.logs}
		if err != nil || got == nil || *got != want {
			t.Errorf("%s: settings = %+v, %v, want %+v", test.name, got, err, want)
		}
	}
}

// A control wake reports the readiness reason without asking the installed credential provider to run.
func TestSupportPassiveWakeSharesStateReasons(t *testing.T) {
	world := newTestPassiveSupportWorld(t)
	for _, test := range []struct {
		state   SupportStateReason
		release bool
		host    bool
		token   bool
		network SupportNetworkSettings
	}{
		{state: SupportStateReleaseOff, network: SupportNetworkSettings{Egress: SupportEgressOn}},
		{state: SupportStateNoHost, release: true, network: SupportNetworkSettings{Egress: SupportEgressOn}},
		{state: SupportStateNoToken, release: true, host: true, network: SupportNetworkSettings{Egress: SupportEgressOn}},
		{state: SupportStateOff, release: true, host: true, token: true, network: SupportNetworkSettings{Egress: SupportEgressOff}},
		{state: SupportStatePaused, release: true, host: true, token: true, network: SupportNetworkSettings{Egress: SupportEgressOn, Paused: true}},
		{release: true, host: true, token: true, network: SupportNetworkSettings{Egress: SupportEgressOn}},
	} {
		world.client.settings.ServiceEnabled = test.release
		world.sources.network = &test.network
		sources := world.sources.all()
		if !test.host {
			sources.Policy = nil
		}
		sources.Tokens = nil
		if test.token {
			sources.Tokens = testSupportStateToken(func(_ context.Context) (string, error) {
				t.Fatal("passive readiness requested a token")
				return "", nil
			})
		}
		world.client.SetSources(sources)
		state, err := world.client.State()
		if err != nil || state == nil || state.Reason != test.state || state.Open != (test.state == "") || state.Reached {
			t.Fatalf("state with %+v = %+v, %v", test, state, err)
		}
		code := test.state
		if state.Open {
			code = SupportWakeReadUnsupported
		}
		wake := world.client.PassiveWakeView()
		if wake.Code != code || wake.Notifications != 0 || (wake.Message == "") != state.Open {
			t.Fatalf("wake with %+v = %+v, want readiness code %s", test, wake, code)
		}
	}
}

// A daemon control wake observes readiness while a message and its attachment remain due for the ordinary loop.
func TestSupportPassiveWakeNeverRunsTheDueOutbox(t *testing.T) {
	world := newTestPassiveSupportWorld(t)
	var requests atomic.Int64
	world.client.service.client.Transport = testSupportStateTransport(func(_ *http.Request) (*http.Response, error) {
		requests.Add(1)
		return nil, errors.New("unexpected support transport call")
	})
	result, err := world.send(&SupportSendArgs{
		Surface: SupportSurfacePerson, Text: "a queued support message",
		Files: []*SupportFile{{Name: "detail.txt", Data: []byte("support fixture")}},
	})
	if err != nil || result == nil || result.Outcome != SupportOutcomeQueued {
		t.Fatalf("Send = %+v, %v", result, err)
	}
	item, err := world.client.outboxItem(result.ClientRef)
	if err != nil || item == nil || item.State != supportOutboxPending || item.FileCount != 1 || item.NextMillis > world.clock.Now().UnixMilli() {
		t.Fatalf("due outbox = %+v, %v", item, err)
	}
	// Clear the ordinary wake from enqueueing before checking whether a control wake schedules a pass.
	select {
	case <-world.client.wake:
	default:
	}
	wake := world.client.PassiveWakeView()
	if wake.Code != SupportWakeReadUnsupported || wake.Notifications != 0 || requests.Load() != 0 {
		t.Fatalf("wake = %+v; transport calls = %d", wake, requests.Load())
	}
	select {
	case <-world.client.wake:
		t.Fatal("a passive wake scheduled an outbound pass")
	default:
	}
	item, err = world.client.outboxItem(result.ClientRef)
	if err != nil || item == nil || item.State != supportOutboxPending || item.Attempts != 0 || item.FileCount != 1 {
		t.Fatalf("outbox after passive wake = %+v, %v", item, err)
	}
}
