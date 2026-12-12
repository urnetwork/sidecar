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
		want := SupportStateView{Version: 1, Open: test.reason == "", Reason: test.reason}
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
	stateIs(SupportStateView{Version: 1, Open: true})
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
	stateIs(SupportStateView{Version: 1, Open: true})
	world.client.SetSources(world.sources.all())
	stateIs(SupportStateView{Version: 1, Open: true})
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
		want := SupportStateView{Version: 1, Open: true}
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
		if result := testSupportStateAwait(t, done, "the state read"); !errors.Is(result.err, ErrSupportUnavailable) || result.state != nil {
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
