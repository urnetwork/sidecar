//go:build !ios_extension && !sidecar_http

// The same window boundary used by model calls. The fake reports the path it
// actually opened. Returning the wrong provider or country must end the window.
package sidecar

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// A synchronous clock for attempts with no network or goroutine.
type testModelExitClock struct {
	now time.Time
}

// See Clock.
func (self *testModelExitClock) Now() time.Time { return self.now }

// Move only when the caller waits.
func (self *testModelExitClock) After(wait time.Duration) <-chan time.Time {
	self.now = self.now.Add(wait)
	answer := make(chan time.Time, 1)
	answer <- self.now
	return answer
}

// No in-flight operation in this fixture can outlast its wait.
func (self *testModelExitClock) AfterFunc(wait time.Duration, f func()) func() bool {
	return func() bool { return true }
}

// A trap for any attempt to dial before opening a checked window.
type testModelWindow struct {
	ServiceEgressDialSession
	id      Id
	country string
	closed  bool
}

// See ServiceEgressDialSession.
func (self *testModelWindow) Exit() (Id, string) { return self.id, self.country }

// See ServiceEgressDialSession.
func (self *testModelWindow) Close() error { self.closed = true; return nil }

// One path only. A wrong route fails the test at the call, including retries.
type testModelRoute struct {
	t        *testing.T
	mode     AclComputeEgress
	country  string
	selector string
	id       Id
	attempts int
	away     int
	window   *testModelWindow
}

// The window or a scripted failure.
func (self *testModelRoute) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	self.t.Helper()
	self.attempts++
	if !args.Model || args.Egress != self.mode || args.RequiredCountry != self.country || args.Exit != self.selector || (self.id != (Id{}) && (args.ClientId == nil || *args.ClientId != self.id)) {
		self.t.Fatalf("attempt %d used another way: %+v", self.attempts, args)
	}
	if self.attempts <= self.away {
		return nil, ErrServiceEgressUnavailable
	}
	return self.window, nil
}

// The service route under a steady policy.
func (self *testModelRoute) dialer() *ModelEgressDialer {
	return &ModelEgressDialer{settings: DefaultPlanSettings(), clock: &testModelExitClock{now: time.Unix(100, 0)}, route: func(context.Context, *modelEgressRequest) (ServiceEgressDialer, string, error) {
		return self, self.selector, nil
	}}
}

// Every choice has exactly one allowed session mode.
func TestModelEgressEachChoiceShowsItsAddressAlone(t *testing.T) {
	for _, test := range []struct {
		choice            ModelEgress
		mode              AclComputeEgress
		country, selector string
	}{
		{choice: ModelEgressDevice, mode: AclComputeEgressDirect},
		{choice: ModelEgressAuto, mode: AclComputeEgressAuto},
		{choice: "auto:ca", mode: AclComputeEgressAuto, country: "ca"},
		{choice: "exit:home", mode: AclComputeEgressExits, selector: "sidecar:" + NewId().String()},
	} {
		route := &testModelRoute{t: t, mode: test.mode, country: test.country, selector: test.selector, window: &testModelWindow{id: NewId(), country: strings.ToUpper(test.country)}}
		window, err := route.dialer().open(t.Context(), &modelEgressRequest{choice: test.choice, provider: "engy"})
		if err != nil || window != route.window || route.attempts != 1 {
			t.Fatalf("%s: %v", test.choice, err)
		}
		window.Close()
	}
}

// Keep asking for that exit, then name it and offer choices. No fallback.
func TestModelEgressAwayFailsAfter20sNamingIt(t *testing.T) {
	route := &testModelRoute{t: t, mode: AclComputeEgressExits, selector: "sidecar:" + NewId().String(), away: 100}
	dialer := route.dialer()
	start := dialer.clock.Now()
	_, err := dialer.open(t.Context(), &modelEgressRequest{choice: "exit:home", provider: "engy"})
	var unavailable *ModelEgressUnavailable
	if !errors.As(err, &unavailable) || !strings.Contains(err.Error(), "exit:home") || !strings.Contains(err.Error(), "egress_unavailable") || dialer.clock.Now().Sub(start) != 20*time.Second || route.attempts != 20 {
		t.Fatalf("%v after %v, %d attempts", err, dialer.clock.Now().Sub(start), route.attempts)
	}
}

// A recovery during the bounded wait permits the original selection.
func TestModelEgressExitBackAgain(t *testing.T) {
	route := &testModelRoute{t: t, mode: AclComputeEgressExits, selector: "sidecar:" + NewId().String(), away: 3, window: &testModelWindow{}}
	window, err := route.dialer().open(t.Context(), &modelEgressRequest{choice: "exit:home", provider: "engy"})
	if err != nil || window != route.window || route.attempts != 4 {
		t.Fatal(err)
	}
	window.Close()
}

// A plan must use its stored provider and country on every attempt, even
// though another provider in the same country might be available.
func TestModelEgressPlanKeepsOneExit(t *testing.T) {
	id := NewId()
	for _, window := range []*testModelWindow{{id: id, country: "CA"}, {id: id, country: "gb"}, {id: NewId(), country: "ca"}} {
		route := &testModelRoute{t: t, mode: AclComputeEgressAuto, country: "ca", id: id, window: window}
		opened, err := route.dialer().open(t.Context(), &modelEgressRequest{provider: "grok", choice: "auto:ca", plan: true, pin: &ServiceExit{ClientId: id, Country: "ca"}})
		if window.id == id && window.country == "CA" {
			if err != nil || opened != window {
				t.Fatal(err)
			}
			opened.Close()
		} else if err == nil || !window.closed || route.attempts != 20 {
			t.Fatal("a different exit was usable")
		}
	}
}

// One login serves a page and a computer of a person whose choice is device. The page's calls leave by auto and keep one
// exit in the login, the computer's leave by itself, and neither writes over what the other reads there (§30.8).
func TestPlanExitOfAPageAndAComputer(t *testing.T) {
	_, _, _, desktop := newTestPlanWorld(t)
	ctx := t.Context()
	if _, err := desktop.plans.Save(ctx, testPlanGrokSave("example-refresh", "example-access", testPlanHostIdDesktop)); err != nil {
		t.Fatal(err)
	}
	id := NewId()
	// a call from one of the two, up to the lookup its window refuses, and the login after it
	call := func(route *testModelRoute, page bool) *ConnectionEntry {
		t.Helper()
		renewer, err := newPlanRenewer(&planRenewerArgs{
			Store: desktop.plans, Page: func() bool { return page }, Clock: &testModelExitClock{now: time.UnixMilli(1_790_000_000_000)},
			Notes: func() (SidecarStore, error) { return nil, errors.New("no renewal is due") },
			Http: func(context.Context, string, ModelEgress) (*http.Client, error) {
				return nil, errors.New("no renewal is due")
			},
			Choice: func(context.Context, string) (ModelEgress, error) { return ModelEgressDevice, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		access, err := renewer.PlanToken(ctx, PlanIdGrok)
		if err != nil {
			t.Fatal(err)
		}
		access.Clear()
		client, err := newModelPlanClient(ctx, desktop.plans, route.dialer(), PlanIdGrok, access.Egress, page)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://issuer.device.example/token", nil)
		if err != nil {
			t.Fatal(err)
		}
		attempts := route.attempts
		if _, err := client.Transport.RoundTrip(request); !errors.Is(err, ErrPlanRefused) || route.attempts != attempts+1 {
			t.Fatalf("a call in a page %t: %v after %d windows", page, err, route.attempts-attempts)
		}
		entry, err := desktop.plans.Get(ctx, PlanIdGrok)
		if err != nil {
			t.Fatal(err)
		}
		return entry
	}
	pageRoute := &testModelRoute{t: t, mode: AclComputeEgressAuto, window: &testModelWindow{id: id, country: "ca"}}
	computerRoute := &testModelRoute{t: t, mode: AclComputeEgressDirect, window: &testModelWindow{}}
	first := call(pageRoute, true)
	if first.Connection.Plan.Egress != ModelEgressDevice || first.Connection.Exit == nil || first.Connection.Exit.ClientId != id {
		t.Fatalf("the login after the page's first call: %s, exit %+v", first.Connection.Plan.Egress, first.Connection.Exit)
	}
	// every later window of the page's must be of the exit it kept
	pageRoute.id = id
	for range 2 {
		if entry := call(computerRoute, false); entry.Version != first.Version {
			t.Fatal("the computer's call wrote the login")
		}
		if entry := call(pageRoute, true); entry.Version != first.Version {
			t.Fatal("the page's next call wrote the login")
		}
	}
	// an earlier build's page left auto there: the next token of either puts the person's choice back, once, and the page
	// then keeps one exit again
	for _, page := range []bool{true, false} {
		if _, err := desktop.plans.Update(ctx, first.RepoId, func(connection *Connection) (*Connection, error) {
			connection.Plan.Egress = ModelEgressAuto
			return connection, nil
		}); err != nil {
			t.Fatal(err)
		}
		pageRoute.id, pageRoute.window = Id{}, &testModelWindow{id: NewId(), country: "ca"}
		route := computerRoute
		if page {
			route = pageRoute
		}
		if entry := call(route, page); entry.Connection.Plan.Egress != ModelEgressDevice {
			t.Fatalf("a call in a page %t left %s", page, entry.Connection.Plan.Egress)
		}
		entry := call(pageRoute, true)
		if entry.Connection.Exit == nil || entry.Connection.Exit.ClientId != pageRoute.window.id {
			t.Fatalf("the page's exit afterwards: %+v", entry.Connection.Exit)
		}
		pageRoute.id = pageRoute.window.id
		if again := call(pageRoute, true); again.Version != entry.Version {
			t.Fatal("the page's next call wrote the login")
		}
	}
}

// A person's models key, as a Sidecar reads it from its harness's container.
type testPlanChoiceKey struct {
	HarnessContainer
	data string
}

// See enclaveInferenceSettings.
func (self *testPlanChoiceKey) sponsorConfig(context.Context) (*MemberHarnessConfigRead, error) {
	object, err := parseHarnessConfig([]byte(self.data), DefaultModelsKeySettings())
	return &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceFile, data: []byte(self.data), object: object}, err
}

// What a login stores is the person's own choice on every leg, so in a page too device is stored as device.
func TestPlanExitStoredAsThePersonChose(t *testing.T) {
	for _, test := range []struct {
		data string
		want ModelEgress
	}{
		{data: `{"version": 1, "models": {}}`, want: ModelEgressDevice},
		{data: `{"version": 1, "models": {"egress": {"grok": "device"}}}`, want: ModelEgressDevice},
		{data: `{"version": 1, "models": {"egress": {"grok": "auto:ca"}}}`, want: "auto:ca"},
	} {
		sidecar := &Sidecar{settings: &SidecarSettings{
			Harness: &HarnessSettings{container: &testPlanChoiceKey{data: test.data}}, ModelsKey: DefaultModelsKeySettings(), Infer: DefaultInferSettings(),
		}}
		if choice, err := sidecar.modelPlanChoice(t.Context(), PlanIdGrok); err != nil || choice != test.want {
			t.Fatalf("%s is stored as %q: %v", test.data, choice, err)
		}
	}
}

// Neither local work nor an unavailable enclave opens any window.
func TestModelEgressLocalSendsNothing(t *testing.T) {
	route := &testModelRoute{t: t}
	for _, request := range []*modelEgressRequest{{provider: computeLocalProvider, choice: ModelEgressDevice}, {provider: "engy", choice: "enclave:lab"}} {
		if _, err := route.dialer().open(t.Context(), request); err == nil || route.attempts != 0 {
			t.Fatal("unexpected network call")
		}
	}
}

// Config names distinguish the two devices. Ambiguity fails closed.
func TestChosenExitOneOfTwoNames(t *testing.T) {
	first, second := NewId(), NewId()
	names := map[Id]string{first: "home", second: "home-2"}
	if id, ok := modelExitId(names, "home-2"); !ok || id != second {
		t.Fatal("wrong device")
	}
	names[first] = "home-2"
	if _, ok := modelExitId(names, "home-2"); ok {
		t.Fatal("ambiguous name")
	}
}

// Prevent any actual network call. The test observes whether the route got
// as far as a lookup of the signed issuer.
func (self *testModelWindow) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, ErrServiceEgressUnavailable
}

// Refusals before a request leaves do not spend a renewal token. The pin
// survives the failed lookup, and a revoked policy ends further attempts.
func TestModelEgressPlanRejectsOtherOriginsAndKeepsItsPin(t *testing.T) {
	source, err := NewPlanDefinitionsForTest([]byte(testPlansLine), 7)
	if err != nil {
		t.Fatal(err)
	}
	id := NewId()
	window := &testModelWindow{id: id, country: "ca"}
	route := &testModelRoute{t: t, mode: AclComputeEgressAuto, country: "ca", window: window}
	transport := &planModelTransport{store: &PlanStore{definitions: source}, dialer: route.dialer(), planId: PlanIdGrok, choice: "auto:ca", definition: source.definitions.Get(PlanIdGrok)}
	send := func(address string) {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := transport.RoundTrip(request); !errors.Is(err, ErrPlanRefused) {
			t.Fatal(err)
		}
	}
	send("https://other.example/token")
	send("http://issuer.device.example/token")
	if route.attempts != 0 {
		t.Fatal("an unauthorized host opened a window")
	}
	send("https://issuer.device.example/token")
	if pin := transport.PlanExit(); pin == nil || pin.ClientId != id || !window.closed {
		t.Fatal("missing provider pin or leaked window")
	}
	route.id = id
	send("https://issuer.device.example/token")
	if err := source.Set([]byte("[]"), 8); err != nil {
		t.Fatal(err)
	}
	send("https://issuer.device.example/token")
	if route.attempts != 2 {
		t.Fatal("the old route survived policy withdrawal")
	}
}

// A window that finds the company's address, and dials what the test gives.
type testModelDialWindow struct {
	testModelWindow
	dial func() (net.Conn, error)
}

// See ServiceEgressDialSession.
func (self *testModelDialWindow) Resolve(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

// See ServiceEgressDialSession.
func (self *testModelDialWindow) DialPinned(context.Context, string, uint16, []netip.Addr) (net.Conn, error) {
	return self.dial()
}

// A plan's request says whether a byte of it may have left: refused where no connection came to be, so a renewal token is
// unspent, and a plain failure once one had, when the company may have taken the token.
func TestModelEgressPlanSaysWhetherAnythingLeft(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		conn, _, err := http.NewResponseController(writer).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		conn.Close()
	}))
	defer server.Close()
	const host = "example.com"
	source, err := NewPlanDefinitionsForTest([]byte(strings.ReplaceAll(testPlansLine, "issuer.device.example", host)), 7)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		dial func() (net.Conn, error)
		left bool
	}{
		{name: "no route", dial: func() (net.Conn, error) { return nil, errors.New("no route to host") }},
		{name: "a connection that ends in its handshake", dial: func() (net.Conn, error) {
			near, far := net.Pipe()
			far.Close()
			return near, nil
		}},
		{name: "an answer that never comes", left: true, dial: func() (net.Conn, error) { return net.Dial("tcp", server.Listener.Addr().String()) }},
	} {
		window := &testModelDialWindow{dial: test.dial}
		dialer := &ModelEgressDialer{settings: DefaultPlanSettings(), clock: &testModelExitClock{now: time.Unix(100, 0)},
			roots: func() (*x509.CertPool, error) {
				roots := x509.NewCertPool()
				roots.AddCert(server.Certificate())
				return roots, nil
			},
			route: func(context.Context, *modelEgressRequest) (ServiceEgressDialer, string, error) {
				return &testModelDialRoute{window: window}, "", nil
			}}
		transport := &planModelTransport{store: &PlanStore{definitions: source}, dialer: dialer, planId: PlanIdGrok, choice: ModelEgressDevice, definition: source.definitions.Get(PlanIdGrok)}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/token", strings.NewReader("token=synthetic"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := transport.RoundTrip(request); err == nil || errors.Is(err, ErrPlanRefused) == test.left || !window.closed {
			t.Errorf("%s: %v, the window closed %t", test.name, err, window.closed)
		}
	}
}

// The one window of a testModelDialWindow test.
type testModelDialRoute struct{ window ServiceEgressDialSession }

// See ServiceEgressDialer.
func (self *testModelDialRoute) Session(context.Context, *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	return self.window, nil
}
