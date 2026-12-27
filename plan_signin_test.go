//go:build !ios_extension && !sidecar_http && !js

// Sign-in on a synthetic company and the same encrypted connection store as renewals.
package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A fixture account used only for the second-account confirmation.
const testPlanSecondPerson = "second-person"

// The issuer's browser registration fixture takes the signed-in person as an extra
// input. Attach it at the fixture boundary, never in the device's form.
type testSigninTransport struct {
	base             http.RoundTripper
	issuer           *computetest.FakePlanIssuer
	person           string
	refuseRevocation bool
	beforeRevoke     func()
}

// Synthetic requests only, with one optional scripted revocation refusal.
func (self *testSigninTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.String() == self.issuer.RegistrationEndpoint() {
		body, err := io.ReadAll(request.Body)
		request.Body.Close()
		if err != nil {
			return nil, err
		}
		form, err := url.ParseQuery(string(body))
		if err != nil || form.Has("person") || form.Get("client_name") != "Test Client" || form.Get("client_id") != "synthetic-browser-registration" {
			return nil, errors.New("unexpected registration form")
		}
		form.Set("person", self.person)
		encoded := form.Encode()
		request = request.Clone(request.Context())
		request.Body = io.NopCloser(strings.NewReader(encoded))
		request.ContentLength = int64(len(encoded))
	}
	if request.URL.String() == self.issuer.RevocationEndpoint() {
		if self.beforeRevoke != nil {
			self.beforeRevoke()
		}
		if self.refuseRevocation {
			return nil, errors.New("fixture revocation unavailable")
		}
	}
	return self.base.RoundTrip(request)
}

// A single fake time line. Each device-code wait advances to its next poll.
// An early wake on the first poll makes the issuer answer slow_down.
type testSigninClock struct {
	sidecar.Clock
	world   *sidecar.ConnectWorldForTest
	waits   []time.Duration
	early   bool
	polling bool
	// called on the waiting goroutine once a wait of the sign-in's was set, or passed at once as a poll's is; nil for none
	waited func(wait time.Duration)
}

// Move the issuer and waiting device together, without wall-clock scheduling.
func (self *testSigninClock) After(wait time.Duration) <-chan time.Time {
	if !self.polling {
		return self.Clock.After(wait)
	}
	self.waits = append(self.waits, wait)
	if self.early {
		wait /= 2
		self.early = false
	}
	self.world.Advance(wait)
	if self.waited != nil {
		self.waited(wait)
	}
	wake := make(chan time.Time, 1)
	wake <- self.Now()
	return wake
}

// A poll's pace is a wait of Appendix K, which sets its timer so: here it passes at once, as After's does. A request's
// own limit, longer than any poll's pace, stays on the time line.
func (self *testSigninClock) AfterFunc(wait time.Duration, function func()) (stop func() bool) {
	if !self.polling || sidecar.DefaultOauthSettings().TokenRequestTimeout <= wait {
		stop := self.Clock.AfterFunc(wait, function)
		if self.waited != nil && !self.polling {
			self.waited(wait)
		}
		return stop
	}
	<-self.After(wait)
	function()
	return func() bool { return false }
}

// Two issuers on one test listener, with a switchable signed-policy source.
type testSigninWorld struct {
	*testPlanFixture
	browser  *computetest.FakePlanIssuer
	route    *testSigninTransport
	clock    *testSigninClock
	settings *sidecar.PlanSettings
	deviceA  *sidecar.PlanDeviceForTest
	signin   *sidecar.PlanSignin
	end      *sidecar.PlanEnd
}

// Build the fixture line from the synthetic device-code definition plus a browser plan.
func newTestSigninWorld(t *testing.T) *testSigninWorld {
	t.Helper()
	base := newTestPlanFixture(t)
	browser, err := computetest.NewFakePlanIssuer(&computetest.FakePlanIssuerArgs{Kind: computetest.FakePlanChatGpt, Beside: base.issuer, Clock: base.world.Clock(), Seed: "plan-signin"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(browser.Close)
	for _, person := range []string{testPlanPerson, testPlanSecondPerson} {
		if err := browser.AddPerson(person); err != nil {
			t.Fatal(err)
		}
	}
	line := testPlanLine(testPlanIssuerHost(t, base.issuer), base.issuer.DeviceClientId(), true)
	var definitions []map[string]any
	if err := json.Unmarshal(line, &definitions); err != nil {
		t.Fatal(err)
	}
	chat := map[string]any{
		"id": "chatgpt", "name": "ChatGPT", "on": true, "disclosure": "plan:chatgpt",
		"hosts": map[string]string{"issuer": "https://" + testPlanIssuerHost(t, browser), "api": "https://api.chatgpt.plan.example"},
		"api":   definitions[0]["api"], "errors": definitions[0]["errors"],
		"signin":  map[string]any{"kind": "browser", "client_id": "synthetic-browser-registration", "name_hint": "Test Client", "register_at_first_use": true, "pkce": "S256", "scopes": []string{"openid", "email", "offline_access", "fixture_plan"}},
		"renewal": map[string]any{"kind": "strict", "grace_seconds": 0, "access_token_seconds": 3600},
	}
	line, err = json.Marshal(append(definitions, chat))
	if err != nil {
		t.Fatal(err)
	}
	if err := base.definitions.Set(line, testPlanPolicyVersion); err != nil {
		t.Fatal(err)
	}
	route := &testSigninTransport{base: base.transport.base, issuer: browser, person: testPlanPerson}
	base.transport.base = route
	clock := &testSigninClock{Clock: base.world.Clock(), world: base.world}
	settings := sidecar.DefaultPlanSettings()
	settings.SignInOn = true
	device := base.device(nil)
	signin, end := device.TestSignin(settings, clock, false)
	return &testSigninWorld{testPlanFixture: base, browser: browser, route: route, clock: clock, settings: settings, deviceA: device, signin: signin, end: end}
}

// The person's browser confirmation.
func testPlanBrowserArgs() *sidecar.PlanSigninArgs {
	return &sidecar.PlanSigninArgs{Origin: sidecar.SidecarActConfirmed, PlanId: sidecar.PlanIdChatGpt}
}

// Begin a sign-in through the actual registration and loopback.
func (self *testSigninWorld) begin(signin *sidecar.PlanSignin) *sidecar.PlanSigninBrowser {
	self.t.Helper()
	self.clock.polling = false
	flow, err := signin.BeginBrowser(self.t.Context(), testPlanBrowserArgs())
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(flow.Close)
	return flow
}

// Drive a synthetic person through the company's authorization endpoint.
func (self *testSigninWorld) authorize(flow *sidecar.PlanSigninBrowser, claims map[string]any) string {
	self.t.Helper()
	redirect, err := self.browser.SignIn(self.t.Context(), flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: self.route.person, IdTokenClaims: claims})
	if err != nil || redirect.Code == "" {
		self.t.Fatalf("authorization failed: %v", err)
	}
	return redirect.Url
}

// The person's browser goes where the company sent it: the loopback of this device.
func (self *testSigninWorld) follow(flow *sidecar.PlanSigninBrowser) {
	self.t.Helper()
	if !flow.Loopback().Address().Addr().IsLoopback() {
		self.t.Fatal("redirect left the device")
	}
	redirect := self.authorize(flow, nil)
	request, err := http.NewRequestWithContext(self.t.Context(), http.MethodGet, redirect, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	if request.URL.Host != flow.Loopback().Address().String() {
		self.t.Fatal("unexpected redirect host")
	}
	client := &http.Client{Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		self.t.Fatal(err)
	}
	response.Body.Close()
}

// The loopback redirect, exchange and write.
func (self *testSigninWorld) connect() *sidecar.PlanSigninResult {
	self.t.Helper()
	flow := self.begin(self.signin)
	self.follow(flow)
	result, err := flow.Wait(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	return result
}

// The daemon and its caller each give a request this long of its own work, and the time a person takes over the company's
// page is none of it (DESIGN.md §5.8). Someone who signs in a minute after the page opened is signed in.
func TestPlanBrowserWaitsForItsPersonPastTheRequestTimeout(t *testing.T) {
	fixture := newTestSigninWorld(t)
	flow := fixture.begin(fixture.signin)
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	timeout := sidecar.DefaultSidecarSettings().LocalSettings.RequestTimeout
	ctx, cancel := sidecar.WithRequestTimeout(t.Context(), clock, timeout)
	defer cancel()
	fixture.clock.waited = func(time.Duration) {
		// the first wait is for the person, the exchange's own come after it
		fixture.clock.waited = nil
		clock.Advance(2 * timeout)
		if err := ctx.Err(); err != nil {
			t.Errorf("the sign-in's request ended while its person was in the browser: %v", err)
			return
		}
		fixture.follow(flow)
	}
	result, err := flow.Wait(ctx)
	if err != nil || result == nil || result.How != sidecar.PlanSigninNew {
		t.Fatalf("a sign-in its person took %s over: %+v, %v", 2*timeout, result, err)
	}
	// what the request does after the person answered is its own work again
	clock.Advance(timeout)
	if err := ctx.Err(); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the request goes on past its timeout after the wait: %v", err)
	}
}

// Off by default, even on an approval-capable device with a valid policy.
func TestPlanSignInDark(t *testing.T) {
	fixture := newTestSigninWorld(t)
	signin, end := fixture.deviceA.TestSignin(sidecar.DefaultPlanSettings(), fixture.clock, false)
	if _, err := signin.BeginBrowser(t.Context(), testPlanBrowserArgs()); !errors.Is(err, sidecar.ErrPlanSigninDark) {
		t.Fatal(err)
	}
	if _, err := signin.BeginDeviceCode(t.Context(), testPlanCodeArgs()); !errors.Is(err, sidecar.ErrPlanSigninDark) {
		t.Fatal(err)
	}
	if _, err := end.Replace(t.Context(), &sidecar.PlanReplaceArgs{Origin: sidecar.SidecarActConfirmed, PlanId: sidecar.PlanIdChatGpt}); !errors.Is(err, sidecar.ErrPlanSigninDark) {
		t.Fatal(err)
	}
	if len(fixture.issuer.Requests())+len(fixture.browser.Requests()) != 0 {
		t.Fatal("a dark build sent a request")
	}
}

// Neither a caller's assertion nor using a non-personal device can start sign-in.
func TestPlanConnectRefusedToAgentMcpEnclaveAndTagged(t *testing.T) {
	fixture := newTestSigninWorld(t)
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActHook, sidecar.SidecarActMcp, sidecar.SidecarActUnconfirmed} {
		args := testPlanBrowserArgs()
		args.Origin = origin
		if _, err := fixture.signin.BeginBrowser(t.Context(), args); !errors.Is(err, sidecar.ErrPlanSigninRefused) {
			t.Fatal(err)
		}
	}
	for _, args := range []*sidecar.ConnectDeviceArgsForTest{{Tagged: true}, {NotApprovalCapable: true}, {ReadOnly: true}, nil} {
		signin, _ := fixture.device(args).TestSignin(fixture.settings, fixture.clock, args == nil)
		if _, err := signin.BeginBrowser(t.Context(), testPlanBrowserArgs()); !errors.Is(err, sidecar.ErrPlanSigninRefused) {
			t.Fatal(err)
		}
	}
	if len(fixture.browser.Requests()) != 0 {
		t.Fatal("a refused caller reached the company")
	}
}

// Disclosure acknowledgment precedes discovery, registration and any code.
func TestPlanConnectDisclosureFirst(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.world.Disclosures().AcknowledgeAll(false)
	if _, err := fixture.signin.BeginBrowser(t.Context(), testPlanBrowserArgs()); err == nil {
		t.Fatal("missing disclosure accepted")
	}
	if _, err := fixture.signin.BeginDeviceCode(t.Context(), testPlanCodeArgs()); err == nil {
		t.Fatal("missing disclosure accepted")
	}
	if len(fixture.issuer.Requests())+len(fixture.browser.Requests()) != 0 {
		t.Fatal("sent before acknowledgment")
	}
	fixture.world.Disclosures().Acknowledge("plan:chatgpt", 1)
	fixture.begin(fixture.signin)
}

// A network that cannot keep the login yet says so before the person is sent to either company.
func TestPlanConnectAsksWhetherTheLoginCanBeKept(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.deviceA.Device.AdmitVersionlessForTest(false)
	if _, err := fixture.signin.BeginBrowser(t.Context(), testPlanBrowserArgs()); !errors.Is(err, sidecar.ErrPlanSigninUnkept) {
		t.Fatal(err)
	}
	if _, err := fixture.signin.BeginDeviceCode(t.Context(), testPlanCodeArgs()); !errors.Is(err, sidecar.ErrPlanSigninUnkept) {
		t.Fatal(err)
	}
	if len(fixture.issuer.Requests())+len(fixture.browser.Requests()) != 0 {
		t.Fatal("the company was asked for a login the network cannot keep")
	}
	fixture.deviceA.Device.AdmitVersionlessForTest(true)
	fixture.begin(fixture.signin)
}

// A device asks core again after each change to the network and knows no answer until it comes. A sign-in waits for it
// before it asks the company and before it saves what the company gave, so no login is lost to another device's change.
func TestPlanSigninWaitsToHearWhetherTheLoginCanBeKept(t *testing.T) {
	fixture := newTestSigninWorld(t)
	device, waitMax := fixture.deviceA.Device, sidecar.DefaultPlanSettings().SignInGateWaitMax
	// what asking once answers meanwhile
	device.AdmitVersionlessForTest(false)
	waits := 0
	device.AwaitVersionlessForTest(func(_ context.Context, timeout time.Duration) (bool, error) {
		waits++
		if timeout != waitMax || timeout <= 0 {
			t.Errorf("a sign-in waits %v for the answer, want %v", timeout, waitMax)
		}
		return true, nil
	})
	fixture.connect()
	if waits != 2 {
		t.Errorf("the sign-in waited for the answer %d times, want once before the company and once before the save", waits)
	}

	sent := len(fixture.issuer.Requests()) + len(fixture.browser.Requests())
	// the gate is not known yet, or no client of the network's store runs that would ask for it
	for _, unheard := range []error{sidecar.ErrEvsFormat2GateUnknown, errors.New("no client runs")} {
		device.AwaitVersionlessForTest(func(context.Context, time.Duration) (bool, error) { return false, unheard })
		for name, begin := range map[string]func() error{
			"browser": func() error { _, err := fixture.signin.BeginBrowser(t.Context(), testPlanBrowserArgs()); return err },
			"code":    func() error { _, err := fixture.signin.BeginDeviceCode(t.Context(), testPlanCodeArgs()); return err },
		} {
			// no answer is not a no: the person is told to try again, not that their network cannot
			if err := begin(); sidecar.PlanControlError(err) != sidecar.ErrPlanSigninUnheard || errors.Is(err, sidecar.ErrPlanSigninUnkept) {
				t.Errorf("a %s sign-in with no answer from core, %v: %v", name, unheard, err)
			}
		}
	}
	device.AwaitVersionlessForTest(func(context.Context, time.Duration) (bool, error) { return false, context.Canceled })
	if _, err := fixture.signin.BeginBrowser(t.Context(), testPlanBrowserArgs()); !errors.Is(err, context.Canceled) || errors.Is(err, sidecar.ErrPlanSigninUnheard) {
		t.Errorf("a sign-in the person ended while it waited: %v", err)
	}
	if now := len(fixture.issuer.Requests()) + len(fixture.browser.Requests()); now != sent {
		t.Error("the company was asked for a login the network may not keep")
	}
}

// The company has answered while another device of the person's is making a repo for a login of its own: this device waits
// for that repo to settle before it says whether a login stands, so the person's sign-in is not lost to it.
func TestPlanSigninBesideAnotherDevicesHalfMadeRepo(t *testing.T) {
	fixture := newTestSigninWorld(t)
	flow := fixture.code("approve")
	reads := fixture.deviceA.HalfMadeRepoForTest(1, fixture.clock)
	result, err := flow.Wait(t.Context())
	if err != nil || result == nil || result.How != sidecar.PlanSigninNew || fixture.world.Connection(result.Entry.RepoId).State != sidecar.ConnectionStateActive {
		t.Fatalf("the sign-in beside a repo that settled answered %+v, %v", result, err)
	}
	if reads() < 2 {
		t.Errorf("the other device's repo was read %d times", reads())
	}
}

// A policy change after authorization stops the exchange on every device.
func TestPlanSigninChecksPolicyOnEveryDevice(t *testing.T) {
	fixture := newTestSigninWorld(t)
	second, _ := fixture.device(nil).TestSignin(fixture.settings, fixture.clock, false)
	flow := fixture.begin(second)
	redirect := fixture.authorize(flow, nil)
	sent := len(fixture.browser.Requests())
	if err := fixture.definitions.Set(nil, testPlanPolicyVersion+1); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Complete(t.Context(), redirect); !errors.Is(err, sidecar.ErrPlanOff) {
		t.Fatal(err)
	}
	if _, err := fixture.signin.BeginBrowser(t.Context(), testPlanBrowserArgs()); !errors.Is(err, sidecar.ErrPlanOff) {
		t.Fatal(err)
	}
	if len(fixture.browser.Requests()) != sent {
		t.Fatal("exchanged a code after the policy switched off")
	}
}

// A per-person client survives a new sign-in.
func TestPlanRegistersOncePerPerson(t *testing.T) {
	fixture := newTestSigninWorld(t)
	a := fixture.connect()
	b := fixture.connect()
	registration, ok := fixture.browser.Registration(testPlanPerson)
	if !ok || a.Entry.Connection.Tokens[0].ClientId != registration.ClientId || b.Entry.Connection.Tokens[0].ClientId != registration.ClientId || b.How != sidecar.PlanSigninAgain {
		t.Fatal("new client on a repeat sign-in")
	}
}

// The same device after restart presents its own saved host id. A second device makes another.
func TestPlanHostIdKeptAndPerDevice(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.begin(fixture.signin).Close()
	fixture.deviceA.Restart()
	again, _ := fixture.deviceA.TestSignin(fixture.settings, fixture.clock, false)
	fixture.begin(again).Close()
	registration, _ := fixture.browser.Registration(testPlanPerson)
	if len(registration.HostIds) != 1 || len(registration.HostIds[0]) != 32 {
		t.Fatal("host id changed")
	}
	other, _ := fixture.device(nil).TestSignin(fixture.settings, fixture.clock, false)
	fixture.begin(other).Close()
	registration, _ = fixture.browser.Registration(testPlanPerson)
	if len(registration.HostIds) != 2 {
		t.Fatal("two devices shared a host id")
	}
}

// A valid redirect spends the state. A bad one cannot be corrected or replayed.
func TestPlanPkceStateNonceSingleUse(t *testing.T) {
	fixture := newTestSigninWorld(t)
	flow := fixture.begin(fixture.signin)
	parsed, err := url.Parse(flow.AuthorizationUrl())
	if err != nil || parsed.Query().Get("code_challenge_method") != "S256" || parsed.Query().Get("nonce") == "" || parsed.Query().Get("state") == "" {
		t.Fatal("incomplete authorization")
	}
	redirect := fixture.authorize(flow, nil)
	if _, err := flow.Complete(t.Context(), redirect); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Complete(t.Context(), redirect); !errors.Is(err, sidecar.ErrPlanSigninSpent) {
		t.Fatal(err)
	}
	bad := fixture.begin(fixture.signin)
	if _, err := bad.Complete(t.Context(), bad.RedirectUri()+"?state=wrong"); !errors.Is(err, sidecar.ErrPlanSigninRedirect) {
		t.Fatal(err)
	}
	if _, err := bad.Complete(t.Context(), fixture.authorize(bad, nil)); !errors.Is(err, sidecar.ErrPlanSigninSpent) {
		t.Fatal(err)
	}
	expired := fixture.begin(fixture.signin)
	fixture.world.Advance(10 * time.Minute)
	if _, err := expired.Complete(t.Context(), expired.RedirectUri()); !errors.Is(err, sidecar.ErrPlanSigninExpired) {
		t.Fatal(err)
	}
}

// Invalid identity claims never produce a saved login.
func TestPlanIdTokenChecks(t *testing.T) {
	fixture := newTestSigninWorld(t)
	for _, claim := range []string{"iss", "aud", "nonce", "sub"} {
		flow := fixture.begin(fixture.signin)
		redirect := fixture.authorize(flow, map[string]any{claim: nil})
		if _, err := flow.Complete(t.Context(), redirect); !errors.Is(err, sidecar.ErrConnectIdToken) {
			t.Fatalf("%s: %v", claim, err)
		}
	}
	if _, err := fixture.deviceA.Plans.Get(t.Context(), sidecar.PlanIdChatGpt); !errors.Is(err, sidecar.ErrPlanNotConnected) {
		t.Fatal(err)
	}
}

// A host change, a fragment or a phone scheme on a desktop cannot take a redirect.
func TestPlanRedirectOnDeviceOnly(t *testing.T) {
	fixture := newTestSigninWorld(t)
	for _, target := range []string{"https://redirect.example/cb/chatgpt", "test.example:/cb/chatgpt"} {
		flow := fixture.begin(fixture.signin)
		if _, err := flow.Complete(t.Context(), target); !errors.Is(err, sidecar.ErrPlanSigninRedirect) {
			t.Fatal(err)
		}
	}
	flow := fixture.begin(fixture.signin)
	if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)+"#wrong"); !errors.Is(err, sidecar.ErrPlanSigninRedirect) {
		t.Fatal(err)
	}
}

// A second device can immediately use the saved credential without another exchange.
func TestPlanSavedBeforeFirstUse(t *testing.T) {
	fixture := newTestSigninWorld(t)
	other := fixture.device(nil)
	result := fixture.connect()
	other.Device.Sync(result.Entry.RepoId)
	fixture.deviceA.Device.Sync(result.Entry.RepoId)
	count := len(fixture.browser.Requests())
	access, err := other.Renewal.PlanToken(t.Context(), sidecar.PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer access.Clear()
	if result.How != sidecar.PlanSigninNew || !fixture.browser.CheckAccessToken(string(access.AccessToken())) || count != len(fixture.browser.Requests()) {
		t.Fatal("the saved token was not reused")
	}
}

// Both accounts are named only in the confirmation. The first login stays until confirmed.
func TestPlanSecondAccountNamesBoth(t *testing.T) {
	fixture := newTestSigninWorld(t)
	first := fixture.connect()
	fixture.route.person = testPlanSecondPerson
	second := fixture.begin(fixture.signin)
	_, err := second.Complete(t.Context(), fixture.authorize(second, nil))
	var asks *sidecar.PlanSecondAccountError
	if !errors.As(err, &asks) || asks.Standing != testPlanPerson+"@oauth.example" || asks.New != testPlanSecondPerson+"@oauth.example" || strings.Contains(err.Error(), asks.New) {
		t.Fatal(err)
	}
	if _, err := second.ConfirmReplace(t.Context(), sidecar.SidecarActMcp); !errors.Is(err, sidecar.ErrPlanSigninRefused) || fixture.world.Deleted(first.Entry.RepoId) {
		t.Fatal(err)
	}
	result, err := second.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed)
	if err != nil || result.How != sidecar.PlanSigninReplaced || !result.Ended.Revoked || !fixture.world.Deleted(first.Entry.RepoId) {
		t.Fatal(err)
	}
}

// A later replacement between the prompt and the answer must not revoke the new account.
func TestPlanReplaceStaleConfirmation(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.connect()
	fixture.route.person = testPlanSecondPerson
	old := fixture.begin(fixture.signin)
	next := fixture.begin(fixture.signin)
	for _, flow := range []*sidecar.PlanSigninBrowser{old, next} {
		var asked *sidecar.PlanSecondAccountError
		if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); !errors.As(err, &asked) {
			t.Fatal(err)
		}
	}
	result, err := next.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	count := len(fixture.browser.Requests())
	if _, err := old.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrPlanAccountMismatch) || fixture.world.Deleted(result.Entry.RepoId) || len(fixture.browser.Requests()) != count {
		t.Fatal("revoked the wrong account", err)
	}
}

// Overlap two sign-ins before either completes.
func TestPlanTwoDevicesSignInOneLoginStays(t *testing.T) {
	fixture := newTestSigninWorld(t)
	other, _ := fixture.device(nil).TestSignin(fixture.settings, fixture.clock, false)
	a := fixture.begin(fixture.signin)
	b := fixture.begin(other)
	for _, flow := range []*sidecar.PlanSigninBrowser{a, b} {
		if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := fixture.deviceA.Plans.List(t.Context())
	if err != nil || len(entries) != 1 || len(entries[0].Connection.Plan.Hosts) != 2 || entries[0].Connection.Plan.AccessGeneration != 2 {
		t.Fatal("two devices did not converge", err)
	}
}

// Text written by a company is never an error rendered to a person or an agent.
func TestPlanErrorDescriptionNeverShown(t *testing.T) {
	fixture := newTestSigninWorld(t)
	flow := fixture.begin(fixture.signin)
	redirect, err := fixture.browser.SignIn(t.Context(), flow.AuthorizationUrl(), &computetest.FakeOauthConsent{Refusal: &computetest.FakeOauthRefusal{Error: "access_denied", Description: "synthetic-canary"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Complete(t.Context(), redirect.Url); !errors.Is(err, sidecar.ErrPlanSigninDenied) || strings.Contains(err.Error(), "synthetic-canary") {
		t.Fatal(err)
	}
}

// Re-entry from the issuer's callback must not wait on the in-flight
// confirmation. Closing it there also discards the second account's grant.
func TestPlanCloseDuringRevocation(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.connect()
	fixture.route.person = testPlanSecondPerson
	flow := fixture.begin(fixture.signin)
	var ask *sidecar.PlanSecondAccountError
	if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); !errors.As(err, &ask) {
		t.Fatal(err)
	}
	fixture.route.beforeRevoke = func() {
		if _, err := flow.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrPlanSigninSpent) {
			t.Error(err)
		}
		flow.Close()
	}
	if _, err := flow.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrPlanSigninSpent) {
		t.Fatal(err)
	}
	if _, err := fixture.deviceA.Plans.Get(t.Context(), sidecar.PlanIdChatGpt); !errors.Is(err, sidecar.ErrPlanNotConnected) {
		t.Fatal("a closed sign-in was saved", err)
	}
}

// The first refusal removed the login from active use. Confirmation may
// retry the same revocation without handing its tokens to another account.
func TestPlanSecondAccountRetriesFailedRevocation(t *testing.T) {
	fixture := newTestSigninWorld(t)
	first := fixture.connect()
	fixture.route.person = testPlanSecondPerson
	flow := fixture.begin(fixture.signin)
	var ask *sidecar.PlanSecondAccountError
	if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); !errors.As(err, &ask) {
		t.Fatal(err)
	}
	fixture.route.refuseRevocation = true
	if _, err := flow.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrPlanNotRevoked) || fixture.world.Deleted(first.Entry.RepoId) {
		t.Fatal(err)
	}
	fixture.route.refuseRevocation = false
	result, err := flow.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed)
	if err != nil || !result.Ended.Revoked || !fixture.world.Deleted(first.Entry.RepoId) {
		t.Fatal(err)
	}
}

// Each phone completes through the apps' own private-use URI, network.ur:/cb/chatgpt (the sdk's SidecarPlanAppScheme). A
// callback with a different authority or an escaped path is never handed to the exchange.
func TestPlanAppRedirectStaysOnThePhone(t *testing.T) {
	for _, platform := range []sidecar.DeviceSealPlatform{sidecar.DeviceSealPlatformIos, sidecar.DeviceSealPlatformAndroid} {
		fixture := newTestSigninWorld(t)
		phone := fixture.device(&sidecar.ConnectDeviceArgsForTest{Platform: platform})
		signin, _ := phone.TestSignin(fixture.settings, fixture.clock, false)
		for _, target := range []string{"network.ur://other.example/cb/chatgpt", "network.ur:/cb%2Fchatgpt", "network.ur:///cb/chatgpt", "network.ur:/cb/chatgpt"} {
			args := testPlanBrowserArgs()
			args.AppScheme = "network.ur"
			flow, err := signin.BeginBrowser(t.Context(), args)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(flow.Close)
			if flow.Loopback() != nil || flow.RedirectUri() != "network.ur:/cb/chatgpt" {
				t.Fatal("not the app callback")
			}
			redirect := fixture.authorize(flow, nil)
			sent := len(fixture.browser.Requests())
			result, err := flow.Complete(t.Context(), strings.Replace(redirect, flow.RedirectUri(), target, 1))
			if target == flow.RedirectUri() {
				if err != nil || result.How != sidecar.PlanSigninNew {
					t.Fatal(err)
				}
			} else if !errors.Is(err, sidecar.ErrPlanSigninRedirect) || len(fixture.browser.Requests()) != sent {
				t.Fatalf("%s: %v", target, err)
			}
		}
	}
}
