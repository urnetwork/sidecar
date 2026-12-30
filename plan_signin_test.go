//go:build !ios_extension && !sidecar_http && !js

// Sign-in on a synthetic company that answers as OpenAI documents its own, and the same store on the device as renewals.
package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A fixture account used only for the second-account confirmation.
const testPlanSecondPerson = "second-person"

// The route to the synthetic companies, with one optional scripted revocation refusal, and the person whose browser it is.
type testSigninTransport struct {
	base             http.RoundTripper
	issuer           *computetest.FakePlanIssuer
	person           string
	refuseRevocation bool
	beforeRevoke     func()
}

// Synthetic requests only.
func (self *testSigninTransport) RoundTrip(request *http.Request) (*http.Response, error) {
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
	// the policy's plans line
	line []byte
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
		"signin": map[string]any{"kind": "browser", "client_id": computetest.FakePlanDynamicClient, "name_hint": "URnetwork", "register_at_first_use": true, "pkce": "S256",
			"scopes": []string{"openid", "email", "offline_access", "fixture_plan"}, "plan_scope": "fixture_plan", "resource": browser.Resource()},
		"model_defaults": map[string]any{"context_window": 8192, "max_output": 4096},
		"renewal":        map[string]any{"kind": "strict", "grace_seconds": 0, "access_token_seconds": 3600},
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
	device := base.device(nil)
	signin, end := device.TestSignin(settings, clock, false)
	return &testSigninWorld{testPlanFixture: base, browser: browser, route: route, clock: clock, settings: settings, deviceA: device, signin: signin, end: end, line: line}
}

// The person's browser confirmation.
func testPlanBrowserArgs() *sidecar.PlanSigninArgs {
	return &sidecar.PlanSigninArgs{Origin: sidecar.SidecarActConfirmed, PlanId: sidecar.PlanIdChatGpt}
}

// Begin a sign-in on the actual loopback.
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

// A sign-in on a device whose own store does not answer ends before the company is asked: a login it gave would be lost
// with the save. The person is told why, and one they ended themselves says so.
func TestPlanConnectAsksTheDevicesStoreBeforeTheCompany(t *testing.T) {
	fixture := newTestSigninWorld(t)
	device := fixture.deviceA
	device.FailLoginLists(errors.New("test: the disk does not answer"))
	for name, begin := range map[string]func(ctx context.Context) error{
		"browser": func(ctx context.Context) error {
			_, err := fixture.signin.BeginBrowser(ctx, testPlanBrowserArgs())
			return err
		},
		"code": func(ctx context.Context) error {
			_, err := fixture.signin.BeginDeviceCode(ctx, testPlanCodeArgs())
			return err
		},
	} {
		if err := begin(t.Context()); sidecar.PlanControlError(err) != sidecar.ErrPlanDeviceStore {
			t.Errorf("a %s sign-in on a device whose store does not answer: %v", name, err)
		}
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		if err := begin(ended); !errors.Is(err, context.Canceled) || errors.Is(err, sidecar.ErrPlanDeviceStore) {
			t.Errorf("a %s sign-in the person ended: %v", name, err)
		}
	}
	if len(fixture.issuer.Requests())+len(fixture.browser.Requests()) != 0 {
		t.Error("the company was asked for a login this device may not keep")
	}
	device.FailLoginLists(nil)
	fixture.begin(fixture.signin)
	// a disk that takes no write names itself too
	flow := fixture.code("approve")
	device.FailLoginWrites(errors.New("test: the disk is full"))
	if _, err := flow.Wait(t.Context()); sidecar.PlanControlError(err) != sidecar.ErrPlanDeviceStore {
		t.Errorf("a login a full disk does not take: %v", err)
	}
	device.FailLoginWrites(nil)
}

// Disclosure acknowledgment precedes discovery and any code.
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

// A device that never worked remotely fetches a newer policy while the person signs in. One that defines the plan as before
// changes nothing for them, and the login names it. Another definition ends the sign-in before the code is sent.
func TestPlanSigninGoesOnUnderANewerPolicyThatKeptThePlan(t *testing.T) {
	fixture := newTestSigninWorld(t)
	flow := fixture.begin(fixture.signin)
	redirect := fixture.authorize(flow, nil)
	if err := fixture.definitions.Set(fixture.line, testPlanPolicyVersion+1); err != nil {
		t.Fatal(err)
	}
	result, err := flow.Complete(t.Context(), redirect)
	if err != nil {
		t.Fatal(err)
	}
	if version := result.Entry.Connection.Service.PolicyVersion; version != testPlanPolicyVersion+1 {
		t.Errorf("the login names policy %d", version)
	}

	fixture = newTestSigninWorld(t)
	flow = fixture.begin(fixture.signin)
	redirect = fixture.authorize(flow, nil)
	sent := len(fixture.browser.Requests())
	changed := bytes.Replace(fixture.line, []byte(`"context_window":8192`), []byte(`"context_window":4096`), 1)
	if err := fixture.definitions.Set(changed, testPlanPolicyVersion+1); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Complete(t.Context(), redirect); !errors.Is(err, sidecar.ErrPlanOff) || len(fixture.browser.Requests()) != sent {
		t.Fatalf("another definition of the plan: %v", err)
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

// The company issues one client for the person at the first sign-in, under this app's own name; the next one names that
// client alone, with the account as a hint, also after the person signed out.
func TestPlanOneClientPerPerson(t *testing.T) {
	fixture := newTestSigninWorld(t)
	query := func(flow *sidecar.PlanSigninBrowser) url.Values {
		t.Helper()
		parsed, err := url.Parse(flow.AuthorizationUrl())
		if err != nil {
			t.Fatal(err)
		}
		return parsed.Query()
	}
	first := fixture.begin(fixture.signin)
	if asked := query(first); asked.Get("client_id") != computetest.FakePlanDynamicClient || asked.Get("agent_name_hint") != "URnetwork" || asked.Has("login_hint") {
		t.Fatalf("a first sign-in asked %v", asked)
	}
	first.Close()
	a := fixture.connect()
	registration, ok := fixture.browser.Registration(testPlanPerson)
	if !ok || registration.ClientId == computetest.FakePlanDynamicClient || !slices.Equal(registration.Names, []string{"URnetwork"}) || a.Entry.Connection.Tokens[0].ClientId != registration.ClientId {
		t.Fatalf("the issued client: %+v", registration)
	}
	again := fixture.begin(fixture.signin)
	if asked := query(again); asked.Get("client_id") != registration.ClientId || asked.Has("agent_name_hint") || asked.Get("login_hint") != testPlanPerson+"@oauth.example" {
		t.Fatalf("a later sign-in asked %v", asked)
	}
	again.Close()
	b := fixture.connect()
	if b.Entry.Connection.Tokens[0].ClientId != registration.ClientId || b.How != sidecar.PlanSigninAgain {
		t.Fatal("new client on a repeat sign-in")
	}
	if _, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs()); err != nil {
		t.Fatal(err)
	}
	if c := fixture.connect(); c.Entry.Connection.Tokens[0].ClientId != registration.ClientId || c.How != sidecar.PlanSigninNew {
		t.Fatal("a sign-in after a sign-out took another client")
	}
	args := testPlanBrowserArgs()
	args.Another = true
	other, err := fixture.signin.BeginBrowser(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if asked := query(other); asked.Get("client_id") != computetest.FakePlanDynamicClient || asked.Has("login_hint") {
		t.Fatalf("a sign-in for another account asked %v", asked)
	}
}

// A device names one install at the company, a UUID it made once and keeps when the person signs out or the app restarts.
// A second device makes another.
func TestPlanHostIdKeptAndPerDevice(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.connect()
	if _, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs()); err != nil {
		t.Fatal(err)
	}
	fixture.deviceA.Restart()
	fixture.signin, fixture.end = fixture.deviceA.TestSignin(fixture.settings, fixture.clock, false)
	fixture.connect()
	registration, _ := fixture.browser.Registration(testPlanPerson)
	if len(registration.HostIds) != 1 || !strings.HasPrefix(registration.HostIds[0], "urn:uuid:") {
		t.Fatalf("the device's install changed: %v", registration.HostIds)
	}
	other, _ := fixture.device(nil).TestSignin(fixture.settings, fixture.clock, false)
	flow := fixture.begin(other)
	if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); err != nil {
		t.Fatal(err)
	}
	registration, _ = fixture.browser.Registration(testPlanPerson)
	if len(registration.HostIds) != 2 {
		t.Fatal("two devices shared an install")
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

// The saved login serves at once with no other exchange, and nothing of it is in the clear on the device or in any repo
// the person's other devices and our servers can read.
func TestPlanSavedBeforeFirstUse(t *testing.T) {
	fixture := newTestSigninWorld(t)
	result := fixture.connect()
	count := len(fixture.browser.Requests())
	access, err := fixture.deviceA.Renewal.PlanToken(t.Context(), sidecar.PlanIdChatGpt)
	if err != nil {
		t.Fatal(err)
	}
	defer access.Clear()
	if result.How != sidecar.PlanSigninNew || !fixture.browser.CheckAccessToken(string(access.AccessToken())) || count != len(fixture.browser.Requests()) {
		t.Fatal("the saved token was not reused")
	}
	if len(fixture.world.Files()) != 0 {
		t.Fatal("a sign-in wrote to a repo")
	}
	for _, content := range fixture.deviceA.Everything() {
		if bytes.Contains(content, access.AccessToken()) {
			t.Fatal("the token stands in the clear")
		}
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
	if _, err := second.ConfirmReplace(t.Context(), sidecar.SidecarActMcp); !errors.Is(err, sidecar.ErrPlanSigninRefused) || fixture.deviceA.Login(first.Entry.RepoId) == nil {
		t.Fatal(err)
	}
	result, err := second.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed)
	if err != nil || result.How != sidecar.PlanSigninReplaced || !result.Ended.Revoked || fixture.deviceA.Login(first.Entry.RepoId) != nil {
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
	if _, err := old.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrPlanAccountMismatch) || fixture.deviceA.Login(result.Entry.RepoId) == nil || len(fixture.browser.Requests()) != count {
		t.Fatal("revoked the wrong account", err)
	}
}

// Two sign-ins of the same account overlap on one device: one login stays, with the later one's tokens.
func TestPlanTwoSignInsOneLoginStays(t *testing.T) {
	fixture := newTestSigninWorld(t)
	a := fixture.begin(fixture.signin)
	b := fixture.begin(fixture.signin)
	for _, flow := range []*sidecar.PlanSigninBrowser{a, b} {
		if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := fixture.deviceA.Plans.List(t.Context())
	if err != nil || len(entries) != 1 || len(entries[0].Connection.Plan.Hosts) != 1 || entries[0].Connection.Plan.AccessGeneration != 2 {
		t.Fatal("two sign-ins did not converge", err)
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

// A replacement that this device could not begin to write ends nothing and may be confirmed again. One whose former login
// the company could not be told of goes on: the former login leaves this device as well, and the result says that it
// was not ended there. That confirmation is spent.
func TestPlanSecondAccountRetriesFailedRevocation(t *testing.T) {
	fixture := newTestSigninWorld(t)
	first := fixture.connect()
	fixture.route.person = testPlanSecondPerson
	flow := fixture.begin(fixture.signin)
	var ask *sidecar.PlanSecondAccountError
	if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); !errors.As(err, &ask) {
		t.Fatal(err)
	}
	asked := 0
	fixture.route.beforeRevoke = func() { asked += 1 }
	fixture.route.refuseRevocation = true
	full := errors.New("test: the disk is full")
	fixture.deviceA.FailLoginWrites(full)
	if _, err := flow.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed); !errors.Is(err, full) || asked != 0 {
		t.Fatalf("a replacement that could not be written: %v, the company asked %d times", err, asked)
	}
	fixture.deviceA.FailLoginWrites(nil)
	if login := fixture.deviceA.Login(first.Entry.RepoId); login == nil || login.State != sidecar.ConnectionStateActive || fixture.deviceA.LoginCount() != 1 {
		t.Fatalf("it changed the login that stands: %+v", login)
	}
	result, err := flow.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	if result.How != sidecar.PlanSigninReplaced || result.Ended == nil || result.Ended.RepoId != first.Entry.RepoId || result.Ended.Revoked || !result.Ended.Deleted || asked != 1 {
		t.Fatalf("a replacement the company was not told of: %+v, asked %d times", result.Ended, asked)
	}
	current, err := fixture.deviceA.Plans.Get(t.Context(), sidecar.PlanIdChatGpt)
	if err != nil || current.RepoId != result.Entry.RepoId || current.Connection.State != sidecar.ConnectionStateActive ||
		current.Connection.Subject == first.Entry.Connection.Subject || fixture.deviceA.Login(first.Entry.RepoId) != nil || fixture.deviceA.LoginCount() != 1 {
		t.Fatalf("the second account's login: %v", err)
	}
	if _, err := flow.ConfirmReplace(t.Context(), sidecar.SidecarActConfirmed); !errors.Is(err, sidecar.ErrPlanSigninSpent) {
		t.Fatalf("a spent confirmation: %v", err)
	}
}

// A phone's sign-in lands on the phone's own loopback, the one address the company takes, and the page there goes on to the
// app's private-use scheme with nothing of the sign-in in it. The scheme itself completes nothing.
func TestPlanPhoneReturnsThroughItsLoopback(t *testing.T) {
	for _, platform := range []sidecar.DeviceSealPlatform{sidecar.DeviceSealPlatformIos, sidecar.DeviceSealPlatformAndroid} {
		fixture := newTestSigninWorld(t)
		phone := fixture.device(&sidecar.ConnectDeviceArgsForTest{Platform: platform})
		signin, _ := phone.TestSignin(fixture.settings, fixture.clock, false)
		if _, err := signin.BeginBrowser(t.Context(), testPlanBrowserArgs()); !errors.Is(err, sidecar.ErrPlanSigninPlatform) {
			t.Fatalf("a phone with no app to come back to: %v", err)
		}
		begin := func() *sidecar.PlanSigninBrowser {
			t.Helper()
			args := testPlanBrowserArgs()
			args.AppScheme = "network.ur"
			flow, err := signin.BeginBrowser(t.Context(), args)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(flow.Close)
			return flow
		}
		stolen := begin()
		redirect := fixture.authorize(stolen, nil)
		sent := len(fixture.browser.Requests())
		if _, err := stolen.Complete(t.Context(), strings.Replace(redirect, stolen.RedirectUri(), "network.ur:/cb/chatgpt", 1)); !errors.Is(err, sidecar.ErrPlanSigninRedirect) || len(fixture.browser.Requests()) != sent {
			t.Fatalf("the app's scheme completed a sign-in: %v", err)
		}
		flow := begin()
		// 127.0.0.1 by its number, on the very port that the phone listens on (DESIGN-COMPUTE §30.5)
		if own := flow.Loopback().Address(); own.Addr().String() != "127.0.0.1" || !strings.HasPrefix(flow.RedirectUri(), "http://"+own.String()+"/") {
			t.Fatalf("the redirect %s is not the phone's own, which listens on %s", flow.RedirectUri(), own)
		}
		redirect = fixture.authorize(flow, nil)
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, redirect, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		page, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		received, err := url.Parse(redirect)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(page, []byte("network.ur:/cb/chatgpt")) || bytes.Contains(page, []byte(received.Query().Get("code"))) || bytes.Contains(page, []byte(received.Query().Get("state"))) {
			t.Fatalf("what the phone's browser goes on to: %s", page)
		}
		if result, err := flow.Wait(t.Context()); err != nil || result.How != sidecar.PlanSigninNew {
			t.Fatal(err)
		}
	}
}

// A company that takes no sign-in from this app is said to, and the next sign-in asks for a new client. Nothing is kept.
func TestPlanCompanyRefusesTheApp(t *testing.T) {
	fixture := newTestSigninWorld(t)
	fixture.connect()
	registration, _ := fixture.browser.Registration(testPlanPerson)
	if _, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs()); err != nil {
		t.Fatal(err)
	}
	fixture.browser.RefuseApp(true)
	for _, client := range []string{registration.ClientId, computetest.FakePlanDynamicClient} {
		flow := fixture.begin(fixture.signin)
		if asked, err := url.Parse(flow.AuthorizationUrl()); err != nil || asked.Query().Get("client_id") != client {
			t.Fatalf("this sign-in should name %s: %s", client, flow.AuthorizationUrl())
		}
		redirect, err := fixture.browser.SignIn(t.Context(), flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testPlanPerson})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := flow.Complete(t.Context(), redirect.Url); !errors.Is(err, sidecar.ErrPlanCompanyRefused) {
			t.Fatalf("an app the company does not take: %v", err)
		}
	}
	if _, err := fixture.deviceA.Plans.Get(t.Context(), sidecar.PlanIdChatGpt); !errors.Is(err, sidecar.ErrPlanNotConnected) {
		t.Fatal(err)
	}
	fixture.browser.RefuseApp(false)
	fixture.connect()
}

// A person who leaves the use of the plan off at the company's page has no login here, only the words for it.
func TestPlanWithoutItsPermissionIsNotKept(t *testing.T) {
	fixture := newTestSigninWorld(t)
	flow := fixture.begin(fixture.signin)
	redirect, err := fixture.browser.SignIn(t.Context(), flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testPlanPerson, Withheld: []string{"fixture_plan"}})
	if err != nil || redirect.Code == "" {
		t.Fatal(err)
	}
	if _, err := flow.Complete(t.Context(), redirect.Url); !errors.Is(err, sidecar.ErrPlanNoPermission) {
		t.Fatalf("a sign-in without the plan's permission: %v", err)
	}
	if fixture.deviceA.LoginCount() != 0 {
		t.Fatal("it was kept")
	}
}

// While an account is at its limit no other account takes its place, nor after the person signed it out; the same account
// may sign in again, at its limit still, and another one may once the limit has passed.
func TestPlanNoSecondAccountAtALimit(t *testing.T) {
	fixture := newTestSigninWorld(t)
	api, err := computetest.NewFakePlanApi(&computetest.FakePlanApiArgs{Issuer: fixture.browser, Models: testPlanCatalog()})
	if err != nil {
		t.Fatal(err)
	}
	router := fixture.deviceA.RouterForTest(t, testPlanPolicyVersion, fixture.signin)
	id := fixture.connect().Entry.RepoId
	if err := api.Script(computetest.FakePlanTurn{Model: "plain", Status: http.StatusTooManyRequests}); err != nil {
		t.Fatal(err)
	}
	limited := testPlanAsk(t, router)
	if limited == nil || limited.Code != sidecar.InferErrorPlanLimit || limited.RetryAtMs <= fixture.clock.Now().UnixMilli() || !strings.Contains(limited.Message, "gives no reset time") {
		t.Fatalf("a limit without a reset time: %+v", limited)
	}
	if login := fixture.deviceA.Login(id); login.State != sidecar.ConnectionStateLimited || !login.Plan.LimitUnknown {
		t.Fatalf("the login at its limit: %s", login.State)
	}
	sent := len(api.Requests())
	if again := testPlanAsk(t, router); again == nil || again.Code != sidecar.InferErrorPlanLimit || len(api.Requests()) != sent {
		t.Fatalf("a call at the limit left the device: %+v", again)
	}

	another := testPlanBrowserArgs()
	another.Another = true
	refusedAnother := func(when string) {
		t.Helper()
		if _, err := fixture.signin.BeginBrowser(t.Context(), another); !errors.Is(err, sidecar.ErrPlanAnotherAtLimit) {
			t.Fatalf("%s, another account was offered a sign-in: %v", when, err)
		}
		fixture.route.person = testPlanSecondPerson
		flow := fixture.begin(fixture.signin)
		if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); !errors.Is(err, sidecar.ErrPlanAnotherAtLimit) {
			t.Fatalf("%s, another account signed in: %v", when, err)
		}
		fixture.route.person = testPlanPerson
	}
	refusedAnother("at the limit")
	if result := fixture.connect(); result.How != sidecar.PlanSigninAgain || fixture.deviceA.Login(id).State != sidecar.ConnectionStateLimited {
		t.Fatal("signing in again ended the account's limit")
	}
	if _, err := fixture.end.Disconnect(t.Context(), testPlanEndArgs()); err != nil {
		t.Fatal(err)
	}
	refusedAnother("after signing out")
	fixture.deviceA.Restart()
	fixture.signin, fixture.end = fixture.deviceA.TestSignin(fixture.settings, fixture.clock, false)
	refusedAnother("after a restart")
	fixture.world.Advance(fixture.settings.AccountHoldMax)
	fixture.route.person = testPlanSecondPerson
	flow, err := fixture.signin.BeginBrowser(t.Context(), another)
	if err != nil {
		t.Fatalf("another account once the limit has passed: %v", err)
	}
	defer flow.Close()
	if _, err := flow.Complete(t.Context(), fixture.authorize(flow, nil)); err != nil {
		t.Fatalf("another account once the limit has passed: %v", err)
	}
}

// One question on the browser plan: how it was refused, nil for an answer.
func testPlanAsk(t *testing.T, router *sidecar.PlanRouterForTest) *sidecar.InferError {
	t.Helper()
	stream, err := router.Infer(t.Context(), &sidecar.InferRequest{Model: "chatgpt-plain-off",
		Messages: []*sidecar.InferMessage{{Role: sidecar.InferRoleUser, Parts: []*sidecar.InferPart{{Kind: sidecar.InferPartText, Text: "hello"}}}}})
	var refused *sidecar.InferError
	if errors.As(err, &refused) {
		return refused
	}
	if err != nil {
		t.Fatal(err)
	}
	for event := range stream {
		if event.Error != nil {
			refused = event.Error
		}
	}
	return refused
}
