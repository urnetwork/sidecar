//go:build !ios_extension && !sidecar_http

// Connecting (DESIGN-COMPUTE §25.5, CF-19; CONN-M13-05) on computetest.FakeOauthIssuer: Google-like, Microsoft-like and
// strict issuers on one test authority, reached through CONN's own egress (oauth_egress.go) over the fake's dialer,
// and a member's devices on the seal's test world (oauth_flow_export_test.go). The person's browser is the fake's
// SignIn, which follows the authorization URL and answers where the issuer sent it; the loopback takes it by Deliver.
// Every time is the world's fake clock, which the issuers and the egress read too; nothing sleeps.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The services a test's world connects, set once its issuers exist. Safe for concurrent use.
type testConnectDefinitions struct {
	stateLock   sync.Mutex
	definitions *sidecar.ServiceDefinitions
}

// See sidecar.ServiceDefinitionSource.
func (self *testConnectDefinitions) ServiceDefinitions() (*sidecar.ServiceDefinitions, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.definitions == nil {
		return &sidecar.ServiceDefinitions{}, nil
	}
	return self.definitions, nil
}

// The policy's services line of members, at policy version 3.
func (self *testConnectDefinitions) set(t *testing.T, members ...map[string]any) {
	t.Helper()
	line, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	definitions, err := sidecar.ParseServiceDefinitions(line, 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.definitions = definitions
}

// The synthetic calendar scopes the tests' definitions name, on .example hosts.
var (
	testConnectGoogleCalendarScopes = []string{
		"https://www.googleapis.example/auth/calendar.events.owned",
		"https://www.googleapis.example/auth/calendar.calendarlist.readonly",
	}
	testConnectCalendarTools = []string{"calendar_list", "calendar_add", "calendar_update", "calendar_delete"}
)

// The test user's name at every fake, and their second account's.
const (
	testConnectUser       = "person"
	testConnectOtherUser  = "other"
	testConnectGraceHost  = "grace.oauth.example"
	testConnectOwnClient  = "own-desktop-client"
	testConnectOktaClient = "okta-desktop-client"
)

// A test's world: the member's devices and the three fakes, each with the test users.
type testConnect struct {
	t           *testing.T
	world       *sidecar.ConnectWorldForTest
	definitions *testConnectDefinitions
	google      *computetest.FakeOauthIssuer
	microsoft   *computetest.FakeOauthIssuer
	strict      *computetest.FakeOauthIssuer
	// a strict issuer whose consumed token is still answered for 30 s (Okta's grace)
	grace  *computetest.FakeOauthIssuer
	egress *sidecar.ServiceEgress
}

// What a test's world is made with.
type testConnectArgs struct {
	// The settings of the strict issuer that has no grace.
	strictSettings *computetest.FakeOauthIssuerSettings
	// What that issuer does in place of strict rotation; empty for that.
	strictRotation computetest.FakeOauthRotation
}

// A world with Google's, Microsoft's and an Okta-like strict definition at the fakes, and the test users at each.
func newTestConnect(t *testing.T, args *testConnectArgs) *testConnect {
	t.Helper()
	if args == nil {
		args = &testConnectArgs{}
	}
	definitions := &testConnectDefinitions{}
	world := sidecar.NewConnectWorldForTest(t, definitions)
	clock := world.Clock()
	google, err := computetest.NewFakeOauthIssuer(&computetest.FakeOauthIssuerArgs{Mode: computetest.FakeOauthIssuerGoogle, Clock: clock, Seed: "conn"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(google.Close)
	microsoft, err := computetest.NewFakeOauthIssuer(&computetest.FakeOauthIssuerArgs{Mode: computetest.FakeOauthIssuerMicrosoft, Clock: clock, Seed: "conn", Beside: google})
	if err != nil {
		t.Fatal(err)
	}
	strict, err := computetest.NewFakeOauthIssuer(&computetest.FakeOauthIssuerArgs{Mode: computetest.FakeOauthIssuerStrict, Clock: clock, Seed: "conn", Beside: google,
		Settings: args.strictSettings, Rotation: args.strictRotation})
	if err != nil {
		t.Fatal(err)
	}
	graceSettings := computetest.DefaultFakeOauthIssuerSettings()
	graceSettings.StrictGrace = 30 * time.Second
	grace, err := computetest.NewFakeOauthIssuer(&computetest.FakeOauthIssuerArgs{Mode: computetest.FakeOauthIssuerStrict, Clock: clock, Seed: "conn",
		Beside: google, Host: testConnectGraceHost, Settings: graceSettings})
	if err != nil {
		t.Fatal(err)
	}
	for _, issuer := range []*computetest.FakeOauthIssuer{google, microsoft, strict, grace} {
		for _, user := range []string{testConnectUser, testConnectOtherUser} {
			if err := issuer.AddUser(&computetest.FakeOauthUserArgs{Name: user}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := strict.AddClient(&computetest.FakeOauthClientArgs{Id: testConnectOwnClient, Platform: computetest.FakeOauthPlatformAny,
		RedirectUris: []string{"http://127.0.0.1/cb/custom"}}); err != nil {
		t.Fatal(err)
	}
	if err := grace.AddClient(&computetest.FakeOauthClientArgs{Id: testConnectOktaClient, Platform: computetest.FakeOauthPlatformAny,
		RedirectUris: []string{"http://127.0.0.1/cb/okta"}}); err != nil {
		t.Fatal(err)
	}
	egress, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{Dialer: google.Egress(), RootCAs: google.RootCAs(), Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	world.SetEgress(egress)
	connect := &testConnect{t: t, world: world, definitions: definitions, google: google, microsoft: microsoft, strict: strict, grace: grace, egress: egress}
	definitions.set(t, connect.googleDefinition(), connect.microsoftDefinition(), connect.oktaDefinition())
	return connect
}

// Google's definition at the fake, §25.4's google column on .example hosts.
func (self *testConnect) googleDefinition() map[string]any {
	clientId := func(platform computetest.FakeOauthPlatform) *computetest.FakeOauthClientArgs {
		client, ok := self.google.Client(platform)
		if !ok {
			self.t.Fatalf("no %s client at the google fake", platform)
		}
		return client
	}
	ios := clientId(computetest.FakeOauthPlatformIos)
	scheme, _, _ := strings.Cut(ios.RedirectUris[0], ":")
	return map[string]any{
		"id":     "google",
		"name":   "Google",
		"issuer": map[string]any{"url": self.google.Issuer(), "discovery": "oidc", "iss_also": []string{computetest.FakeGoogleAccountsHost}},
		"hosts":  []string{computetest.FakeGoogleAccountsHost, computetest.FakeGoogleOauthHost, computetest.FakeGoogleUserinfoHost},
		"clients": []map[string]any{
			{"platform": "desktop", "client_id": clientId(computetest.FakeOauthPlatformDesktop).Id, "redirect": map[string]any{"kind": "loopback", "path": "/cb/google"}},
			{"platform": "ios", "client_id": ios.Id, "redirect": map[string]any{"kind": "ios_callback", "scheme": scheme, "path": "/cb/google"}},
			{"platform": "android", "client_id": clientId(computetest.FakeOauthPlatformAndroid).Id, "redirect": map[string]any{"kind": "android_authorization"},
				"revocation": "android_revoke_access"},
		},
		"binding":  "per_platform",
		"offline":  map[string]any{"kind": "implicit"},
		"identity": map[string]any{"scopes": []string{"openid", "email"}, "claim": "email"},
		"features": []map[string]any{{"name": "calendar", "scopes": testConnectGoogleCalendarScopes, "tools": testConnectCalendarTools,
			"words": []map[string]any{{"locale": "en", "text": "See and change the events on your calendars"}}}},
		"api_hosts":  map[string]any{"hosts": []string{"www.googleapis.example"}, "default": "www.googleapis.example"},
		"rules":      []any{},
		"mask":       []any{},
		"rotation":   map[string]any{"kind": "none"},
		"revocation": map[string]any{"kind": "rfc7009", "endpoint": self.google.RevocationEndpoint()},
		"model_rule": "limited_use",
		"egress":     "auto",
		"gate":       "G-CONN-google",
		"disclosure": "connect:google",
	}
}

// Microsoft's definition at the fake, §25.4's microsoft column on .example hosts.
func (self *testConnect) microsoftDefinition() map[string]any {
	client, ok := self.microsoft.Client(computetest.FakeOauthPlatformAny)
	if !ok {
		self.t.Fatal("no client at the microsoft fake")
	}
	return map[string]any{
		"id":     "microsoft",
		"name":   "Microsoft",
		"issuer": map[string]any{"url": self.microsoft.Issuer(), "discovery": "oidc", "iss_template": computetest.FakeMicrosoftIssuerTemplate},
		"hosts":  []string{computetest.FakeMicrosoftLoginHost},
		"clients": []map[string]any{
			{"platform": "desktop", "client_id": client.Id, "redirect": map[string]any{"kind": "loopback", "path": "/cb/microsoft"}},
			{"platform": "ios", "client_id": client.Id, "redirect": map[string]any{"kind": "ios_callback", "scheme": "example.urnetwork", "path": "/cb/microsoft"}},
			{"platform": "android", "client_id": client.Id, "redirect": map[string]any{"kind": "android_app_link", "host": "oauth.ur.example",
				"path": "/cb/microsoft", "scheme": "example.urnetwork.android"}},
		},
		"binding":  "per_client",
		"offline":  map[string]any{"kind": "scope", "scope": "offline_access"},
		"identity": map[string]any{"scopes": []string{"openid", "profile"}, "claim": "preferred_username"},
		"features": []map[string]any{{"name": "calendar", "scopes": []string{"Calendars.ReadWrite"}, "tools": testConnectCalendarTools,
			"words": []map[string]any{{"locale": "en", "text": "See and change the events on your calendars"}}}},
		"api_hosts":              map[string]any{"hosts": []string{"graph.microsoft.example"}, "default": "graph.microsoft.example"},
		"paths_case_insensitive": true,
		"rules":                  []any{},
		"mask":                   []any{},
		"rotation":               map[string]any{"kind": "rotating"},
		"revocation":             map[string]any{"kind": "none", "pages": []map[string]any{{"accounts": "work", "url": "https://myapps.microsoft.example"}}},
		"model_rule":             "any",
		"egress":                 "auto",
		"gate":                   "G-CONN-microsoft",
		"disclosure":             "connect:microsoft",
	}
}

// A policy's strict definition with Okta's 30 s grace, at the grace fake: no launch definition is strict (§25.7), so
// this is the format's own case.
func (self *testConnect) oktaDefinition() map[string]any {
	return map[string]any{
		"id":       "okta",
		"name":     "Okta",
		"issuer":   map[string]any{"url": self.grace.Issuer(), "discovery": "oidc"},
		"hosts":    []string{testConnectGraceHost},
		"clients":  []map[string]any{{"platform": "desktop", "client_id": testConnectOktaClient, "redirect": map[string]any{"kind": "loopback", "path": "/cb/okta"}}},
		"binding":  "per_client",
		"offline":  map[string]any{"kind": "scope", "scope": "offline_access"},
		"identity": map[string]any{"scopes": []string{"openid", "profile"}, "claim": "preferred_username"},
		"features": []map[string]any{{"name": "files", "scopes": []string{"files.read"}, "tools": []string{},
			"words": []map[string]any{{"locale": "en", "text": "Read your files"}}}},
		"api_hosts":  map[string]any{"hosts": []string{"api.okta.example"}, "default": "api.okta.example"},
		"rules":      []any{},
		"mask":       []any{},
		"rotation":   map[string]any{"kind": "strict", "grace_seconds": 30},
		"revocation": map[string]any{"kind": "rfc7009"},
		"model_rule": "any",
		"egress":     "auto",
		"gate":       "G-CONN-okta",
		"disclosure": "connect:okta",
	}
}

// A person's own definition at the strict fake, as ur connect --issuer reads it (ServiceDefinitionDiscover), through
// the egress: strict without grace, its one feature access.
func (self *testConnect) ownDefinition() *sidecar.ServiceDefinition {
	self.t.Helper()
	host := strings.TrimPrefix(self.strict.Issuer(), "https://")
	host, _, _ = strings.Cut(host, "/")
	session, err := self.egress.Session(&sidecar.ServiceEgressSessionArgs{
		Policy: &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressAuto},
		Hosts:  []*sidecar.ServiceEgressHost{{Name: host, Port: 443}},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	defer session.Close()
	definition, err := sidecar.ServiceDefinitionDiscover(context.Background(), &sidecar.ServiceDefinitionDiscoverArgs{
		Issuer:   self.strict.Issuer(),
		ClientId: testConnectOwnClient,
		ApiHosts: []string{"api.own.example"},
		Scopes:   []string{"openid", "files.read", "offline_access"},
		Fetch:    sidecar.ServiceDiscoveryFetch(session, "", nil),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return definition
}

// A guard on a test's waits: a context its test ends, and a minute's bound whose end fails the test.
func testConnectContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), sidecar.ScaledForTest(time.Minute))
	t.Cleanup(cancel)
	return ctx
}

// A desktop's sign-in end to end: Begin, the person's browser at issuer doing what consent says, the loopback's one
// request, Wait.
func (self *testConnect) connectDesktop(device *sidecar.ConnectDeviceForTest, args *sidecar.ConnectArgs, issuer *computetest.FakeOauthIssuer, consent *computetest.FakeOauthConsent) (*sidecar.ConnectResult, error) {
	self.t.Helper()
	ctx := testConnectContext(self.t)
	flow, err := device.Connector.Begin(ctx, args)
	if err != nil {
		return nil, err
	}
	defer flow.Close()
	redirect, err := issuer.SignIn(ctx, flow.AuthorizationUrl(), consent)
	if err != nil {
		self.t.Fatalf("the person's browser: %v", err)
	}
	if redirect.Url == "" {
		self.t.Fatalf("the issuer showed a page in place of a redirect: %d %s", redirect.PageStatus, redirect.PageError)
	}
	delivery, err := issuer.Deliver(ctx, redirect)
	if err != nil {
		self.t.Fatalf("the redirect did not reach the loopback: %v", err)
	}
	if delivery.Status != 200 {
		self.t.Fatalf("the loopback answered %d", delivery.Status)
	}
	return flow.Wait(ctx)
}

// A desktop's new Google connection as the test user, its calendar feature granted in full.
func (self *testConnect) connectGoogle(device *sidecar.ConnectDeviceForTest, label string) *sidecar.ConnectResult {
	self.t.Helper()
	result, err := self.connectDesktop(device, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}, Label: label},
		self.google, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		self.t.Fatalf("connecting google: %v", err)
	}
	return result
}

// The canary a test's ID tokens and descriptions may carry, which no record, event or error may hold.
const testConnectCanary = "canary-0f4a6c-never-shown"

// The code_challenge's derivation is S256 over a verifier of 32 random bytes in base64url (RFC 7636 section 4.1): the
// authorization asks S256 with its challenge, the exchange sends a 43-character verifier whose SHA-256 is that challenge,
// and the fake, which refuses plain and any other, redeems the code.
func TestConnectPkceS256(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	result := connect.connectGoogle(desktop, "personal")
	if result.Entry == nil {
		t.Fatal("no connection saved")
	}
	authorizations := connect.google.Authorizations()
	if len(authorizations) != 1 {
		t.Fatalf("%d authorizations", len(authorizations))
	}
	authorization := authorizations[0]
	if authorization.CodeChallengeMethod != "S256" || len(authorization.CodeChallenge) != 43 {
		t.Fatalf("the authorization asked %q with a challenge of %d characters", authorization.CodeChallengeMethod, len(authorization.CodeChallenge))
	}
	verifier := ""
	for _, request := range connect.google.Requests() {
		if request.Endpoint == computetest.FakeOauthEndpointToken {
			verifier = request.Form.Get("code_verifier")
		}
	}
	if len(verifier) != 43 {
		t.Fatalf("a verifier of %d characters, not 32 bytes in base64url", len(verifier))
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(verifier); err != nil || len(decoded) != 32 {
		t.Fatalf("the verifier is not 32 bytes in base64url: %v", err)
	}
	digest := sha256.Sum256([]byte(verifier))
	if base64.RawURLEncoding.EncodeToString(digest[:]) != authorization.CodeChallenge {
		t.Fatal("the challenge is not the verifier's S256")
	}
	if len(authorization.State) != 22 || len(authorization.Nonce) != 22 {
		t.Fatalf("a state of %d and a nonce of %d characters, not 16 bytes each", len(authorization.State), len(authorization.Nonce))
	}
	// a second flow draws its own
	flow, err := desktop.Connector.Begin(testConnectContext(t), &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	if flow.Request().Challenge() == authorization.CodeChallenge || flow.Request().State() == authorization.State {
		t.Fatal("a second sign-in reused the first's values")
	}
}

// state is single use: the flow ends at its first redirect, the loopback takes no other, and a host that hands the
// same callback again, or one with another state, is refused before any code is redeemed.
func TestConnectStateSingleUse(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)

	// a desktop's flow: a redirect with another state is the one request the loopback takes, and ends the flow
	flow, err := desktop.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	redirect, err := connect.google.SignIn(ctx, flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	forged := *redirect
	forged.Url = strings.Replace(redirect.Url, "state="+url.QueryEscape(redirect.State), "state=another", 1)
	if _, err := connect.google.Deliver(ctx, &forged); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Wait(ctx); !errors.Is(err, sidecar.ErrConnectRedirect) {
		t.Fatalf("a redirect with another state: %v", err)
	}
	if _, err := connect.google.Deliver(ctx, redirect); err == nil {
		t.Fatal("the loopback took a second request")
	}
	if 0 < connect.google.PresentationCount(redirect.Code) {
		t.Fatal("a code was redeemed for a redirect whose state was not the flow's")
	}

	// an iPhone's flow: the host hands the callback once, and again
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	flow, err = phone.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	redirect, err = connect.google.SignIn(ctx, flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Complete(ctx, redirect.Url); err != nil {
		t.Fatalf("the iPhone's callback: %v", err)
	}
	if _, err := flow.Complete(ctx, redirect.Url); !errors.Is(err, sidecar.ErrConnectFlowSpent) {
		t.Fatalf("the same callback again: %v", err)
	}
	if count := connect.google.PresentationCount(redirect.Code); count != 1 {
		t.Fatalf("the code was presented %d times", count)
	}
}

// A connection the network cannot keep, or of which this device has not heard, is refused before the person is sent to
// the service: a login it gave would be lost with the save.
func TestConnectAsksNoServiceForALoginTheNetworkMayNotKeep(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	args := &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}}
	desktop.AwaitVersionlessForTest(func(context.Context, time.Duration) (bool, error) { return false, sidecar.ErrEvsFormat2GateUnknown })
	if _, err := desktop.Connector.Begin(testConnectContext(t), args); !errors.Is(err, sidecar.ErrEvsFormat2GateUnknown) {
		t.Fatalf("a connection with no answer about its network: %v", err)
	}
	desktop.AwaitVersionlessForTest(nil)
	desktop.AdmitVersionlessForTest(false)
	if _, err := desktop.Connector.Begin(testConnectContext(t), args); err == nil {
		t.Fatal("a connection the network cannot keep began")
	}
	if requests := connect.google.Requests(); len(requests) != 0 {
		t.Fatalf("%d requests reached the issuer", len(requests))
	}
	desktop.AdmitVersionlessForTest(true)
	flow, err := desktop.Connector.Begin(testConnectContext(t), args)
	if err != nil {
		t.Fatal(err)
	}
	flow.Close()
}

// A sign-in's request lives FlowLifetime, 10 minutes: a redirect that comes later is refused, its code never redeemed.
func TestConnectStateExpires(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	if sidecar.DefaultOauthSettings().FlowLifetime != 10*time.Minute {
		t.Fatalf("a flow lives %s", sidecar.DefaultOauthSettings().FlowLifetime)
	}
	flow, err := desktop.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	redirect, err := connect.google.SignIn(ctx, flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	connect.world.Advance(10 * time.Minute)
	if _, err := flow.Complete(ctx, redirect.Url); !errors.Is(err, sidecar.ErrConnectFlowExpired) {
		t.Fatalf("a redirect at 10 minutes: %v", err)
	}
	if 0 < connect.google.PresentationCount(redirect.Code) {
		t.Fatal("an expired flow's code was redeemed")
	}
	// a flow that waits on its loopback ends at the same bound
	flow, err = desktop.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}})
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Close()
	connect.world.Advance(10*time.Minute + time.Second)
	if _, err := flow.Wait(ctx); !errors.Is(err, sidecar.ErrConnectFlowExpired) {
		t.Fatalf("waiting past 10 minutes: %v", err)
	}
}

// RFC 9207: Google sends iss, and a redirect carrying another issuer's, or none, is refused before its code is
// redeemed; Microsoft sends none, and its flow goes on.
func TestConnectIssMismatchRefused(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	for _, consent := range []*computetest.FakeOauthConsent{
		{User: testConnectUser, Iss: "https://elsewhere.example"},
		{User: testConnectUser, OmitIss: true},
	} {
		_, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}},
			connect.google, consent)
		if !errors.Is(err, sidecar.ErrConnectRedirect) {
			t.Fatalf("a redirect whose iss is %q (omitted %t): %v", consent.Iss, consent.OmitIss, err)
		}
	}
	for _, presentation := range connect.google.Presentations() {
		if presentation.Endpoint == computetest.FakeOauthEndpointToken {
			t.Fatal("a code was redeemed for a redirect from another issuer")
		}
	}
	if _, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser}); err != nil {
		t.Fatalf("Microsoft, which sends no iss: %v", err)
	}
}

// RFC 9700's mix-up: a person's own issuer that turns hostile cannot have Google's code redeemed at itself, nor its own
// at Google. Its own flow takes only /cb/custom, so Google's redirect that it sent there is refused unredeemed; and a
// redirect it sends to Google's flow with its own code is refused by Google's flow at the iss, never redeemed anywhere.
func TestConnectMixUpRefused(t *testing.T) {
	connect := newTestConnect(t, nil)
	hostile, err := computetest.NewFakeOauthIssuer(&computetest.FakeOauthIssuerArgs{Mode: computetest.FakeOauthIssuerStrict, Clock: connect.world.Clock(),
		Seed: "conn", Beside: connect.google, Hostile: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := hostile.AddUser(&computetest.FakeOauthUserArgs{Name: testConnectUser}); err != nil {
		t.Fatal(err)
	}
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	host := strings.TrimPrefix(hostile.Issuer(), "https://")
	host, _, _ = strings.Cut(host, "/")
	session, err := connect.egress.Session(&sidecar.ServiceEgressSessionArgs{
		Policy: &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressAuto},
		Hosts:  []*sidecar.ServiceEgressHost{{Name: host, Port: 443}},
	})
	if err != nil {
		t.Fatal(err)
	}
	own, err := sidecar.ServiceDefinitionDiscover(ctx, &sidecar.ServiceDefinitionDiscoverArgs{
		Issuer: hostile.Issuer(), ClientId: testConnectOwnClient, ApiHosts: []string{"api.own.example"},
		Scopes: []string{"openid", "files.read"}, Fetch: sidecar.ServiceDiscoveryFetch(session, "", nil),
	})
	session.Close()
	if err != nil {
		t.Fatal(err)
	}

	ownFlow, err := desktop.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, OwnDefinition: own, Features: []string{"access"}, Label: "own"})
	if err != nil {
		t.Fatal(err)
	}
	defer ownFlow.Close()
	googleFlow, err := desktop.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}})
	if err != nil {
		t.Fatal(err)
	}
	defer googleFlow.Close()

	// the hostile issuer sends the person on to Google with its own flow's state and loopback: Google answers there
	rewritten, err := url.Parse(googleFlow.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	query := rewritten.Query()
	ownRedirect, err := url.Parse(ownFlow.RedirectUri())
	if err != nil {
		t.Fatal(err)
	}
	query.Set("redirect_uri", "http://"+ownRedirect.Host+"/cb/google")
	query.Set("state", ownFlow.Request().State())
	rewritten.RawQuery = query.Encode()
	googleRedirect, err := connect.google.SignIn(ctx, rewritten.String(), &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := connect.google.Deliver(ctx, googleRedirect)
	if err != nil {
		t.Fatal(err)
	}
	if delivery.Status != 404 {
		t.Fatalf("the own flow's loopback answered Google's redirect %d", delivery.Status)
	}

	// the hostile issuer's own code, sent to Google's flow with that flow's state, which the hostile issuer learned: its
	// iss names it
	hostileUrl, err := url.Parse(ownFlow.AuthorizationUrl())
	if err != nil {
		t.Fatal(err)
	}
	hostileQuery := hostileUrl.Query()
	hostileQuery.Set("state", googleFlow.Request().State())
	hostileUrl.RawQuery = hostileQuery.Encode()
	hostileRedirect, err := hostile.SignIn(ctx, hostileUrl.String(), &computetest.FakeOauthConsent{User: testConnectUser,
		RedirectTo: googleFlow.RedirectUri(), Iss: hostile.Issuer()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hostile.Deliver(ctx, hostileRedirect); err != nil {
		t.Fatal(err)
	}
	if _, err := googleFlow.Wait(ctx); !errors.Is(err, sidecar.ErrConnectRedirect) {
		t.Fatalf("a hostile code at Google's flow: %v", err)
	}
	for _, presentation := range hostile.Presentations() {
		if presentation.Token == googleRedirect.Code {
			t.Fatal("Google's code reached the hostile issuer")
		}
	}
	if 0 < connect.google.PresentationCount(hostileRedirect.Code) || 0 < connect.google.PresentationCount(googleRedirect.Code) {
		t.Fatal("a code of the mix-up was redeemed at Google")
	}
}

// Google lets a person leave some scopes off: the connection is saved, the feature that misses one stays off, and the
// result says which.
func TestConnectGranularConsentLeavesFeatureOff(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	result, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}},
		connect.google, &computetest.FakeOauthConsent{User: testConnectUser, Withheld: testConnectGoogleCalendarScopes[1:]})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(result.FeaturesOff, []string{"calendar"}) {
		t.Fatalf("features off: %v", result.FeaturesOff)
	}
	connection := result.Entry.Connection
	if feature := connection.Feature("calendar"); feature == nil || feature.On {
		t.Fatalf("the calendar feature: %+v", feature)
	}
	if slices.Contains(connection.Scopes, testConnectGoogleCalendarScopes[1]) || !slices.Contains(connection.Scopes, testConnectGoogleCalendarScopes[0]) {
		t.Fatalf("the scopes recorded: %v", connection.Scopes)
	}
	if len(result.Event.Features) != 1 || result.Event.Features[0].On {
		t.Fatalf("the event's features: %+v", result.Event.Features)
	}
}

// The record and its refresh token stand in the member's new secret repo before any token is used: the exchange's
// access token is presented nowhere before the save, and a save that fails leaves no connection and nothing presented
// after the exchange.
func TestConnectSavedBeforeFirstUse(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	result := connect.connectGoogle(desktop, "personal")
	stored := connect.world.Connection(result.Entry.RepoId)
	if stored == nil || len(stored.Tokens) != 1 || stored.Tokens[0].Generation != 1 || stored.Tokens[0].Platform != sidecar.DeviceSealPlatformDesktop {
		t.Fatalf("the record stored: %+v", stored)
	}
	if stored.Subject == "" || stored.Account == nil || stored.Account.Name != testConnectUser+"@oauth.example" || stored.Exit == nil {
		t.Fatalf("the record's account and exit: %+v %+v", stored.Account, stored.Exit)
	}
	for _, presentation := range connect.google.Presentations() {
		if presentation.Kind == computetest.FakeOauthAccessToken {
			t.Fatal("an access token was presented during the sign-in")
		}
	}
	// the egress kept one exit, which the record names
	windows := connect.google.Egress().Windows()
	if len(windows) == 0 || windows[len(windows)-1].ClientId != stored.Exit.ClientId {
		t.Fatalf("the record's exit is not the one the exchange left by: %+v", windows)
	}
	// the label is taken before the browser opens, so a second sign-in under it is refused at Begin
	if _, err := desktop.Connector.Begin(testConnectContext(t), &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google",
		Features: []string{"calendar"}, Label: "personal"}); !errors.Is(err, sidecar.ErrConnectionLabelTaken) {
		t.Fatalf("a taken label: %v", err)
	}
}

// Adding a feature signs in again for the union of scopes with the account as its hint; the new token, the same
// account's, is its entry's next generation. Another account's sign-in is refused and writes nothing.
func TestConnectAddFeatureSameSubject(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	result, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}},
		connect.google, &computetest.FakeOauthConsent{User: testConnectUser, Withheld: testConnectGoogleCalendarScopes[1:]})
	if err != nil {
		t.Fatal(err)
	}
	repoId := result.Entry.RepoId
	before := connect.world.Connection(repoId)

	// another account: refused, nothing written
	_, err = connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, Purpose: sidecar.ConnectPurposeAddFeature,
		RepoId: repoId, Features: []string{"calendar"}}, connect.google, &computetest.FakeOauthConsent{User: testConnectOtherUser})
	if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAccountMismatch {
		t.Fatalf("another account's sign-in: %v", err)
	}
	if after := connect.world.Connection(repoId); after.Tokens[0].Generation != before.Tokens[0].Generation {
		t.Fatal("another account's token was written")
	}

	// the same account, all scopes this time
	added, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, Purpose: sidecar.ConnectPurposeAddFeature,
		RepoId: repoId, Features: []string{"calendar"}}, connect.google, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	authorizations := connect.google.Authorizations()
	last := authorizations[len(authorizations)-1]
	if last.LoginHint != testConnectUser+"@oauth.example" || !slices.Contains(last.Scopes, testConnectGoogleCalendarScopes[1]) {
		t.Fatalf("adding a feature asked hint %q for %v", last.LoginHint, last.Scopes)
	}
	connection := added.Entry.Connection
	if connection.Tokens[0].Generation != before.Tokens[0].Generation+1 || !connection.Feature("calendar").On || added.Event.Kind != sidecar.ConnectionEventFeatureAdded {
		t.Fatalf("after adding: generation %d, %+v, %s", connection.Tokens[0].Generation, connection.Feature("calendar"), added.Event.Kind)
	}
	if len(added.FeaturesOff) != 0 {
		t.Fatalf("still off: %v", added.FeaturesOff)
	}
	// the old token was dropped, not revoked: its grant at Google stands
	for _, grant := range connect.google.Grants() {
		if grant.Ended {
			t.Fatalf("a grant was ended: %+v", grant)
		}
	}
}

// connect:<service> is acknowledged at its current version before the browser opens: unacknowledged, or acknowledged
// only at the previous version, Begin refuses with disclosure_required and nothing reaches the issuer; once the person
// acknowledges, the sign-in goes on.
func TestConnectDisclosureBeforeBrowser(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	disclosures := connect.world.Disclosures()
	disclosures.AcknowledgeAll(false)
	ctx := testConnectContext(t)
	args := &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}}
	if _, err := desktop.Connector.Begin(ctx, args); !errors.Is(err, sidecar.ErrDisclosureRequired) {
		t.Fatalf("an unacknowledged disclosure: %v", err)
	}
	disclosures.SetVersion("connect:google", 2)
	disclosures.Acknowledge("connect:google", 1)
	if _, err := desktop.Connector.Begin(ctx, args); !errors.Is(err, sidecar.ErrDisclosureRequired) {
		t.Fatalf("a previous version's acknowledgment: %v", err)
	}
	if requests := connect.google.Requests(); len(requests) != 0 {
		t.Fatalf("%d requests reached the issuer before the disclosure", len(requests))
	}
	disclosures.Acknowledge("connect:google", 2)
	if _, err := connect.connectDesktop(desktop, args, connect.google, &computetest.FakeOauthConsent{User: testConnectUser}); err != nil {
		t.Fatalf("once acknowledged: %v", err)
	}
}

// Only a person connects: a call from an MCP session, a hook or an unconfirmed control call (an agent or an RPC
// client), and a tagged sidecar, a read_only device or one not approval-capable (an enclave), are refused before
// anything is read of the network or sent.
func TestConnectRefusedToAgentMcpAndTaggedCallers(t *testing.T) {
	connect := newTestConnect(t, nil)
	ctx := testConnectContext(t)
	desktop := connect.world.Device(nil)
	for _, origin := range []sidecar.SidecarActOrigin{sidecar.SidecarActMcp, sidecar.SidecarActHook, sidecar.SidecarActUnconfirmed, 0} {
		if _, err := desktop.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: origin, ServiceId: "google", Features: []string{"calendar"}}); !errors.Is(err, sidecar.ErrConnectRefused) {
			t.Fatalf("origin %d: %v", origin, err)
		}
	}
	for _, args := range []*sidecar.ConnectDeviceArgsForTest{{Tagged: true}, {ReadOnly: true}, {NotApprovalCapable: true}} {
		device := connect.world.Device(args)
		if _, err := device.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}}); !errors.Is(err, sidecar.ErrConnectRefused) {
			t.Fatalf("%+v: %v", args, err)
		}
	}
	if requests := connect.google.Requests(); len(requests) != 0 {
		t.Fatalf("%d requests reached the issuer for a refused caller", len(requests))
	}
	if checks := connect.world.Disclosures().CheckCount(); checks != 0 {
		t.Fatalf("a refused caller's sign-in reached the disclosure check %d times", checks)
	}
}

// The connection event carries the label, service, account, features and state, and never a token, a code, a
// verifier or anything of the ID token beyond the account's name: canaries in each, and in the claims, are in no event,
// no card and no record file in the clear.
func TestConnectionEventHoldsNoToken(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	events := []*sidecar.ConnectionEvent{}
	eventsLock := sync.Mutex{}
	remove := desktop.Connector.AddConnectionListener(func(event *sidecar.ConnectionEvent) {
		eventsLock.Lock()
		defer eventsLock.Unlock()
		events = append(events, event)
	})
	defer remove()
	result, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}, Label: "work"},
		connect.google, &computetest.FakeOauthConsent{User: testConnectUser, IdTokenClaims: map[string]any{"name": testConnectCanary}})
	if err != nil {
		t.Fatal(err)
	}
	eventsLock.Lock()
	heard := slices.Clone(events)
	eventsLock.Unlock()
	if len(heard) != 1 || heard[0].Kind != sidecar.ConnectionEventMade || heard[0].Label != "work" || heard[0].Service != "google" ||
		heard[0].Account != testConnectUser+"@oauth.example" || heard[0].State != sidecar.ConnectionStateActive {
		t.Fatalf("the events heard: %+v", heard)
	}
	card, err := result.Event.HarnessEvent()
	if err != nil {
		t.Fatal(err)
	}
	cardJson, err := card.Json()
	if err != nil {
		t.Fatal(err)
	}
	eventJson, err := result.Event.Json()
	if err != nil {
		t.Fatal(err)
	}
	lines, err := sidecar.HarnessEventTerminalRendering(sidecar.HarnessEventConnection)(card)
	if err != nil {
		t.Fatal(err)
	}
	secrets := [][]byte{[]byte(testConnectCanary)}
	for _, request := range connect.google.Requests() {
		for _, name := range []string{"code", "code_verifier", "refresh_token"} {
			if value := request.Form.Get(name); value != "" {
				secrets = append(secrets, []byte(value))
			}
		}
	}
	for _, grant := range connect.google.Grants() {
		secrets = append(secrets, []byte(grant.RefreshToken))
	}
	places := append([][]byte{cardJson, eventJson, []byte(strings.Join(lines, "\n"))}, connect.world.Files()...)
	for _, secret := range secrets {
		for _, place := range places {
			if bytes.Contains(place, secret) {
				t.Fatalf("a sign-in's secret %q reached an event, a card or a record file", secret)
			}
		}
	}
}
