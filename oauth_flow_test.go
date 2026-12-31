//go:build !ios_extension && !sidecar_http

// Connecting (DESIGN-COMPUTE §25.5, CF-19; CONN-M13-05) on computetest.FakeOauthIssuer: Google-like, Microsoft-like and
// strict issuers on one test authority, reached through CONN's own egress (oauth_egress.go) over the fake's dialer,
// and a member's devices on the seal's test world (oauth_flow_export_test.go). The person's browser is the fake's
// SignIn, which follows the authorization URL and answers where the issuer sent it; the loopback takes it by Deliver.
// Every time is the world's fake clock, which the issuers and the egress read too; nothing sleeps.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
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

// A device whose own key gkm has not taken could not keep the token, so the person is not sent to sign in for one: the
// connect is refused before the provider's page, and before the provider hears of it.
func TestConnectAsksForNoSignInThatThisDeviceCannotKeep(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	desktop.NoReaderKeyYet()
	connect.world.SetEgress(nil)
	flow, err := desktop.Connector.Begin(testConnectContext(t), &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}})
	if flow != nil {
		flow.Close()
	}
	if !errors.Is(err, sidecar.ErrDeviceSealNoReaderKey) {
		t.Fatalf("a connect on a device with no key at gkm: %v", err)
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
