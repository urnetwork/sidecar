//go:build !ios_extension && !sidecar_http && !(js && sidecar_page)

// The sign-in itself (DESIGN-COMPUTE §25.5, §25.7): its request, its one redirect and what each is held to, on the same
// world as oauth_flow_test.go, whose file header says how. The page's build begins no sign-in, for any device
// (TestServicePageSignInRefusal), so these run in every other build; what the connections do after it runs in both.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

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

// A desktop makes an iPhone's Google connection usable here: a sign-in as another account is refused as
// account_mismatch and writes nothing; as the record's account, hinted, its desktop entry is written beside the iOS one,
// which it leaves as it was.
func TestUseHereDesktopAccountMismatch(t *testing.T) {
	connect := newTestConnect(t, nil)
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	desktop := connect.world.Device(nil)
	made := connect.connectGoogleOnIphone(phone, "personal")
	repoId := made.Entry.RepoId
	iosEntry := made.Entry.Connection.TokenFor(sidecar.DeviceSealPlatformIos)
	if iosEntry == nil || made.Entry.Connection.TokenFor(sidecar.DeviceSealPlatformDesktop) != nil {
		t.Fatalf("the iPhone's record: %+v", made.Entry.Connection.Tokens)
	}
	ctx := testConnectContext(t)
	if _, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectOnDevice {
		t.Fatalf("a desktop before Use on this device: %v", err)
	}

	useHere := func(user string) (*sidecar.ConnectResult, error) {
		used, err := desktop.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId})
		if err != nil {
			return nil, err
		}
		if used.Flow == nil {
			t.Fatal("a desktop's Use on this device has no sign-in")
		}
		defer used.Flow.Close()
		redirect, err := connect.google.SignIn(ctx, used.Flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: user})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := connect.google.Deliver(ctx, redirect); err != nil {
			t.Fatal(err)
		}
		return used.Flow.Wait(ctx)
	}
	if _, err := useHere(testConnectOtherUser); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAccountMismatch {
		t.Fatalf("another account: %v", err)
	}
	if connection := connect.world.Connection(repoId); connection.TokenFor(sidecar.DeviceSealPlatformDesktop) != nil {
		t.Fatal("another account's token was written")
	}
	authorizations := connect.google.Authorizations()
	if hint := authorizations[len(authorizations)-1].LoginHint; hint != testConnectUser+"@oauth.example" {
		t.Fatalf("Use on this device hinted %q", hint)
	}
	result, err := useHere(testConnectUser)
	if err != nil {
		t.Fatalf("the record's account: %v", err)
	}
	connection := result.Entry.Connection
	desktopEntry := connection.TokenFor(sidecar.DeviceSealPlatformDesktop)
	if desktopEntry == nil || desktopEntry.Generation != 1 || result.Event.Kind != sidecar.ConnectionEventUsedHere {
		t.Fatalf("the desktop's entry: %+v, %s", desktopEntry, result.Event.Kind)
	}
	if after := connection.TokenFor(sidecar.DeviceSealPlatformIos); after == nil || after.Generation != iosEntry.Generation || after.IssuedMs != iosEntry.IssuedMs {
		t.Fatalf("the iOS entry moved: %+v", after)
	}
	access, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("the desktop once usable: %v", err)
	}
	access.Clear()
	// a second Use on this device is refused before any sign-in
	if _, err := desktop.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeRefused {
		t.Fatalf("a second Use on this device: %v", err)
	}
}

// A connection its provider ended is rejected with its token still in the record. The person's Use on this device
// connects it again there: refused for another account, and as the record's account written as the token's next
// generation, which every device then refreshes with.
func TestUseHereConnectsARejectedConnectionAgain(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	made := connect.connectGoogle(desktop, "personal")
	repoId := made.Entry.RepoId
	ctx := testConnectContext(t)
	if err := connect.google.EndGrant(testConnectCurrentToken(t, connect.google, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("a refresh of an ended grant: %v", err)
	}
	rejected := connect.world.Connection(repoId)
	if rejected.State != sidecar.ConnectionStateRejected || rejected.TokenFor(sidecar.DeviceSealPlatformDesktop) == nil {
		t.Fatalf("the ended connection: %s, %+v", rejected.State, rejected.Tokens)
	}

	for _, signIn := range []struct {
		user string
		code sidecar.ServiceErrorCode
	}{
		{user: testConnectOtherUser, code: sidecar.ServiceCodeAccountMismatch},
		{user: testConnectUser},
	} {
		used, err := desktop.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId})
		if err != nil || used.Flow == nil {
			t.Fatalf("Use on this device of a rejected connection: %+v, %v", used, err)
		}
		defer used.Flow.Close()
		redirect, err := connect.google.SignIn(ctx, used.Flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: signIn.user})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := connect.google.Deliver(ctx, redirect); err != nil {
			t.Fatal(err)
		}
		result, err := used.Flow.Wait(ctx)
		if sidecar.ServiceErrorCodeOf(err) != signIn.code {
			t.Fatalf("connected again as %s: %v", signIn.user, err)
		}
		if signIn.code != "" {
			if connection := connect.world.Connection(repoId); connection.State != sidecar.ConnectionStateRejected {
				t.Fatalf("another account's sign-in left the connection %s", connection.State)
			}
			continue
		}
		before, after := rejected.TokenFor(sidecar.DeviceSealPlatformDesktop), result.Entry.Connection.TokenFor(sidecar.DeviceSealPlatformDesktop)
		if result.Event.Kind != sidecar.ConnectionEventReconnected || result.Entry.Connection.State != sidecar.ConnectionStateActive ||
			after == nil || after.Generation != before.Generation+1 {
			t.Fatalf("the connection made again: %s, %s, %+v", result.Event.Kind, result.Entry.Connection.State, after)
		}
	}
	access, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("the connection once made again: %v", err)
	}
	access.Clear()
}

// A Google connection made on an Android phone (§25.5's Android row): AuthorizationClient gives the phone an access
// token for the account the person picks, the account's sub and email are read from userinfo, and the record is saved
// with no token and the exit the userinfo read left by. Begin's redirect flow is not Google's on Android, a phone with no
// host to reach AuthorizationClient cannot connect, and Microsoft's sign-in on the phone takes its App Link, or its
// private-use scheme where the host has no verified Auth Tab.
func TestConnectAndroidGoogleFromUserinfo(t *testing.T) {
	connect := newTestConnect(t, nil)
	ctx := testConnectContext(t)
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid,
		Authorizer: &testConnectAuthorizer{connect: connect, user: testConnectUser}})
	result, err := phone.Connector.ConnectAndroid(ctx, &sidecar.ConnectAndroidArgs{Origin: sidecar.SidecarActConfirmed, Service: "google",
		Features: []string{"calendar"}, Label: "phone"})
	if err != nil {
		t.Fatalf("connecting on the phone: %v", err)
	}
	user, _ := connect.google.User(testConnectUser)
	connection := connect.world.Connection(result.Entry.RepoId)
	if len(connection.Tokens) != 0 || connection.Subject != user.Subject || connection.Account.Name != user.Email || connection.Exit == nil {
		t.Fatalf("the phone's record: %+v %+v %s", connection.Tokens, connection.Account, connection.Subject)
	}
	if !connection.Feature("calendar").On || result.Event.Kind != sidecar.ConnectionEventMade {
		t.Fatalf("the phone's feature %+v and event %s", connection.Feature("calendar"), result.Event.Kind)
	}
	if count := testConnectUserinfoCount(connect.google); count != 1 {
		t.Fatalf("userinfo read %d times", count)
	}
	if _, err := phone.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"},
		Label: "other"}); !errors.Is(err, sidecar.ErrConnectRefused) || !errors.Is(err, sidecar.ErrConnectAuthorizationClient) {
		t.Fatalf("a redirect flow for Google on Android: %v", err)
	}
	bare := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid})
	if _, err := bare.Connector.ConnectAndroid(ctx, &sidecar.ConnectAndroidArgs{Origin: sidecar.SidecarActConfirmed, Service: "google",
		Features: []string{"calendar"}}); !errors.Is(err, sidecar.ErrConnectRefused) {
		t.Fatalf("a phone with no AuthorizationClient host: %v", err)
	}
	desktop := connect.world.Device(nil)
	if _, err := desktop.Connector.ConnectAndroid(ctx, &sidecar.ConnectAndroidArgs{Origin: sidecar.SidecarActConfirmed, Service: "google",
		Features: []string{"calendar"}}); !errors.Is(err, sidecar.ErrConnectRefused) {
		t.Fatalf("AuthorizationClient asked on a desktop: %v", err)
	}
	for _, scheme := range []bool{false, true} {
		label := "app-link"
		if scheme {
			label = "scheme"
		}
		flow, err := phone.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"},
			Label: label, AndroidScheme: scheme})
		if err != nil {
			t.Fatal(err)
		}
		want := "https://oauth.ur.example/cb/microsoft"
		if scheme {
			want = "example.urnetwork.android:/cb/microsoft"
		}
		if flow.RedirectUri() != want || flow.Loopback() != nil {
			t.Fatalf("Microsoft's redirect on the phone: %s", flow.RedirectUri())
		}
		redirect, err := connect.microsoft.SignIn(ctx, flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testConnectUser})
		if err != nil || redirect.Url == "" {
			t.Fatalf("Microsoft's sign-in on the phone: %+v %v", redirect, err)
		}
		if !scheme {
			if _, err := flow.Complete(ctx, redirect.Url); err != nil {
				t.Fatalf("the App Link's callback: %v", err)
			}
		}
		flow.Close()
	}
}

// The person's replacement of repoId by lifecycle's device, signing in at issuer as user.
func (self *testConnect) replace(lifecycle *sidecar.ConnectionLifecycleForTest, repoId sidecar.Id, issuer *computetest.FakeOauthIssuer, user string) (*sidecar.ConnectionReplacing, *sidecar.ConnectResult, error) {
	self.t.Helper()
	ctx := testConnectContext(self.t)
	replacing, err := lifecycle.Replace().Begin(ctx, &sidecar.ConnectionReplaceArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId})
	if err != nil {
		return nil, nil, err
	}
	if replacing.Flow == nil {
		return replacing, nil, nil
	}
	defer replacing.Flow.Close()
	redirect, err := issuer.SignIn(ctx, replacing.Flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: user})
	if err != nil {
		self.t.Fatal(err)
	}
	if replacing.Flow.Loopback() != nil {
		if _, err := issuer.Deliver(ctx, redirect); err != nil {
			self.t.Fatal(err)
		}
		result, err := replacing.Flow.Wait(ctx)
		return replacing, result, err
	}
	result, err := replacing.Flow.Complete(ctx, redirect.Url)
	return replacing, result, err
}

// Replacing signs in again as the same account alone: the old token is ended at the provider first, then a sign-in as
// another account is refused as account_mismatch with nothing written and the offer standing; as the record's account,
// hinted, its token is the entry's next generation, the connection active, its event replaced and its offer gone. A token
// the provider did not end begins no sign-in.
func TestReplaceAsAnotherAccountRefused(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	lifecycle := desktop.Lifecycle()
	ctx := testConnectContext(t)
	made := connect.connectGoogle(desktop, "personal")
	repoId := made.Entry.RepoId
	clientId := made.Entry.Connection.Tokens[0].ClientId
	token := testConnectCurrentToken(t, connect.google, 0)
	connect.world.Revoke(connect.world.Device(nil), nil)
	lifecycle.Step(ctx)

	authorizations := len(connect.google.Authorizations())
	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointRevocation, Status: http.StatusServiceUnavailable})
	if _, _, err := connect.replace(lifecycle, repoId, connect.google, testConnectUser); !errors.Is(err, sidecar.ErrConnectionNotRevoked) {
		t.Fatalf("a token that was not ended: %v", err)
	}
	if len(connect.google.Authorizations()) != authorizations || testGrant(t, connect.google, token).Ended {
		t.Fatal("a token that was not ended began a sign-in, or ended")
	}

	_, _, err := connect.replace(lifecycle, repoId, connect.google, testConnectOtherUser)
	if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAccountMismatch {
		t.Fatalf("another account: %v", err)
	}
	if !testGrant(t, connect.google, token).Ended {
		t.Fatal("the lost device's token stands")
	}
	connection := connect.world.Connection(repoId)
	if entry := connection.Token(clientId); entry.Generation != 1 {
		t.Fatalf("another account's token was written: %+v", entry)
	}
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 1 {
		t.Fatalf("a refused replacement ended its offer: %v", offers)
	}
	if hint := connect.google.Authorizations()[len(connect.google.Authorizations())-1].LoginHint; hint != testConnectUser+"@oauth.example" {
		t.Fatalf("the sign-in hinted %q", hint)
	}

	replacing, result, err := connect.replace(lifecycle, repoId, connect.google, testConnectUser)
	if err != nil {
		t.Fatalf("the record's account: %v", err)
	}
	if len(replacing.Revoked) != 1 || replacing.Revoked[0].Outcome != sidecar.ConnectionRevokeEnded || len(replacing.Pages) != 0 || !replacing.Ended {
		t.Fatalf("what the replacement began: %+v", replacing.Revoked)
	}
	entry := result.Entry.Connection.Token(clientId)
	if entry.Generation != 2 || result.Entry.Connection.State != sidecar.ConnectionStateActive || result.Event.Kind != sidecar.ConnectionEventReplaced {
		t.Fatalf("the replaced record: %+v %s", entry, result.Event.Kind)
	}
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 0 {
		t.Fatalf("replaced, and still offered: %v", offers)
	}
	access, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("a replaced connection's call: %v", err)
	}
	access.Clear()

	// Microsoft ends no single token: the page first, then the sign-in
	microsoft, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	replacing, result, err = connect.replace(lifecycle, microsoft.Entry.RepoId, connect.microsoft, testConnectUser)
	if err != nil || len(replacing.Revoked) != 0 || replacing.Ended || len(replacing.Pages) != 1 || replacing.Pages[0].Url != "https://myapps.microsoft.example" ||
		result.Event.Kind != sidecar.ConnectionEventReplaced || result.Entry.Connection.Tokens[0].Generation != 2 {
		t.Fatalf("Microsoft's replacement: %+v %v", replacing, err)
	}
}

// A replacement ends every token the record holds, the lost device having held them all (QD-1659): on a desktop after a
// lost iPhone, the iOS token and the desktop's own are ended, the iOS entry taken out of the record, so the member's other
// iPhone makes the connection usable again (Use on this device) rather than find its token ended, and the desktop's sign-in
// is its entry's next generation; the other iPhone, whose platform the record then holds no token of, replaces it all the
// same, its sign-in its entry's first; and on an Android phone every token is ended and taken out, then revokeAccess() and
// AuthorizationClient again, the account's sub checked.
func TestReplaceRevokesEveryToken(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	desktopToken := testConnectCurrentToken(t, connect.google, 0)
	lost := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	used, err := lost.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId})
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := connect.google.SignIn(ctx, used.Flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := used.Flow.Complete(ctx, redirect.Url); err != nil {
		t.Fatal(err)
	}
	iosToken := testConnectCurrentToken(t, connect.google, 1)
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	// every device of the member comes to hold every token
	connect.share(repoId, desktop, lost)
	connect.share(repoId, lost, desktop)
	connect.share(repoId, lost, phone)
	for _, holder := range []*sidecar.ConnectDeviceForTest{desktop, lost, phone} {
		for _, token := range connect.world.Connection(repoId).Tokens {
			if token.RefreshToken.Entry(holder.Id) == nil {
				t.Fatalf("%s holds no copy of the %s token", holder.Id, token.Platform)
			}
		}
	}
	desktopLifecycle, phoneLifecycle := desktop.Lifecycle(), phone.Lifecycle()
	connect.world.Revoke(lost, &sidecar.ConnectRevokeArgsForTest{KeepEntries: true})
	desktopLifecycle.Step(ctx)
	phoneLifecycle.Step(ctx)
	for _, lifecycle := range []*sidecar.ConnectionLifecycleForTest{desktopLifecycle, phoneLifecycle} {
		if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, []string{"personal held"}) {
			t.Fatalf("offered %v", offers)
		}
	}

	replacing, result, err := connect.replace(desktopLifecycle, repoId, connect.google, testConnectUser)
	if err != nil {
		t.Fatalf("the desktop's replacement: %v", err)
	}
	ended := []string{}
	for _, revocation := range replacing.Revoked {
		ended = append(ended, string(revocation.Platform)+" "+string(revocation.Outcome))
	}
	if !slices.Equal(ended, []string{"ios ended", "desktop ended"}) {
		t.Fatalf("what the replacement ended: %v", ended)
	}
	if !testGrant(t, connect.google, iosToken).Ended || !testGrant(t, connect.google, desktopToken).Ended {
		t.Fatal("a token the lost device held stands")
	}
	tokens := result.Entry.Connection.Tokens
	if len(tokens) != 1 || tokens[0].Platform != sidecar.DeviceSealPlatformDesktop || tokens[0].Generation != 2 {
		t.Fatalf("the entries after: %+v", tokens)
	}
	access, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("the desktop after its replacement: %v", err)
	}
	access.Clear()
	if _, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectOnDevice {
		t.Fatalf("the other iPhone after the replacement: %v", err)
	}
	// the other iPhone, whose platform the record holds no token of now, replaces the connection without a visit to the
	// desktop that made it (D-CONN-12): the desktop's token ends and leaves the record, and the iPhone's is its entry's first
	replacedDesktopToken := testConnectCurrentToken(t, connect.google, 2)
	replacing, result, err = connect.replace(phoneLifecycle, repoId, connect.google, testConnectUser)
	if err != nil {
		t.Fatalf("a replacement on a platform the record holds no token of: %v", err)
	}
	if len(replacing.Revoked) != 1 || replacing.Revoked[0].Platform != sidecar.DeviceSealPlatformDesktop || replacing.Revoked[0].Outcome != sidecar.ConnectionRevokeEnded ||
		!testGrant(t, connect.google, replacedDesktopToken).Ended {
		t.Fatalf("what the iPhone's replacement ended: %+v", replacing.Revoked)
	}
	tokens = result.Entry.Connection.Tokens
	if len(tokens) != 1 || tokens[0].Platform != sidecar.DeviceSealPlatformIos || tokens[0].Generation != 1 || result.Event.Kind != sidecar.ConnectionEventReplaced {
		t.Fatalf("the entries after the iPhone's replacement: %+v", tokens)
	}
	if offers := testOffers(t, ctx, phoneLifecycle); len(offers) != 0 {
		t.Fatalf("replaced on the iPhone, and still offered: %v", offers)
	}
	access, err = phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("the iPhone after its replacement: %v", err)
	}
	access.Clear()
	phoneToken := testConnectCurrentToken(t, connect.google, 3)

	// an Android phone: every token ended and taken out, and its own grant ended and asked again
	authorizer := &testRevokingAuthorizer{testConnectAuthorizer: testConnectAuthorizer{connect: connect, user: testConnectUser}}
	android := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid, Authorizer: authorizer})
	connect.share(repoId, phone, android)
	androidLifecycle := android.Lifecycle()
	lostAndroid := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid})
	connect.world.Revoke(lostAndroid, nil)
	androidLifecycle.Step(ctx)
	if offers := testOffers(t, ctx, androidLifecycle); !slices.Equal(offers, []string{"personal stood"}) {
		t.Fatalf("the Android phone is offered %v", offers)
	}
	replacing, _, err = connect.replace(androidLifecycle, repoId, connect.google, testConnectUser)
	ended = []string{}
	if replacing != nil {
		for _, revocation := range replacing.Revoked {
			ended = append(ended, string(revocation.Platform)+" "+string(revocation.Outcome))
		}
	}
	if err != nil || !replacing.Usable || replacing.Flow != nil || !slices.Equal(ended, []string{"ios ended", "android ended"}) || len(authorizer.taken()) != 1 {
		t.Fatalf("the Android phone's replacement: %v %v", ended, err)
	}
	if offers := testOffers(t, ctx, androidLifecycle); len(offers) != 0 {
		t.Fatalf("replaced, and still offered: %v", offers)
	}
	if !testGrant(t, connect.google, phoneToken).Ended || len(connect.world.Connection(repoId).Tokens) != 0 {
		t.Fatal("the iPhone's token stands after the Android phone's replacement")
	}
	if _, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectOnDevice {
		t.Fatalf("the desktop after the Android phone's replacement: %v", err)
	}
	otherPhone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid,
		Authorizer: &testRevokingAuthorizer{testConnectAuthorizer: testConnectAuthorizer{connect: connect, user: testConnectOtherUser}}})
	if _, _, err := connect.replace(otherPhone.Lifecycle(), repoId, connect.google, testConnectOtherUser); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAccountMismatch {
		t.Fatalf("a phone of another account: %v", err)
	}
}

// AuthorizationClient, whose account picker fails with pickErr while that is set.
type testPickerAuthorizer struct {
	*testRevokingAuthorizer
	pickErr error
}

func (self *testPickerAuthorizer) Authorize(ctx context.Context, request *sidecar.ConnectAuthorizeRequest) (*sidecar.ConnectAuthorization, error) {
	if self.pickErr != nil {
		return nil, self.pickErr
	}
	return self.testRevokingAuthorizer.Authorize(ctx, request)
}

// On an Android phone the account picker comes after every old sign-in ended. The person who closes it, or for whom it
// fails, is told that they ended: the connection works on none of their devices, and stays listed, until they pick an
// account. Where the phone's own grant could not be ended, nothing says that every old sign-in was.
func TestReplaceAndroidTellsThatTheOldSignInsEnded(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	token := testConnectCurrentToken(t, connect.google, 0)
	authorizer := &testPickerAuthorizer{testRevokingAuthorizer: &testRevokingAuthorizer{testConnectAuthorizer: testConnectAuthorizer{connect: connect, user: testConnectUser}}}
	android := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid, Authorizer: authorizer})
	connect.share(repoId, desktop, android)
	lifecycle := android.Lifecycle()
	connect.world.Revoke(connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid}), nil)
	lifecycle.Step(ctx)

	authorizer.err = errors.New("Google Play services did not answer")
	_, _, err := connect.replace(lifecycle, repoId, connect.google, testConnectUser)
	if reply := sidecar.NewDaemonConnectionRefusalReply(err); !errors.Is(err, sidecar.ErrConnectionNotRevoked) || errors.Is(err, sidecar.ErrConnectionReplaceEnded) ||
		reply == nil || reply.OldEnded || reply.Refusal.Code != sidecar.DaemonConnectionCodeNotRevoked {
		t.Fatalf("the phone's grant stands: %v", err)
	}
	authorizer.err = nil

	for _, c := range []struct {
		pickErr error
		code    string
	}{
		{pickErr: sidecar.ErrConnectDeclined, code: sidecar.DaemonConnectionCodeDeclined},
		{pickErr: errors.New("the picker did not open"), code: sidecar.DaemonConnectionCodeUnavailable},
	} {
		authorizer.pickErr = c.pickErr
		_, _, err := connect.replace(lifecycle, repoId, connect.google, testConnectUser)
		if !errors.Is(err, sidecar.ErrConnectionReplaceEnded) || !errors.Is(err, c.pickErr) {
			t.Fatalf("%v came back as %v", c.pickErr, err)
		}
		if reply := sidecar.NewDaemonConnectionRefusalReply(err); reply == nil || !reply.OldEnded || reply.Refusal.Code != c.code {
			t.Fatalf("%v is told as %+v", c.pickErr, reply)
		}
		if !testGrant(t, connect.google, token).Ended || len(connect.world.Connection(repoId).Tokens) != 0 {
			t.Fatalf("%v: an old sign-in stands", c.pickErr)
		}
		if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, []string{"personal stood"}) {
			t.Fatalf("%v: listed as %v", c.pickErr, offers)
		}
	}

	authorizer.pickErr = nil
	replacing, _, err := connect.replace(lifecycle, repoId, connect.google, testConnectUser)
	if err != nil || !replacing.Usable || !replacing.Ended {
		t.Fatalf("signed in again: %+v, %v", replacing, err)
	}
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 0 {
		t.Fatalf("signed in again, and still offered: %v", offers)
	}
}

// §25.4's fallback stands for an OpenID provider that publishes RFC 8414's metadata alone (QD-1584): the sign-in asks it
// openid with the flow's nonce, and the record holds the issuer and the subject its ID token names.
func TestConnectOwnIssuerByRfc8414Metadata(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	definition, err := connect.discoverOwn(connect.strict, true)
	if err != nil {
		t.Fatal(err)
	}
	const subject = "the-subject-of-the-id-token"
	result, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, OwnDefinition: definition, Features: []string{"access"}, Label: "own"},
		connect.strict, &computetest.FakeOauthConsent{User: testConnectUser, IdTokenClaims: map[string]any{"sub": subject}})
	if err != nil {
		t.Fatalf("connecting an OpenID provider by RFC 8414's metadata: %v", err)
	}
	authorizations := connect.strict.Authorizations()
	if len(authorizations) != 1 || !slices.Equal(authorizations[0].Scopes, []string{"openid", "offline_access", "files.read"}) || authorizations[0].Nonce == "" {
		t.Fatalf("the sign-in asked %+v", authorizations)
	}
	stored := connect.world.Connection(result.Entry.RepoId)
	if stored == nil || stored.Issuer.Iss != connect.strict.Issuer() || stored.Subject != subject || stored.Account.Name != subject {
		t.Fatalf("the record names %+v", stored)
	}
	if len(stored.Tokens) != 1 || stored.Tokens[0].Generation != 1 || !stored.Feature("access").On {
		t.Fatalf("the record's token and feature: %+v", stored)
	}
	// the account came from the ID token alone: no access token was presented, at userinfo or anywhere else
	for _, presentation := range connect.strict.Presentations() {
		if presentation.Kind != computetest.FakeOauthCode {
			t.Fatalf("the sign-in presented %+v", presentation)
		}
	}
}

// The second guard (QD-1584): an issuer whose RFC 8414 metadata lists openid and that answers no ID token passes
// discovery and is refused at its sign-in, before anything is saved or any of its tokens presented.
func TestConnectOwnIssuerNoIdTokenRefusedAtSignIn(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	issuer := connect.oauthOnlyIssuer(map[string]any{"scopes_supported": []string{"openid", "profile", "offline_access"}})
	definition, err := connect.discoverOwn(issuer, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(definition.Identity.Scopes, []string{"openid"}) {
		t.Fatalf("its identity %+v", definition.Identity)
	}
	_, err = connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, OwnDefinition: definition, Features: []string{"access"}, Label: "own"},
		issuer, &computetest.FakeOauthConsent{User: testConnectUser})
	if !errors.Is(err, sidecar.ErrConnectIdToken) {
		t.Fatalf("a sign-in with no ID token: %v", err)
	}
	if authorizations := issuer.Authorizations(); len(authorizations) != 1 || !slices.Contains(authorizations[0].Scopes, "openid") {
		t.Fatalf("the sign-in asked %+v", authorizations)
	}
	for _, presentation := range issuer.Presentations() {
		if presentation.Kind != computetest.FakeOauthCode {
			t.Fatalf("a refused sign-in presented %+v", presentation)
		}
	}
	if entries, err := desktop.Store.List(testConnectContext(t)); err != nil || len(entries) != 0 {
		t.Fatalf("a sign-in with no ID token saved %d connections: %v", len(entries), err)
	}
	if files := connect.world.Files(); len(files) != 0 {
		t.Fatalf("a sign-in with no ID token wrote %d files", len(files))
	}
}
