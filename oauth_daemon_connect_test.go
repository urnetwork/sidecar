//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// An app's sign-in through ur daemon (DESIGN-COMPUTE §25.5's Desktops; §15.3): connections.connect over the daemon's own
// socket, on computetest.FakeOauthIssuer and a member's desktop (oauth_flow_test.go). The daemon holds the request, takes
// the redirect on its loopback and saves; its caller gets the page to open, and hears the end.

package sidecar_test

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// One sign-in a test's app asked, whose page and end it waits for.
type testDaemonConnect struct {
	t      *testing.T
	client *sidecar.DaemonClient
	pages  chan *sidecar.DaemonConnectionBrowser
	ended  chan *testDaemonConnectEnd
}

// How it ended: the answer as it was sent, or the call's error.
type testDaemonConnectEnd struct {
	raw json.RawMessage
	err error
}

// Asks a sign-in as an app does, confirmed, on a session of its own.
func startTestDaemonConnect(t *testing.T, client *sidecar.DaemonClient, params *sidecar.DaemonConnectionConnectParams, confirmed bool) *testDaemonConnect {
	t.Helper()
	self := &testDaemonConnect{t: t, client: client, pages: make(chan *sidecar.DaemonConnectionBrowser, 4), ended: make(chan *testDaemonConnectEnd, 1)}
	ctx := testConnectContext(t)
	go func() {
		end := &testDaemonConnectEnd{}
		end.err = client.CallNotified(ctx, sidecar.DaemonMethodConnectionsConnect, params, confirmed, &end.raw, func(method string, params json.RawMessage) {
			page := &sidecar.DaemonConnectionBrowser{}
			if method == sidecar.DaemonNotifyConnectionsConnectBrowser && json.Unmarshal(params, page) == nil {
				self.pages <- page
			}
		})
		self.ended <- end
	}()
	return self
}

// The page to open, failing the test where the sign-in ended first.
func (self *testDaemonConnect) page() *sidecar.DaemonConnectionBrowser {
	self.t.Helper()
	select {
	case page := <-self.pages:
		return page
	case end := <-self.ended:
		self.t.Fatalf("the sign-in ended before its page: %s %v", end.raw, end.err)
	}
	return nil
}

func (self *testDaemonConnect) end() *testDaemonConnectEnd {
	self.t.Helper()
	select {
	case end := <-self.ended:
		return end
	case <-time.After(sidecar.ScaledForTest(time.Minute)):
		self.t.Fatal("the sign-in did not end")
	}
	return nil
}

// The connection it made.
func (self *testDaemonConnect) connected() *sidecar.DaemonConnectionConnected {
	self.t.Helper()
	end := self.end()
	connected := &sidecar.DaemonConnectionConnected{}
	if end.err != nil || json.Unmarshal(end.raw, connected) != nil || connected.Connection == nil {
		self.t.Fatalf("the sign-in ended %s %v", end.raw, end.err)
	}
	return connected
}

// Fails the test unless it was refused with code, and showed no page before.
func (self *testDaemonConnect) refused(code string) *sidecar.DaemonConnectionRefusal {
	self.t.Helper()
	end := self.end()
	reply := &sidecar.DaemonConnectionRefusalReply{}
	if end.err != nil || json.Unmarshal(end.raw, reply) != nil || reply.Refusal == nil || reply.Refusal.Code != code {
		self.t.Fatalf("the sign-in ended %s %v, want %s", end.raw, end.err, code)
	}
	return reply.Refusal
}

// The person's browser on page: signs in and follows the redirect to the daemon's port.
func (self *testConnect) browse(page *sidecar.DaemonConnectionBrowser) *computetest.FakeOauthRedirect {
	self.t.Helper()
	ctx := testConnectContext(self.t)
	redirect, err := self.google.SignIn(ctx, page.Url, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil || redirect.Url == "" {
		self.t.Fatalf("the person's browser: %+v %v", redirect, err)
	}
	if delivery, err := self.google.Deliver(ctx, redirect); err != nil || delivery.Status != 200 {
		self.t.Fatalf("the redirect: %+v %v", delivery, err)
	}
	return redirect
}

// Fails the test unless nothing listens at page's return address.
func requireTestPortClosed(t *testing.T, page *sidecar.DaemonConnectionBrowser) {
	t.Helper()
	back, err := url.Parse(page.RedirectUri)
	if err != nil {
		t.Fatal(err)
	}
	if connection, err := net.Dial("tcp4", back.Host); err == nil {
		connection.Close()
		t.Fatal("the sign-in's port still answers")
	}
}

func testGoogleConnectParams(memberId sidecar.Id) *sidecar.DaemonConnectionConnectParams {
	return &sidecar.DaemonConnectionConnectParams{Purpose: sidecar.ConnectPurposeNew, ExpectedMemberId: &memberId, Service: "google", Features: []string{"calendar"}}
}

// The person presses Connect in an app: the app gets the provider's page, on the host the service's definition names and
// coming back to this device's loopback, and later the connection, saved by the daemon. No code, verifier or token
// crosses the socket. The same connection, named by its repo, is then signed in again to add a feature and to reconnect.
func TestDaemonConnectOverTheSocket(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	daemon := desktop.Daemon(t)
	member := connect.world.Member

	attempt := startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, ""), testGoogleConnectParams(member), true)
	page := attempt.page()
	opened, err := url.Parse(page.Url)
	if err != nil || opened.Scheme != "https" || !slices.Contains(connect.google.Hosts(), opened.Hostname()) {
		t.Fatalf("the page is %s: %v", page.Url, err)
	}
	back, err := url.Parse(page.RedirectUri)
	if err != nil || back.Scheme != "http" || back.Hostname() != "127.0.0.1" || back.Path != "/cb/google" || opened.Query().Get("redirect_uri") != page.RedirectUri {
		t.Fatalf("it comes back to %s: %v", page.RedirectUri, err)
	}
	if page.ExpiresAtMs != connect.world.Clock().Now().Add(10*time.Minute).UnixMilli() {
		t.Fatalf("it ends at %d", page.ExpiresAtMs)
	}
	redirect := connect.browse(page)
	end := attempt.end()
	connected := &sidecar.DaemonConnectionConnected{}
	if end.err != nil || json.Unmarshal(end.raw, connected) != nil || connected.Connection == nil {
		t.Fatalf("the sign-in ended %s %v", end.raw, end.err)
	}
	if view := connected.Connection; view.Service != "google" || view.Account != testConnectUser+"@oauth.example" || view.State != sidecar.ConnectionStateActive || len(connected.FeaturesOff) != 0 {
		t.Fatalf("connected %s", end.raw)
	}
	requireTestPortClosed(t, page)
	for _, secret := range []string{redirect.Code, testConnectCurrentToken(t, connect.google, 0), "code_verifier", "refresh_token"} {
		if secret == "" || strings.Contains(string(end.raw), secret) || strings.Contains(page.Url, secret) {
			t.Fatalf("%q crossed the socket", secret)
		}
	}

	repoId := connected.Connection.RepoId
	before := connect.world.Connection(repoId).Tokens[0].Generation
	for _, purpose := range []sidecar.ConnectPurpose{sidecar.ConnectPurposeAddFeature, sidecar.ConnectPurposeReconnect} {
		params := &sidecar.DaemonConnectionConnectParams{Purpose: purpose, ExpectedMemberId: &member, RepoId: &repoId}
		if purpose == sidecar.ConnectPurposeAddFeature {
			params.Features = []string{"calendar"}
		}
		again := startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, ""), params, true)
		connect.browse(again.page())
		if view := again.connected().Connection; view.RepoId != repoId {
			t.Fatalf("%s made %s", purpose, view.RepoId)
		}
		if after := connect.world.Connection(repoId).Tokens[0].Generation; after != before+1 {
			t.Fatalf("%s: the token's generation %d after %d", purpose, after, before)
		}
		before += 1
	}
	// a connection that is not the member's, by its repo
	other := connect.world.OtherRepo()
	params := &sidecar.DaemonConnectionConnectParams{Purpose: sidecar.ConnectPurposeReconnect, ExpectedMemberId: &member, RepoId: &other}
	startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, ""), params, true).refused(sidecar.DaemonConnectionCodeRefused)
}

// A person connects a service, in the app of the member this device is: each caller that is not one is refused before the
// policy, the disclosure or the provider is asked, and nothing is made. A disclosure the person has not accepted is named,
// and nothing leaves until they have.
func TestDaemonConnectRefusesOtherCallers(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	daemon := desktop.Daemon(t)
	member := connect.world.Member
	disclosures := connect.world.Disclosures()
	untouched := func(who string) {
		t.Helper()
		if requests := connect.google.Requests(); len(requests) != 0 {
			t.Fatalf("%s: %d requests reached the provider", who, len(requests))
		}
		if checks := disclosures.CheckCount(); checks != 0 {
			t.Fatalf("%s: the disclosure was read %d times", who, checks)
		}
		if repos := connect.world.Repos(); len(repos) != 0 {
			t.Fatalf("%s: %d repos were made", who, len(repos))
		}
	}

	// an app signed in as another member of the same computer's network
	startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, ""), testGoogleConnectParams(sidecar.NewId()), true).
		refused(sidecar.DaemonConnectionCodeOtherMember)
	untouched("another member's app")

	// a program that does not say a person confirmed it, and a hook, which cannot
	for _, c := range []struct {
		who       string
		mode      string
		confirmed bool
	}{{who: "an unconfirmed call", mode: sidecar.DaemonModeControl}, {who: "a hook", mode: sidecar.DaemonModeHook, confirmed: true}} {
		end := startTestDaemonConnect(t, daemon.Dial(c.mode, ""), testGoogleConnectParams(member), c.confirmed).end()
		var rpcErr *sidecar.DaemonRpcError
		if !errors.As(end.err, &rpcErr) || rpcErr.Code != sidecar.DaemonRpcConfirmationRequired {
			t.Fatalf("%s ended %s %v", c.who, end.raw, end.err)
		}
		untouched(c.who)
	}

	// a session that acts as an agent, whatever it says a person did
	startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, "coder"), testGoogleConnectParams(member), true).
		refused(sidecar.DaemonConnectionCodeRefused)
	untouched("an agent's session")

	disclosures.AcknowledgeAll(false)
	refusal := startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, ""), testGoogleConnectParams(member), true).
		refused(sidecar.ComputeDisclosureCodeRequired)
	if refusal.Disclosure != "connect:google" {
		t.Fatalf("the disclosure to show is %q", refusal.Disclosure)
	}
	if requests, repos := connect.google.Requests(), connect.world.Repos(); len(requests) != 0 || len(repos) != 0 {
		t.Fatalf("before the disclosure: %d requests, %d repos", len(requests), len(repos))
	}
}

// Each way a sign-in ends without a connection has an id of its own, closes its port and leaves nothing: its time ran
// out, another was begun, the provider's answer was another sign-in's, and the person said no.
func TestDaemonConnectEndings(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	daemon := desktop.Daemon(t)
	member := connect.world.Member
	begin := func() (*testDaemonConnect, *sidecar.DaemonConnectionBrowser) {
		t.Helper()
		attempt := startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, ""), testGoogleConnectParams(member), true)
		return attempt, attempt.page()
	}
	nothingMade := func(why string) {
		t.Helper()
		if repos := connect.world.Repos(); len(repos) != 0 {
			t.Fatalf("%s: %d repos were made", why, len(repos))
		}
	}

	waits := connect.world.WaitCount()
	expiring, page := begin()
	// the daemon waits on the world's clock from here
	connect.world.AwaitWait(waits, 10*time.Minute)
	connect.world.Advance(10 * time.Minute)
	expiring.refused(sidecar.DaemonConnectionCodeExpired)
	requireTestPortClosed(t, page)
	nothingMade("expired")

	// a second press ends the first, and is the one that connects
	first, firstPage := begin()
	second, secondPage := begin()
	first.refused(sidecar.DaemonConnectionCodeReplaced)
	requireTestPortClosed(t, firstPage)
	nothingMade("replaced")

	// a redirect with a state that is not the sign-in's ends it, its code never redeemed
	redirect, err := connect.google.SignIn(testConnectContext(t), secondPage.Url, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	forged := *redirect
	forged.Url = strings.Replace(redirect.Url, "state="+redirect.State, "state="+strings.Repeat("A", len(redirect.State)), 1)
	if forged.Url == redirect.Url {
		t.Fatalf("no state in %s", redirect.Url)
	}
	if delivery, err := connect.google.Deliver(testConnectContext(t), &forged); err != nil || delivery.Status != 200 {
		t.Fatalf("the forged redirect: %+v %v", delivery, err)
	}
	second.refused(sidecar.DaemonConnectionCodeRedirect)
	requireTestPortClosed(t, secondPage)
	if count := connect.google.PresentationCount(redirect.Code); count != 0 {
		t.Fatalf("the code was presented %d times", count)
	}
	nothingMade("a forged state")

	third, thirdPage := begin()
	connect.browse(thirdPage)
	third.connected()
	if repos := connect.world.Repos(); len(repos) != 1 {
		t.Fatalf("%d repos after one connection", len(repos))
	}
}

// The app's connection is the sign-in's life: closing it closes the page's port, and the late redirect connects nothing.
// Once the connection is being saved it is saved whole, though the app is gone.
func TestDaemonConnectEndsWithItsCaller(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	daemon := desktop.Daemon(t)
	params := testGoogleConnectParams(connect.world.Member)

	client := daemon.Dial(sidecar.DaemonModeControl, "")
	attempt := startTestDaemonConnect(t, client, params, true)
	page := attempt.page()
	client.Close()
	if end := attempt.end(); end.err == nil {
		t.Fatalf("a closed session was answered %s", end.raw)
	}
	back, err := url.Parse(page.RedirectUri)
	if err != nil {
		t.Fatal(err)
	}
	for limit := time.Now().Add(sidecar.ScaledForTest(10 * time.Second)); ; time.Sleep(5 * time.Millisecond) {
		connection, err := net.Dial("tcp4", back.Host)
		if err != nil {
			break
		}
		connection.Close()
		if limit.Before(time.Now()) {
			t.Fatal("the port outlived the app")
		}
	}
	if repos := connect.world.Repos(); len(repos) != 0 {
		t.Fatalf("%d repos were made", len(repos))
	}

	client = daemon.Dial(sidecar.DaemonModeControl, "")
	attempt = startTestDaemonConnect(t, client, params, true)
	page = attempt.page()
	saved := make(chan error, 1)
	connect.world.AfterWrites(func(repoId sidecar.Id, writer sidecar.Id, err error) { saved <- err })
	defer connect.world.AfterWrites(nil)
	connect.world.HoldWrites(func(repoId sidecar.Id, writer sidecar.Id) {
		client.Close()
		// long enough for the daemon to see its caller go
		time.Sleep(sidecar.ScaledForTest(200 * time.Millisecond))
	})
	defer connect.world.HoldWrites(nil)
	connect.browse(page)
	select {
	case err := <-saved:
		if err != nil {
			t.Fatalf("the save was cut: %v", err)
		}
	case <-time.After(sidecar.ScaledForTest(time.Minute)):
		t.Fatal("nothing was saved")
	}
	repos := connect.world.Repos()
	if len(repos) != 1 {
		t.Fatalf("%d repos after the save", len(repos))
	}
	for repoId, whole := range repos {
		if !whole {
			t.Fatalf("%s has no connection.json", repoId)
		}
	}
}
