//go:build !ios_extension && !sidecar_http

// Disconnect and Replace (DESIGN-COMPUTE §25.7's Disconnect, A lost device and An enclave's incarnation rows, §25.13's
// Removal, as QD-1629 and QD-1659 amend them; CONN-M13-09) on computetest.FakeOauthIssuer, a member's devices on the seal's
// test world, each with its connection lifecycle (oauth_lifecycle_export_test.go): every token ended by RFC 7009 through the
// connection's exit from whichever device acts, or by Android's revokeAccess(), Microsoft's page, the repo and the links
// deleted, no device doing anything after; and the offers a revocation leaves, replaced as the same account alone, every
// token ended and each other platform's taken out.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The requests issuer's revocation endpoint took.
func testRevocationRequests(issuer *computetest.FakeOauthIssuer) []*computetest.FakeOauthRequest {
	requests := []*computetest.FakeOauthRequest{}
	for _, request := range issuer.Requests() {
		if request.Endpoint == computetest.FakeOauthEndpointRevocation {
			requests = append(requests, request)
		}
	}
	return requests
}

// The grant at issuer whose refresh token is token, which must be there.
func testGrant(t *testing.T, issuer *computetest.FakeOauthIssuer, token string) *computetest.FakeOauthGrant {
	t.Helper()
	grant, ok := issuer.Grant(token)
	if !ok {
		t.Fatal("the issuer holds no such grant")
	}
	return grant
}

// The person's disconnection of repoId by lifecycle's device, the links listed first by a plan.
func testDisconnect(ctx context.Context, lifecycle *sidecar.ConnectionLifecycleForTest, repoId sidecar.Id, anyway bool) (*sidecar.ConnectionDisconnected, error) {
	plan, err := lifecycle.Disconnect().Plan(ctx, repoId)
	if err != nil {
		return nil, err
	}
	linkRepoIds := []sidecar.Id{}
	for _, link := range plan.Links {
		linkRepoIds = append(linkRepoIds, link.RepoId)
	}
	return lifecycle.Disconnect().Disconnect(ctx, &sidecar.ConnectionDisconnectRunArgs{
		Origin: sidecar.SidecarActConfirmed, RepoId: repoId, LinkRepoIds: linkRepoIds, Anyway: anyway,
	})
}

// Google's connection is disconnected: the plan names its one token as ended here; the token is POSTed to the definition's
// revocation endpoint with its hint and its client, through the connection's exit, and its grant ends; the repo is deleted,
// the event says removed and the tools find no connection. An unknown token's answers, Google's 400 invalid_token and a
// strict issuer's 200, count as ended. A failed revocation keeps the repo, its record removed and its tools off, until the
// person tries again, or goes on anyway. The token is in no plan, result, event, error, log line or note.
func TestDisconnectRevokesAtGoogleRfc7009(t *testing.T) {
	connect := newTestConnect(t, nil)
	log := &sidecar.ServiceLogForTest{}
	desktop := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Log: log})
	lifecycle := desktop.Lifecycle()
	ctx := testConnectContext(t)
	events := []*sidecar.ConnectionEvent{}
	remove := desktop.Connector.AddConnectionListener(func(event *sidecar.ConnectionEvent) { events = append(events, event) })
	defer remove()

	made := connect.connectGoogle(desktop, "personal")
	repoId := made.Entry.RepoId
	token := testConnectCurrentToken(t, connect.google, 0)
	access, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatal(err)
	}
	access.Clear()

	plan, err := lifecycle.Disconnect().Plan(ctx, repoId)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Label != "personal" || plan.Service != "google" || plan.Account != testConnectUser+"@oauth.example" || len(plan.Links) != 0 || len(plan.Pages) != 0 ||
		len(plan.Tokens) != 1 || plan.Tokens[0].Platform != sidecar.DeviceSealPlatformDesktop || plan.Tokens[0].How != sidecar.ConnectionEndHere {
		t.Fatalf("the plan: %+v", plan)
	}

	// refused by the provider for now: nothing is deleted, and the tools are off
	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointRevocation, Status: http.StatusServiceUnavailable})
	failed, failedErr := testDisconnect(ctx, lifecycle, repoId, false)
	if !errors.Is(failedErr, sidecar.ErrConnectionNotRevoked) || failed == nil || failed.Deleted || len(failed.Tokens) != 1 ||
		failed.Tokens[0].Outcome != sidecar.ConnectionRevokeFailed || failed.Tokens[0].Code != string(sidecar.ServiceCodeUnreachable) {
		t.Fatalf("a revocation that failed: %+v %v", failed, failedErr)
	}
	if connection := connect.world.Connection(repoId); connection == nil || connection.State != sidecar.ConnectionStateRemoved {
		t.Fatal("a failed disconnection did not leave the record removed")
	}
	if _, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeNoConnection {
		t.Fatalf("a removed connection's call: %v", err)
	}
	if testGrant(t, connect.google, token).Ended {
		t.Fatal("the provider's failure ended the grant")
	}

	result, err := testDisconnect(ctx, lifecycle, repoId, false)
	if err != nil {
		t.Fatalf("disconnecting: %v", err)
	}
	if !result.Deleted || len(result.Tokens) != 1 || result.Tokens[0].Outcome != sidecar.ConnectionRevokeEnded || result.Tokens[0].Platform != sidecar.DeviceSealPlatformDesktop {
		t.Fatalf("the result: %+v", result)
	}
	if grant := testGrant(t, connect.google, token); !grant.Ended || grant.EndReason != computetest.FakeOauthGrantRevoked {
		t.Fatalf("the grant: %+v", grant)
	}
	requests := testRevocationRequests(connect.google)
	if len(requests) != 2 {
		t.Fatalf("%d revocation requests", len(requests))
	}
	request := requests[1]
	if request.Method != http.MethodPost || "https://"+request.Host+request.Path != connect.google.RevocationEndpoint() || request.RawQuery != "" ||
		request.Form.Get("token") != token || request.Form.Get("token_type_hint") != "refresh_token" ||
		request.Form.Get("client_id") != made.Entry.Connection.Tokens[0].ClientId || request.Form.Has("client_secret") ||
		request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" || !strings.HasPrefix(request.Header.Get("User-Agent"), sidecar.ServiceUserAgentProduct) {
		t.Fatalf("the revocation request: %s %s%s %v %v", request.Method, request.Host, request.Path, request.Form, request.Header)
	}
	windows := connect.google.Egress().Windows()
	if window := windows[len(windows)-1]; made.Entry.Connection.Exit == nil || window.ClientId != made.Entry.Connection.Exit.ClientId {
		t.Fatalf("the revocation left through %+v, the connection's exit being %+v", window, made.Entry.Connection.Exit)
	}
	if !connect.world.Deleted(repoId) {
		t.Fatal("the repo stands")
	}
	if last := events[len(events)-1]; last.Kind != sidecar.ConnectionEventRemoved || last.Label != "personal" || last.State != sidecar.ConnectionStateRemoved {
		t.Fatalf("the event: %+v", last)
	}
	if names := lifecycle.NoteNames(); len(names) != 0 {
		t.Fatalf("a disconnected connection's notes stay: %v", names)
	}

	// a token the provider no longer knows is ended: Google's 400 invalid_token
	again := connect.connectGoogle(desktop, "personal")
	unknown := testConnectCurrentToken(t, connect.google, 1)
	if err := connect.google.EndGrant(unknown); err != nil {
		t.Fatal(err)
	}
	result, err = testDisconnect(ctx, lifecycle, again.Entry.RepoId, false)
	if err != nil || !result.Deleted || result.Tokens[0].Outcome != sidecar.ConnectionRevokeEnded {
		t.Fatalf("a token Google no longer knows: %+v %v", result, err)
	}
	// and a strict issuer's 200 (RFC 7009 section 2.2), its endpoint the discovery's
	own := connect.connectOwn(desktop)
	ownToken := testConnectCurrentToken(t, connect.strict, 0)
	if err := connect.strict.EndGrant(ownToken); err != nil {
		t.Fatal(err)
	}
	result, err = testDisconnect(ctx, lifecycle, own.Entry.RepoId, false)
	if err != nil || !result.Deleted || result.Tokens[0].Outcome != sidecar.ConnectionRevokeEnded || len(testRevocationRequests(connect.strict)) != 1 {
		t.Fatalf("a token a strict issuer no longer knows: %+v %v", result, err)
	}

	// the person goes on anyway: the repo goes, the token lapsing unused
	kept := connect.connectGoogle(desktop, "personal")
	keptToken := testConnectCurrentToken(t, connect.google, 2)
	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointRevocation,
		Refusal: &computetest.FakeOauthRefusal{Error: computetest.FakeOauthInvalidClient, Description: testConnectCanary}})
	result, err = testDisconnect(ctx, lifecycle, kept.Entry.RepoId, true)
	if err != nil || !result.Deleted || result.Tokens[0].Outcome != sidecar.ConnectionRevokeFailed || result.Tokens[0].Code != computetest.FakeOauthInvalidClient {
		t.Fatalf("going on anyway: %+v %v", result, err)
	}
	if !connect.world.Deleted(kept.Entry.RepoId) || testGrant(t, connect.google, keptToken).Ended {
		t.Fatal("going on anyway did not delete the repo, or the grant ended")
	}

	scanned := [][]byte{[]byte(failedErr.Error()), []byte(strings.Join(log.Lines(), "\n"))}
	for _, shown := range []any{plan, failed, result, events} {
		content, err := json.Marshal(shown)
		if err != nil {
			t.Fatal(err)
		}
		scanned = append(scanned, content)
	}
	scanned = append(scanned, desktop.Notes.Everything()...)
	for _, content := range scanned {
		for _, secret := range []string{token, unknown, ownToken, keptToken, testConnectCanary} {
			if bytes.Contains(content, []byte(secret)) {
				t.Fatalf("a token or a provider's description is shown: %s", content)
			}
		}
	}
}

// Only the person disconnects, replaces or leaves, confirmed on their own approval-capable device that is not read_only: an
// unconfirmed call, an MCP session's, a hook's, a read_only device's, a tagged sidecar's, an enclave's and another member's
// connection are refused before anything is read at the provider or written.
func TestDisconnectOnlyByThePerson(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	token := testConnectCurrentToken(t, connect.google, 0)
	requests := len(connect.google.Requests())
	refused := func(device *sidecar.ConnectDeviceForTest, origin sidecar.SidecarActOrigin, what string) {
		t.Helper()
		lifecycle := device.Lifecycle()
		if _, err := lifecycle.Disconnect().Disconnect(ctx, &sidecar.ConnectionDisconnectRunArgs{Origin: origin, RepoId: repoId, Anyway: true}); err == nil {
			t.Fatalf("%s disconnected", what)
		}
		if _, err := lifecycle.Replace().Begin(ctx, &sidecar.ConnectionReplaceArgs{Origin: origin, RepoId: repoId}); err == nil {
			t.Fatalf("%s replaced", what)
		}
		if _, err := lifecycle.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: origin, Anyway: true}); !errors.Is(err, sidecar.ErrConnectRefused) {
			t.Fatalf("%s left: %v", what, err)
		}
	}
	for _, origin := range []sidecar.SidecarActOrigin{0, sidecar.SidecarActMcp, sidecar.SidecarActHook, sidecar.SidecarActUnconfirmed} {
		refused(desktop, origin, fmt.Sprintf("an act of origin %d", origin))
		if err := desktop.Lifecycle().Replace().Dismiss(ctx, origin, repoId); !errors.Is(err, sidecar.ErrConnectRefused) {
			t.Fatalf("a dismissal of origin %d: %v", origin, err)
		}
	}
	refused(connect.world.Device(&sidecar.ConnectDeviceArgsForTest{ReadOnly: true}), sidecar.SidecarActConfirmed, "a read_only device")
	refused(connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Tagged: true}), sidecar.SidecarActConfirmed, "a tagged sidecar")
	refused(connect.world.Device(&sidecar.ConnectDeviceArgsForTest{NotApprovalCapable: true}), sidecar.SidecarActConfirmed, "an enclave")
	theirs := connect.world.OtherRepo()
	if _, err := desktop.Lifecycle().Disconnect().Disconnect(ctx, &sidecar.ConnectionDisconnectRunArgs{Origin: sidecar.SidecarActConfirmed, RepoId: theirs, Anyway: true}); !errors.Is(err, sidecar.ErrConnectionRefused) {
		t.Fatalf("another member's repo: %v", err)
	}
	if connect.world.Deleted(repoId) || connect.world.Deleted(theirs) || testGrant(t, connect.google, token).Ended || len(connect.google.Requests()) != requests {
		t.Fatal("a refused act reached the provider or a repo")
	}
	if connection := connect.world.Connection(repoId); connection.State != sidecar.ConnectionStateActive {
		t.Fatalf("a refused act left the record %s", connection.State)
	}
}

// An Android phone's AuthorizationClient with its revokeAccess(), as the fake's.
type testRevokingAuthorizer struct {
	testConnectAuthorizer

	stateLock sync.Mutex
	requests  []*sidecar.ConnectRevokeAccessRequest
	err       error
}

// See sidecar.ConnectAccessRevoker.
func (self *testRevokingAuthorizer) RevokeAccess(ctx context.Context, request *sidecar.ConnectRevokeAccessRequest) error {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		copied := *request
		self.requests = append(self.requests, &copied)
		return self.err
	}()
	if err != nil {
		return err
	}
	if self.user == "" {
		return sidecar.ErrConnectAccountMissing
	}
	if err := self.connect.google.RevokeAndroidAccess(self.user); err != nil && !errors.Is(err, computetest.ErrFakeOauthUnknown) {
		return err
	}
	return nil
}

// Every revokeAccess() asked.
func (self *testRevokingAuthorizer) taken() []*sidecar.ConnectRevokeAccessRequest {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests)
}

// An Android phone disconnects a desktop's Google connection: it ends the desktop's token by RFC 7009, every device of the
// member holding it (QD-1659), once its keeper's ask is answered, and before that ends nothing of it and keeps the repo;
// AuthorizationClient's revokeAccess() for the record's account and the features' scopes ends the phone's grant, the next
// use showing Google's consent again. The desktop, reading the repo's deletion, does nothing more (QD-1629) and keeps
// nothing. A host with no revokeAccess() leaves the connection as it was, its tools off.
func TestDisconnectAndroidRevokeAccess(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	authorizer := &testRevokingAuthorizer{testConnectAuthorizer: testConnectAuthorizer{connect: connect, user: testConnectUser}}
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid, Authorizer: authorizer})
	// the phone joins as the desktop connects, so it holds a copy once it asked
	connect.world.Unseen(phone)
	ctx := testConnectContext(t)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	token := testConnectCurrentToken(t, connect.google, 0)
	if _, err := phone.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId}); err != nil {
		t.Fatal(err)
	}
	desktopLifecycle, phoneLifecycle := desktop.Lifecycle(), phone.Lifecycle()
	outcomes := func(result *sidecar.ConnectionDisconnected) []string {
		texts := []string{}
		for _, revocation := range result.Tokens {
			texts = append(texts, string(revocation.Platform)+" "+string(revocation.Outcome)+" "+revocation.Code)
		}
		return texts
	}

	plan, err := phoneLifecycle.Disconnect().Plan(ctx, repoId)
	if err != nil {
		t.Fatal(err)
	}
	hows := []string{}
	for _, planned := range plan.Tokens {
		hows = append(hows, string(planned.Platform)+" "+string(planned.How))
	}
	if !slices.Equal(hows, []string{"desktop here", "android revoke_access"}) {
		t.Fatalf("the phone's plan: %v", hows)
	}
	// before the phone holds the desktop token's entry: that token is not ended, and the repo stays
	failed, err := testDisconnect(ctx, phoneLifecycle, repoId, false)
	if !errors.Is(err, sidecar.ErrConnectionNotRevoked) || failed.Deleted || connect.world.Deleted(repoId) ||
		!slices.Equal(outcomes(failed), []string{"desktop failed " + string(sidecar.ServiceCodeConnectOnDevice), "android ended "}) {
		t.Fatalf("with no entry of the desktop's token: %v %v", outcomes(failed), err)
	}
	if testGrant(t, connect.google, token).Ended || len(testRevocationRequests(connect.google)) != 0 {
		t.Fatal("a token the phone could not open was ended")
	}
	// the phone asks for its entry, and the desktop's keeper seals it one
	phoneLifecycle.SyncAll(ctx)
	desktopLifecycle.SyncAll(ctx)
	authorizer.err = errors.New("play services did not answer")
	if failed, err := testDisconnect(ctx, phoneLifecycle, repoId, false); !errors.Is(err, sidecar.ErrConnectionNotRevoked) || failed.Deleted || connect.world.Deleted(repoId) {
		t.Fatalf("a revokeAccess() that failed: %+v %v", failed, err)
	}
	authorizer.err = nil
	result, err := testDisconnect(ctx, phoneLifecycle, repoId, false)
	if err != nil {
		t.Fatalf("the phone's disconnection: %v", err)
	}
	if !result.Deleted || !slices.Equal(outcomes(result), []string{"desktop ended ", "android ended "}) {
		t.Fatalf("the phone's result: %v", outcomes(result))
	}
	requests := authorizer.taken()
	last := requests[len(requests)-1]
	if last.Service != "google" || last.Account != testConnectUser+"@oauth.example" || last.ClientId == "" ||
		!slices.Contains(last.Scopes, testConnectGoogleCalendarScopes[0]) || !slices.Contains(last.Scopes, testConnectGoogleCalendarScopes[1]) {
		t.Fatalf("revokeAccess() was asked %+v", last)
	}
	answer, err := connect.google.AuthorizeAndroid(&computetest.FakeGoogleAndroidRequest{User: testConnectUser, Scopes: testConnectGoogleCalendarScopes})
	if err != nil || !answer.ConsentShown {
		t.Fatalf("the phone's grant stands: %+v %v", answer, err)
	}
	if grant := testGrant(t, connect.google, token); !grant.Ended || grant.EndReason != computetest.FakeOauthGrantRevoked {
		t.Fatalf("the desktop's token after the phone's disconnection: %+v", grant)
	}
	revocations := len(testRevocationRequests(connect.google))

	// the desktop reads the deletion in the signed log, and does nothing more
	desktopLifecycle.Step(ctx)
	if len(testRevocationRequests(connect.google)) != revocations {
		t.Fatal("the desktop sent a revocation on reading another device's disconnection")
	}
	if names := desktopLifecycle.NoteNames(); len(names) != 0 {
		t.Fatalf("the desktop keeps %v", names)
	}

	// a host with no revokeAccess() ends nothing and says so
	plain := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid,
		Authorizer: &testConnectAuthorizer{connect: connect, user: testConnectUser}})
	made, err := plain.Connector.ConnectAndroid(ctx, &sidecar.ConnectAndroidArgs{Origin: sidecar.SidecarActConfirmed, Service: "google", Features: []string{"calendar"}, Label: "phone"})
	if err != nil {
		t.Fatal(err)
	}
	failed, err = testDisconnect(ctx, plain.Lifecycle(), made.Entry.RepoId, false)
	if !errors.Is(err, sidecar.ErrConnectionNotRevoked) || failed.Tokens[0].Code != string(sidecar.ServiceCodeConnectOnDevice) || connect.world.Deleted(made.Entry.RepoId) {
		t.Fatalf("a host with no revokeAccess(): %+v %v", failed, err)
	}
}

// Microsoft ends no single token: disconnecting names the page where the person removes the app and sends the provider
// nothing, the repo deleted and the token valid there until then.
func TestDisconnectMicrosoftNamesPage(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	lifecycle := desktop.Lifecycle()
	ctx := testConnectContext(t)
	made, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	repoId := made.Entry.RepoId
	token := testConnectCurrentToken(t, connect.microsoft, 0)
	plan, err := lifecycle.Disconnect().Plan(ctx, repoId)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Tokens) != 1 || plan.Tokens[0].How != sidecar.ConnectionEndPage || len(plan.Pages) != 1 || plan.Pages[0].Url != "https://myapps.microsoft.example" {
		t.Fatalf("the plan: %+v", plan)
	}
	requests, windows := len(connect.microsoft.Requests()), len(connect.google.Egress().Windows())
	result, err := testDisconnect(ctx, lifecycle, repoId, false)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Deleted || len(result.Tokens) != 1 || result.Tokens[0].Outcome != sidecar.ConnectionRevokePage || len(result.Pages) != 1 ||
		result.Pages[0].Accounts != sidecar.ServiceAccountWork || result.Pages[0].Url != "https://myapps.microsoft.example" {
		t.Fatalf("the result: %+v", result)
	}
	if len(connect.microsoft.Requests()) != requests || len(connect.google.Egress().Windows()) != windows {
		t.Fatal("something was sent to Microsoft")
	}
	if testGrant(t, connect.microsoft, token).Ended || !connect.world.Deleted(repoId) {
		t.Fatal("the grant ended, or the repo stands")
	}
}

// A link of the member's naming connection, by the test world's store.
func testNamingLink(t *testing.T, ctx context.Context, lifecycle *sidecar.ConnectionLifecycleForTest, label string, connection sidecar.Id) sidecar.Id {
	t.Helper()
	entry, err := lifecycle.Links.Save(ctx, &sidecar.CalendarLinkSaveArgs{
		Confirmed: true, Label: label, Form: sidecar.CalendarLinkFormGoogle, Connection: &connection,
		Calendar: &sidecar.CalendarLinkCalendar{Id: label + "@calendar.example", Name: "Calendar " + label, Account: testConnectUser + "@oauth.example"},
		Writable: true, TimeZone: "Europe/Amsterdam",
	})
	if err != nil {
		t.Fatal(err)
	}
	return entry.RepoId
}

// Disconnecting deletes the connection's repo and the calendar links that name it, which the confirmation lists first: a
// link the person was not shown refuses the act before anything is done, and another connection's links and the person's
// own app-password link stay.
func TestDisconnectDeletesRepoAndListedLinks(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	lifecycle := desktop.Lifecycle()
	ctx := testConnectContext(t)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	token := testConnectCurrentToken(t, connect.google, 0)
	other, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}, Label: "work"},
		connect.google, &computetest.FakeOauthConsent{User: testConnectOtherUser})
	if err != nil {
		t.Fatal(err)
	}
	first := testNamingLink(t, ctx, lifecycle, "first", repoId)
	others := testNamingLink(t, ctx, lifecycle, "others", other.Entry.RepoId)
	caldav, err := lifecycle.Links.Save(ctx, &sidecar.CalendarLinkSaveArgs{
		Confirmed: true, Label: "own", Form: sidecar.CalendarLinkFormCaldav, Url: "https://caldav.calendar.example/dav/person/", Username: "person@mail.example",
		Secret: []byte("app-password-of-the-person"), Calendar: &sidecar.CalendarLinkCalendar{Name: "Own"}, Account: "https://caldav.calendar.example/dav/principals/person/", Writable: true, TimeZone: "Europe/Amsterdam",
	})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := lifecycle.Disconnect().Plan(ctx, repoId)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Links) != 1 || plan.Links[0].RepoId != first || plan.Links[0].Label != "first" {
		t.Fatalf("the plan's links: %+v", plan.Links)
	}

	// a link made since is one the person was not shown
	second := testNamingLink(t, ctx, lifecycle, "second", repoId)
	requests := len(connect.google.Requests())
	_, err = lifecycle.Disconnect().Disconnect(ctx, &sidecar.ConnectionDisconnectRunArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId, LinkRepoIds: []sidecar.Id{first}})
	if !errors.Is(err, sidecar.ErrConnectionDisconnectChanged) {
		t.Fatalf("a link that was not shown: %v", err)
	}
	if connection := connect.world.Connection(repoId); connection.State != sidecar.ConnectionStateActive || len(connect.google.Requests()) != requests || testGrant(t, connect.google, token).Ended {
		t.Fatal("a refused confirmation did something")
	}

	result, err := testDisconnect(ctx, lifecycle, repoId, false)
	if err != nil {
		t.Fatal(err)
	}
	removed := []string{}
	for _, link := range result.Links {
		removed = append(removed, link.Label)
	}
	slices.Sort(removed)
	if !result.Deleted || !slices.Equal(removed, []string{"first", "second"}) {
		t.Fatalf("the result: %+v, links %v", result, removed)
	}
	for _, repoId := range []sidecar.Id{repoId, first, second} {
		if !connect.world.Deleted(repoId) {
			t.Fatalf("%s stands", repoId)
		}
	}
	for _, repoId := range []sidecar.Id{other.Entry.RepoId, others, caldav.RepoId} {
		if connect.world.Deleted(repoId) {
			t.Fatalf("%s was deleted", repoId)
		}
	}
	if _, err := lifecycle.Disconnect().Plan(ctx, repoId); !errors.Is(err, sidecar.ErrConnectionRefused) {
		t.Fatalf("a disconnected connection's plan: %v", err)
	}
}

// The labels offered to be replaced, sorted, each with its reason.
func testOffers(t *testing.T, ctx context.Context, lifecycle *sidecar.ConnectionLifecycleForTest) []string {
	t.Helper()
	offers, err := lifecycle.Replace().Offers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{}
	for _, offer := range offers {
		texts = append(texts, offer.Label+" "+string(offer.Reason))
	}
	return texts
}

// After any revocation of a device that could read a connection, the member's other devices list it and offer to replace
// it, for a compromise or not: once, across restarts, with its event and the calendar links' listing; the connection made
// after is not offered, nor is any to a device that is not approval-capable, nor for a read_only device that held no entry.
// An enclave incarnation's stop or loss offers nothing, its compromise does, every connection that stood, an iPhone's among
// them, an enclave holding every token (QD-1659); and one found compromised after its stop is offered then.
func TestRevocationOffersReplace(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	google := connect.connectGoogle(desktop, "google").Entry.RepoId
	microsoft, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	lost := connect.world.Device(nil)
	connect.share(google, desktop, lost)
	lifecycle := desktop.Lifecycle()
	incapable := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{NotApprovalCapable: true}).Lifecycle()
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 0 || len(lifecycle.Events()) != 0 {
		t.Fatalf("offered before any revocation: %v %v", offers, lifecycle.Events())
	}

	// an ordinary revocation: the record names the lost device for Google, and Microsoft's one token stood
	connect.world.Revoke(lost, &sidecar.ConnectRevokeArgsForTest{KeepEntries: true})
	if !lifecycle.TakeWake() {
		t.Fatal("a revocation's entry woke nothing")
	}
	lifecycle.Step(ctx)
	want := []string{"google held", "microsoft stood"}
	if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, want) {
		t.Fatalf("offers: %v", offers)
	}
	events := lifecycle.Events()
	slices.Sort(events)
	wantEvents := []string{"connection_replace " + google.String(), "connection_replace " + microsoft.Entry.RepoId.String()}
	slices.Sort(wantEvents)
	if !slices.Equal(events, wantEvents) {
		t.Fatalf("events: %v", events)
	}
	listings := lifecycle.CalendarRevoked()
	if len(listings) != 1 || listings[0].RevokedSidecarId == nil || *listings[0].RevokedSidecarId != lost.Id || listings[0].RevokedAt.IsZero() || listings[0].EnclaveIncarnationEnded {
		t.Fatalf("the calendar links' listing: %+v", listings)
	}
	incapable.Step(ctx)
	if offers := testOffers(t, ctx, incapable); len(offers) != 0 {
		t.Fatalf("a device that is not approval-capable is offered %v", offers)
	}
	// an entry delivered again, and a restart, offer nothing twice
	lifecycle.Step(ctx)
	lifecycle.Restart()
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, want) || len(lifecycle.Events()) != 2 {
		t.Fatalf("after a restart: %v %v", offers, lifecycle.Events())
	}
	// the person's answer that it need not be
	if err := lifecycle.Replace().Dismiss(ctx, sidecar.SidecarActConfirmed, microsoft.Entry.RepoId); err != nil {
		t.Fatal(err)
	}
	lifecycle.Restart()
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, want[:1]) {
		t.Fatalf("after a dismissal: %v", offers)
	}
	// a token written anew since, by a sign-in that ended no old one, leaves the offer, which says so
	if _, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, Purpose: sidecar.ConnectPurposeReconnect, RepoId: google},
		connect.google, &computetest.FakeOauthConsent{User: testConnectUser}); err != nil {
		t.Fatal(err)
	}
	renewed, err := lifecycle.Replace().Offers(ctx)
	if err != nil || len(renewed) != 1 || !renewed[0].Renewed || renewed[0].Compromise || testGrant(t, connect.google, testConnectCurrentToken(t, connect.google, 0)).Ended {
		t.Fatalf("connected again: %+v %v", renewed, err)
	}
	if err := lifecycle.Replace().Dismiss(ctx, sidecar.SidecarActConfirmed, google); err != nil {
		t.Fatal(err)
	}

	// a read_only device that held no entry
	readOnly := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{ReadOnly: true})
	connect.world.Revoke(readOnly, &sidecar.ConnectRevokeArgsForTest{ReadOnly: true})
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 0 {
		t.Fatalf("a read_only device's revocation offered %v", offers)
	}

	// an enclave's stop, then the same incarnation found compromised, which held every token, an iPhone's among them
	connect.connectGoogleOnIphone(connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos}), "phone")
	enclave := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{NotApprovalCapable: true})
	connect.share(google, desktop, enclave)
	eventCount := len(lifecycle.Events())
	connect.world.Revoke(enclave, &sidecar.ConnectRevokeArgsForTest{Enclave: true, KeepEntries: true})
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 0 || len(lifecycle.Events()) != eventCount {
		t.Fatalf("an enclave's stop asked to replace %v", offers)
	}
	listings = lifecycle.CalendarRevoked()
	if last := listings[len(listings)-1]; *last.RevokedSidecarId != enclave.Id || !last.EnclaveIncarnationEnded {
		t.Fatalf("an enclave's stop listed the calendar links as %+v", last)
	}
	connect.world.Revoke(enclave, &sidecar.ConnectRevokeArgsForTest{Enclave: true, Compromise: true})
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, []string{"google stood", "microsoft stood", "phone stood"}) {
		t.Fatalf("a compromised enclave offered %v", offers)
	}
	offers, err := lifecycle.Replace().Offers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, offer := range offers {
		if !offer.Compromise || offer.SidecarId != enclave.Id {
			t.Fatalf("a compromised enclave's offer: %+v", offer)
		}
	}
	if offers[1].Pages == nil || offers[1].Pages[0].Url != "https://myapps.microsoft.example" {
		t.Fatalf("Microsoft's offer names %+v", offers[1].Pages)
	}

	// a connection made past the clock margin after a revocation is not the revoked device's
	another := connect.world.Device(nil)
	connect.world.Revoke(another, nil)
	connect.world.Advance(sidecar.DefaultOauthSettings().ReplaceClockMargin + time.Hour)
	if _, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}, Label: "after"},
		connect.google, &computetest.FakeOauthConsent{User: testConnectOtherUser}); err != nil {
		t.Fatal(err)
	}
	lifecycle.Step(ctx)
	for _, offer := range testOffers(t, ctx, lifecycle) {
		if strings.HasPrefix(offer, "after ") {
			t.Fatalf("a connection made after a revocation is offered: %s", offer)
		}
	}
	// an offer past its time goes, and a connection disconnected takes its offers with it
	if _, err := testDisconnect(ctx, lifecycle, google, false); err != nil {
		t.Fatal(err)
	}
	for _, offer := range testOffers(t, ctx, lifecycle) {
		if strings.HasPrefix(offer, "google ") {
			t.Fatalf("a disconnected connection is offered: %s", offer)
		}
	}
	connect.world.Advance(sidecar.DefaultOauthSettings().ReplaceOfferKeepTimeout)
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 0 {
		t.Fatalf("past their time: %v", offers)
	}
}

// Under a strict rotation the next refresh spends the token the lost device held, which ends its offer; a refresh cannot
// under any other.
func TestRevocationOfferEndsAtAStrictRefresh(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	lifecycle := desktop.Lifecycle()
	ctx := testConnectContext(t)
	own := connect.connectOwn(desktop).Entry.RepoId
	google := connect.connectGoogle(desktop, "google").Entry.RepoId
	connect.world.Revoke(connect.world.Device(nil), nil)
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, []string{"google stood", "own stood"}) {
		t.Fatalf("offers: %v", offers)
	}
	for _, repoId := range []sidecar.Id{own, google} {
		access, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
		if err != nil {
			t.Fatal(err)
		}
		access.Clear()
	}
	if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, []string{"google stood"}) {
		t.Fatalf("after a refresh of each: %v", offers)
	}
}

// A connection whose service the policy lists no more still goes: its plan says no device knows where its token ends, and
// the person goes on anyway.
func TestDisconnectServiceNoLongerListed(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	lifecycle := desktop.Lifecycle()
	ctx := testConnectContext(t)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	connect.definitions.set(t, connect.microsoftDefinition())
	plan, err := lifecycle.Disconnect().Plan(ctx, repoId)
	if err != nil || len(plan.Tokens) != 1 || plan.Tokens[0].How != sidecar.ConnectionEndNowhere || len(plan.Pages) != 0 {
		t.Fatalf("the plan: %+v %v", plan, err)
	}
	requests := len(connect.google.Requests())
	failed, err := testDisconnect(ctx, lifecycle, repoId, false)
	if !errors.Is(err, sidecar.ErrConnectionNotRevoked) || failed.Deleted || failed.Tokens[0].Code != string(sidecar.ServiceCodeRefused) {
		t.Fatalf("a service no longer listed: %+v %v", failed, err)
	}
	result, err := testDisconnect(ctx, lifecycle, repoId, true)
	if err != nil || !result.Deleted || !connect.world.Deleted(repoId) || len(connect.google.Requests()) != requests {
		t.Fatalf("going on anyway: %+v %v", result, err)
	}
}

// A device admitted after a revocation is asked nothing for it, and a listing whose offer could not be kept raises nothing
// and goes again at the next wake, which offers once.
func TestRevocationOffersOnlyFromThisDevicesAdmission(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	connect.connectGoogle(desktop, "personal")
	lost := connect.world.Device(nil)
	connect.world.Revoke(lost, nil)
	late := connect.world.Device(nil).Lifecycle()
	late.Step(ctx)
	if offers := testOffers(t, ctx, late); len(offers) != 0 {
		t.Fatalf("a device admitted since is offered %v", offers)
	}

	lifecycle := desktop.Lifecycle()
	desktop.Notes.FailNoteWrites(1) // the offer's
	lifecycle.Step(ctx)
	desktop.Notes.FailNoteWrites(0)
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 0 || len(lifecycle.Events()) != 0 || len(lifecycle.CalendarRevoked()) != 0 {
		t.Fatalf("an offer that was not kept: %v %v", offers, lifecycle.Events())
	}
	// the next wake, which the loop would take at the Sidecar's next state event
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, []string{"personal stood"}) || len(lifecycle.Events()) != 1 {
		t.Fatalf("offers: %v %v", offers, lifecycle.Events())
	}
	lifecycle.Step(ctx)
	if len(lifecycle.Events()) != 1 || len(lifecycle.CalendarRevoked()) != 1 {
		t.Fatalf("listed twice: %v", lifecycle.Events())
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
	if len(replacing.Revoked) != 1 || replacing.Revoked[0].Outcome != sidecar.ConnectionRevokeEnded || len(replacing.Pages) != 0 {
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
	if err != nil || len(replacing.Revoked) != 0 || len(replacing.Pages) != 1 || replacing.Pages[0].Url != "https://myapps.microsoft.example" ||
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
