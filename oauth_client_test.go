//go:build !ios_extension && !sidecar_http

// Tokens in use (DESIGN-COMPUTE §25.7's Refresh, Per platform, Idle and Suspended rows; CONN-M13-06) on
// computetest.FakeOauthIssuer's Google-like and Microsoft-like issuers: a refresh's answers mark a connection
// rejected or suspended, access tokens live only in memory, an idle connection is never refreshed, a per-platform
// token serves only its platform, and a device with no token asks the person or answers connect_on_device.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// How many refresh tokens issuer took at its token endpoint.
func testConnectRefreshCount(issuer *computetest.FakeOauthIssuer) int {
	count := 0
	for _, presentation := range issuer.Presentations() {
		if presentation.Endpoint == computetest.FakeOauthEndpointToken && presentation.Kind == computetest.FakeOauthRefreshToken {
			count += 1
		}
	}
	return count
}

// The normal token entry points report the outcome of a refresh once, using fixed codes even when the provider sends
// an error description. Held access and a connection refused before another refresh leave the log alone.
func TestConnectionRefreshSupportOutcomes(t *testing.T) {
	connect := newTestConnect(t, nil)
	log, err := sidecar.OpenSupportLog(&sidecar.SupportLogArgs{
		Directory: t.TempDir(), Settings: sidecar.DefaultSupportSettings(), Clock: connect.world.Clock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(log.Close)
	desktop := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{SupportLog: log})
	ctx := testConnectContext(t)
	personal := &sidecar.ConnectionTokenArgs{RepoId: connect.connectGoogle(desktop, "personal").Entry.RepoId}
	const privateDescription = "provider-refresh-description-canary"
	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointToken,
		GrantType: "refresh_token", Status: http.StatusServiceUnavailable,
		Refusal: &computetest.FakeOauthRefusal{Error: "server_error", Description: privateDescription}})
	if _, err := desktop.Client.Token(ctx, personal); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable {
		t.Fatalf("a failed refresh answered %s", sidecar.ServiceErrorCodeOf(err))
	}
	fresh, err := desktop.Client.Token(ctx, personal)
	if err != nil || fresh == nil || !fresh.Fresh {
		t.Fatalf("the next refresh did not return fresh access: %s", sidecar.ServiceErrorCodeOf(err))
	}
	defer fresh.Clear()
	refreshes := testConnectRefreshCount(connect.google)
	held, err := desktop.Client.Token(ctx, personal)
	if err != nil || held == nil || held.Fresh || testConnectRefreshCount(connect.google) != refreshes {
		t.Fatalf("a held token did not bypass refresh: %s", sidecar.ServiceErrorCodeOf(err))
	}
	defer held.Clear()
	refreshToken := testConnectCurrentToken(t, connect.google, 0)
	if err := connect.google.EndGrant(refreshToken); err != nil {
		t.Fatal("the fake issuer did not end the grant")
	}
	if _, err := desktop.Client.Unauthorized(ctx, held); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("a refresh of the ended grant answered %s", sidecar.ServiceErrorCodeOf(err))
	}
	refreshes = testConnectRefreshCount(connect.google)
	if _, err := desktop.Client.Token(ctx, personal); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected ||
		testConnectRefreshCount(connect.google) != refreshes {
		t.Fatal("the rejected connection was refreshed again")
	}

	work := &sidecar.ConnectionTokenArgs{RepoId: connect.connectGoogle(desktop, "work").Entry.RepoId}
	client, ok := connect.google.Client(computetest.FakeOauthPlatformDesktop)
	if !ok {
		t.Fatal("the fake issuer has no desktop client")
	}
	if err := connect.google.RefuseClient(client.Id, computetest.FakeOauthInvalidClient); err != nil {
		t.Fatal("the fake issuer did not refuse the client")
	}
	if _, err := desktop.Client.Token(ctx, work); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeServiceSuspended {
		t.Fatalf("a refresh by the refused client answered %s", sidecar.ServiceErrorCodeOf(err))
	}
	refreshes = testConnectRefreshCount(connect.google)
	if _, err := desktop.Client.Token(ctx, work); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeServiceSuspended ||
		testConnectRefreshCount(connect.google) != refreshes {
		t.Fatal("the suspended connection was refreshed again")
	}

	bundle, err := log.Bundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, event := range bundle.Document.Events {
		if event.Component != "connections" {
			continue
		}
		codes = append(codes, event.Code)
		if len(event.Fields) != 0 {
			t.Errorf("%s carried fields", event.Code)
		}
	}
	want := []string{"refresh_failed", "refreshed", "refresh_rejected", "refresh_suspended"}
	if !slices.Equal(codes, want) {
		t.Errorf("connection support events %v, want %v", codes, want)
	}
	document, err := json.Marshal(bundle.Document)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range [][]byte{[]byte(privateDescription), []byte(refreshToken), fresh.AccessToken(),
		[]byte(client.Id), []byte(connect.google.Issuer()), []byte(personal.RepoId.String())} {
		if len(private) != 0 && bytes.Contains(document, private) {
			t.Error("a refresh's private material reached the support bundle")
		}
	}
}

// A connection whose grant the provider ended answers invalid_grant at its next refresh: the connection is marked
// rejected for it, its event emitted, and later calls answer connection_rejected with nothing presented.
func TestRefreshInvalidGrantRejects(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	events := make(chan *sidecar.ConnectionEvent, 4)
	remove := desktop.Connector.AddConnectionListener(func(event *sidecar.ConnectionEvent) { events <- event })
	defer remove()
	if err := connect.google.EndGrant(testConnectCurrentToken(t, connect.google, 0)); err != nil {
		t.Fatal(err)
	}
	ctx := testConnectContext(t)
	if _, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("an ended grant's refresh: %v", err)
	}
	connection := connect.world.Connection(repoId)
	if connection.State != sidecar.ConnectionStateRejected || connection.Reason != sidecar.ConnectionReasonInvalidGrant {
		t.Fatalf("the record: %s %s", connection.State, connection.Reason)
	}
	select {
	case event := <-events:
		if event.Kind != sidecar.ConnectionEventRejected || event.Reason != sidecar.ConnectionReasonInvalidGrant {
			t.Fatalf("the event: %+v", event)
		}
	default:
		t.Fatal("no event for the rejection")
	}
	refreshes := testConnectRefreshCount(connect.google)
	if _, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("a rejected connection's call: %v", err)
	}
	if testConnectRefreshCount(connect.google) != refreshes {
		t.Fatal("a rejected connection was refreshed")
	}
}

// A 401 for a token minted fresh for the call rejects the connection; a 401 for a held one drops it and refreshes once,
// the call's next token a fresh one.
func TestRefresh401WithFreshTokenRejects(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	google := connect.connectGoogle(desktop, "personal").Entry.RepoId
	fresh, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: google})
	if err != nil {
		t.Fatal(err)
	}
	if !fresh.Fresh {
		t.Fatal("a first token is not fresh")
	}
	if _, err := desktop.Client.Unauthorized(ctx, fresh); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("a fresh token's 401: %v", err)
	}
	if connection := connect.world.Connection(google); connection.State != sidecar.ConnectionStateRejected || connection.Reason != sidecar.ConnectionReasonUnauthorized {
		t.Fatalf("the record: %s %s", connection.State, connection.Reason)
	}

	microsoft, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	repoId := microsoft.Entry.RepoId
	first, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatal(err)
	}
	held, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatal(err)
	}
	if held.Fresh || !bytes.Equal(held.AccessToken(), first.AccessToken()) {
		t.Fatal("a second call did not take the held token")
	}
	again, err := desktop.Client.Unauthorized(ctx, held)
	if err != nil {
		t.Fatalf("a held token's 401: %v", err)
	}
	if !again.Fresh || bytes.Equal(again.AccessToken(), held.AccessToken()) {
		t.Fatal("a held token's 401 did not refresh")
	}
	if connection := connect.world.Connection(repoId); connection.State != sidecar.ConnectionStateActive {
		t.Fatalf("the record after a held token's 401: %s", connection.State)
	}
}

// Ten calls are refused one token at once: it is refreshed once, every call goes on with that token, and the connection
// stays active (DESIGN-THIRD-PASS §53.4, MANY-8).
func TestRefreshOnceForManyRefused(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	args := &sidecar.ConnectionTokenArgs{RepoId: connect.connectGoogle(desktop, "personal").Entry.RepoId}
	// minted for a call that is done with it, and held for the ten
	if _, err := desktop.Client.Token(ctx, args); err != nil {
		t.Fatal(err)
	}
	refused := []*sidecar.ConnectionAccess{}
	for range 10 {
		access, err := desktop.Client.Token(ctx, args)
		if err != nil {
			t.Fatal(err)
		}
		refused = append(refused, access)
	}
	for _, access := range refused {
		if access.Fresh || !bytes.Equal(access.AccessToken(), refused[0].AccessToken()) {
			t.Fatal("the ten calls do not share the held token")
		}
	}
	refreshes := testConnectRefreshCount(connect.google)
	type unauthorizedCall struct {
		access *sidecar.ConnectionAccess
		err    error
	}
	answers := make(chan *unauthorizedCall, len(refused))
	for _, access := range refused {
		go func() {
			again, err := desktop.Client.Unauthorized(ctx, access)
			answers <- &unauthorizedCall{access: again, err: err}
		}()
	}
	var token []byte
	fresh := 0
	for range refused {
		answer := <-answers
		if answer.err != nil {
			t.Errorf("a refused call: %v", answer.err)
			continue
		}
		if token == nil {
			token = answer.access.AccessToken()
		}
		if !bytes.Equal(answer.access.AccessToken(), token) || bytes.Equal(token, refused[0].AccessToken()) {
			t.Error("a refused call did not get the one new token")
		}
		if answer.access.Fresh {
			fresh += 1
		}
	}
	if count := testConnectRefreshCount(connect.google) - refreshes; count != 1 || fresh != 1 {
		t.Errorf("%d refreshes, the token fresh for %d calls, wanted one of each", count, fresh)
	}
	if connection := connect.world.Connection(args.RepoId); connection.State != sidecar.ConnectionStateActive {
		t.Errorf("the record: %s %s", connection.State, connection.Reason)
	}
}

// A 401 for a token another call has already replaced says nothing of the grant, fresh or not: the call takes the token
// held now, or a new one where the held one is gone too, and only the newest token's own 401 rejects the connection.
func TestRefresh401AfterNewerToken(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	args := &sidecar.ConnectionTokenArgs{RepoId: connect.connectGoogle(desktop, "personal").Entry.RepoId}
	token := func() *sidecar.ConnectionAccess {
		t.Helper()
		access, err := desktop.Client.Token(ctx, args)
		if err != nil {
			t.Fatal(err)
		}
		return access
	}
	refresh := func(refused *sidecar.ConnectionAccess) *sidecar.ConnectionAccess {
		t.Helper()
		access, err := desktop.Client.Unauthorized(ctx, refused)
		if err != nil {
			t.Fatalf("a replaced token's 401: %v", err)
		}
		if connection := connect.world.Connection(args.RepoId); connection.State != sidecar.ConnectionStateActive {
			t.Fatalf("the record after a replaced token's 401: %s %s", connection.State, connection.Reason)
		}
		return access
	}
	// the first call's token was minted for it; the second, holding a copy, is refused it first and refreshes
	first, second := token(), token()
	replaced := refresh(second)
	if !first.Fresh || second.Fresh || !replaced.Fresh {
		t.Fatalf("fresh %v, held %v, refreshed %v", first.Fresh, second.Fresh, replaced.Fresh)
	}
	refreshes := testConnectRefreshCount(connect.google)
	if again := refresh(first); again.Fresh || !bytes.Equal(again.AccessToken(), replaced.AccessToken()) || testConnectRefreshCount(connect.google) != refreshes {
		t.Error("the first call did not take the token held")
	}
	// the same for the token the refresh minted: a third call replaces it before the second is refused it
	held := token()
	newest := refresh(held)
	if again := refresh(replaced); !bytes.Equal(again.AccessToken(), newest.AccessToken()) {
		t.Error("the second call did not take the token held")
	}
	// the held token is refused too, and its refresh does not arrive: nothing is held
	held = token()
	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointToken,
		GrantType: "refresh_token", Status: http.StatusServiceUnavailable})
	if _, err := desktop.Client.Unauthorized(ctx, held); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeUnreachable {
		t.Fatalf("a refresh that did not arrive: %v", err)
	}
	last := refresh(replaced)
	if !last.Fresh || bytes.Equal(last.AccessToken(), newest.AccessToken()) {
		t.Error("the call did not get a new token")
	}
	// the newest token, minted for this very call, is refused: the grant is broken
	if _, err := desktop.Client.Unauthorized(ctx, last); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("the newest token's 401: %v", err)
	}
	if connection := connect.world.Connection(args.RepoId); connection.State != sidecar.ConnectionStateRejected || connection.Reason != sidecar.ConnectionReasonUnauthorized {
		t.Errorf("the record: %s %s", connection.State, connection.Reason)
	}
}

// What a provider says of a token the connection holds no more is no word on the connection the person made since: a fresh
// token's 401 refreshes from the new token, and an invalid_grant whose rejection the person's new sign-in overtook
// leaves it active.
func TestLateRefusalLeavesANewConnectionAlone(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	laptop := connect.world.Device(nil)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	connect.share(repoId, desktop, laptop)
	ctx := testConnectContext(t)
	reconnect := func() {
		t.Helper()
		if _, err := connect.connectDesktop(laptop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, Purpose: sidecar.ConnectPurposeReconnect, RepoId: repoId},
			connect.google, &computetest.FakeOauthConsent{User: testConnectUser}); err != nil {
			t.Fatalf("connecting again: %v", err)
		}
	}
	active := func(name string) {
		t.Helper()
		if connection := connect.world.Connection(repoId); connection.State != sidecar.ConnectionStateActive {
			t.Fatalf("%s: the new connection is %s %s", name, connection.State, connection.Reason)
		}
	}

	fresh, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil || !fresh.Fresh {
		t.Fatalf("a first token: %v", err)
	}
	reconnect()
	again, err := desktop.Client.Unauthorized(ctx, fresh)
	if err != nil || !again.Fresh {
		t.Fatalf("a late 401: %v", err)
	}
	active("a late 401")
	if _, err := desktop.Client.Unauthorized(ctx, again); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectionRejected {
		t.Fatalf("the new token's own 401: %v", err)
	}
	reconnect()

	// the grant ends, the desktop's refresh is refused, and the person connects again before its word is written
	desktop.Restart()
	for i := range connect.google.Grants() {
		if err := connect.google.EndGrant(testConnectCurrentToken(t, connect.google, i)); err != nil {
			t.Fatal(err)
		}
	}
	held, release := make(chan struct{}), make(chan struct{})
	once := sync.Once{}
	connect.world.HoldWrites(func(writeRepoId sidecar.Id, writer sidecar.Id) {
		if writeRepoId == repoId && writer == desktop.Id {
			once.Do(func() {
				close(held)
				<-release
			})
		}
	})
	defer connect.world.HoldWrites(nil)
	call := testConnectTokenAsync(ctx, desktop, repoId)
	select {
	case <-held:
	case <-ctx.Done():
		t.Fatal("the refused refresh wrote nothing")
	}
	reconnect()
	close(release)
	access, err := call.wait(t)
	if err != nil {
		t.Fatalf("a late invalid_grant: %v", err)
	}
	access.Clear()
	active("a late invalid_grant")
}

// A refusal that names the client, not the grant, marks the member's connections to that service suspended, not
// rejected: records kept, the tools answering service_suspended, another service's connection untouched.
func TestRefreshClientRefusalSuspends(t *testing.T) {
	for _, refusal := range []string{computetest.FakeOauthDeletedClient, computetest.FakeOauthInvalidClient, computetest.FakeOauthUnauthorizedClient} {
		connect := newTestConnect(t, nil)
		desktop := connect.world.Device(nil)
		ctx := testConnectContext(t)
		personal := connect.connectGoogle(desktop, "personal").Entry.RepoId
		work := connect.connectGoogle(desktop, "work").Entry.RepoId
		microsoft, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
			connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
		if err != nil {
			t.Fatal(err)
		}
		desktopClient, _ := connect.google.Client(computetest.FakeOauthPlatformDesktop)
		if err := connect.google.RefuseClient(desktopClient.Id, refusal); err != nil {
			t.Fatal(err)
		}
		if _, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: personal}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeServiceSuspended {
			t.Fatalf("%s: %v", refusal, err)
		}
		for _, repoId := range []sidecar.Id{personal, work} {
			connection := connect.world.Connection(repoId)
			if connection == nil || connection.State != sidecar.ConnectionStateSuspended || connection.Reason != sidecar.ConnectionReasonClientRefused {
				t.Fatalf("%s: a Google connection is %+v", refusal, connection)
			}
		}
		refreshes := testConnectRefreshCount(connect.google)
		if _, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: work}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeServiceSuspended {
			t.Fatalf("%s: the other Google connection: %v", refusal, err)
		}
		if testConnectRefreshCount(connect.google) != refreshes {
			t.Fatalf("%s: a suspended connection was refreshed", refusal)
		}
		if connection := connect.world.Connection(microsoft.Entry.RepoId); connection.State != sidecar.ConnectionStateActive {
			t.Fatalf("%s: Microsoft's connection is %s", refusal, connection.State)
		}
	}
}

// An access token lives only in the memory of the process that refreshed it: in no record file, no note, nothing a
// write-back wrote; while held it is in the matcher's custody; a restarted process holds none and refreshes again.
func TestAccessTokenOnlyInMemory(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	google := connect.connectGoogle(desktop, "personal").Entry.RepoId
	microsoft, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	// past the rotating token's write-back age, so the refresh writes the record
	connect.world.Advance(8 * 24 * time.Hour)
	desktop.NewReaderKey()
	tokens := [][]byte{}
	for _, repoId := range []sidecar.Id{google, microsoft.Entry.RepoId} {
		access, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, bytes.Clone(access.AccessToken()))
		access.Clear()
	}
	if generation := connect.world.Connection(microsoft.Entry.RepoId).Tokens[0].Generation; generation != 2 {
		t.Fatalf("the rotating token's write-back: generation %d", generation)
	}
	custody, err := desktop.Client.CustodyCredentials(ctx)
	if err != nil {
		t.Fatal(err)
	}
	places := append(connect.world.Files(), desktop.Notes.Everything()...)
	for _, token := range tokens {
		for _, place := range places {
			if bytes.Contains(place, token) {
				t.Fatal("an access token was written")
			}
		}
		held := false
		for _, credential := range custody {
			held = held || bytes.Equal(credential, token)
		}
		if !held {
			t.Fatal("a held access token is not in the matcher's custody")
		}
	}
	refreshes := testConnectRefreshCount(connect.google)
	desktop.Restart()
	access, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: google})
	if err != nil {
		t.Fatal(err)
	}
	access.Clear()
	if testConnectRefreshCount(connect.google) != refreshes+1 {
		t.Fatal("a restarted process did not refresh")
	}
}

// No device refreshes a connection no tool uses: days pass and nothing is presented; the screen's lapse dates are
// Microsoft's stored token's issue plus 90 days and Google's last refresh here plus 180.
func TestIdleConnectionNotRefreshed(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	google := connect.connectGoogle(desktop, "personal").Entry
	microsoft, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		connect.world.Advance(24 * time.Hour)
	}
	if count := testConnectRefreshCount(connect.google) + testConnectRefreshCount(connect.microsoft); count != 0 {
		t.Fatalf("%d refreshes of connections no tool used", count)
	}
	settings := sidecar.DefaultOauthSettings()
	definitions, err := connect.definitions.ServiceDefinitions()
	if err != nil {
		t.Fatal(err)
	}
	microsoftIssued := time.UnixMilli(microsoft.Entry.Connection.Tokens[0].IssuedMs)
	if lapse := desktop.Client.Lapse(microsoft.Entry, definitions.Get("microsoft")); !lapse.Equal(microsoftIssued.Add(settings.RotatingTokenLapse)) {
		t.Fatalf("Microsoft's lapse: %s", lapse)
	}
	googleIssued := time.UnixMilli(google.Connection.Tokens[0].IssuedMs)
	if lapse := desktop.Client.Lapse(google, definitions.Get("google")); !lapse.Equal(googleIssued.Add(settings.UnusedTokenLapse)) {
		t.Fatalf("Google's lapse before any use: %s", lapse)
	}
	access, err := desktop.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: google.RepoId})
	if err != nil {
		t.Fatal(err)
	}
	access.Clear()
	if lapse := desktop.Client.Lapse(google, definitions.Get("google")); !lapse.Equal(connect.world.Clock().Now().Add(settings.UnusedTokenLapse)) {
		t.Fatalf("Google's lapse after a use: %s", lapse)
	}
}

// A per_platform token serves only its platform: an iPhone of the member opens none of a desktop's Google token and
// presents nothing, answering connect_on_device; Microsoft's per_client token serves it once sealed to it.
func TestPerPlatformTokenUnusedElsewhere(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	ctx := testConnectContext(t)
	google := connect.connectGoogle(desktop, "personal").Entry.RepoId
	microsoft, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	connect.share(google, desktop, phone)
	connect.share(microsoft.Entry.RepoId, desktop, phone)
	if _, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: google}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectOnDevice {
		t.Fatalf("an iPhone and a desktop's Google token: %v", err)
	}
	if count := testConnectRefreshCount(connect.google); count != 0 {
		t.Fatalf("an iPhone presented a desktop's token: %d refreshes", count)
	}
	opened, err := phone.Store.Open(ctx, google)
	if err != nil {
		t.Fatal(err)
	}
	if opened.Entry != nil || opened.RefreshToken() != nil {
		t.Fatal("an iPhone opened a desktop's Google token")
	}
	opened.Clear()
	access, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: microsoft.Entry.RepoId})
	if err != nil {
		t.Fatalf("an iPhone and Microsoft's one token: %v", err)
	}
	access.Clear()
}

// A device with no token for its platform, in a run the person is attached to, raises a ui_request of kind connect
// naming the connection and waits: answered once the person made it usable here, the call goes on; unanswered within
// ConnectOnDeviceWait, or in a run no person can answer, connect_on_device.
func TestConnectOnDeviceWhenUnattended(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	ctx := testConnectContext(t)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	if _, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectOnDevice {
		t.Fatalf("no person to ask: %v", err)
	}

	// the person is attached but does not answer within 10 minutes
	asked := make(chan *sidecar.HarnessUiRequest, 2)
	unanswered := func(askCtx context.Context, request *sidecar.HarnessUiRequest) (*sidecar.HarnessUiResponse, error) {
		asked <- request
		<-askCtx.Done()
		return nil, askCtx.Err()
	}
	call := make(chan error, 1)
	go func() {
		_, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId, Ask: unanswered})
		call <- err
	}()
	var request *sidecar.HarnessUiRequest
	select {
	case request = <-asked:
	case <-time.After(time.Minute):
		t.Fatal("no request was raised")
	}
	if request.Method != sidecar.HarnessUiConnect || !bytes.Contains(request.Connect, []byte(`"connection":"personal"`)) {
		t.Fatalf("the request: %+v %s", request, request.Connect)
	}
	if bytes.Contains(request.Connect, []byte("refresh")) {
		t.Fatalf("the request names a credential: %s", request.Connect)
	}
	connect.world.Advance(sidecar.DefaultOauthSettings().ConnectOnDeviceWait)
	select {
	case err := <-call:
		if sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectOnDevice {
			t.Fatalf("unanswered within 10 minutes: %v", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("the call did not end at 10 minutes")
	}

	// the person answers by making the connection usable here
	answered := func(askCtx context.Context, request *sidecar.HarnessUiRequest) (*sidecar.HarnessUiResponse, error) {
		if err := connect.useHereOnIphone(askCtx, phone, repoId); err != nil {
			return nil, err
		}
		confirmed := true
		return &sidecar.HarnessUiResponse{Id: request.Id, Confirmed: &confirmed}, nil
	}
	access, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId, Ask: answered})
	if err != nil {
		t.Fatalf("once made usable here: %v", err)
	}
	access.Clear()
	if entry := connect.world.Connection(repoId).TokenFor(sidecar.DeviceSealPlatformIos); entry == nil {
		t.Fatal("no iOS entry after Use on this device")
	}
}
