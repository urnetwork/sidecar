//go:build !ios_extension && !sidecar_http

// Use on this device (DESIGN-COMPUTE §25.7's Per platform row, Q-CONN-13; CONN-M13-06) on computetest.FakeOauthIssuer's
// Google-like issuer: a desktop signs in with the record's account as its hint and writes its platform's entry only for
// the same account; an Android phone takes AuthorizationClient's tokens through its host, the account's sub read from
// userinfo at each process's first token.

package sidecar_test

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// An iPhone's Google connection, made through its callback, which the host hands to the flow.
func (self *testConnect) connectGoogleOnIphone(phone *sidecar.ConnectDeviceForTest, label string) *sidecar.ConnectResult {
	self.t.Helper()
	ctx := testConnectContext(self.t)
	flow, err := phone.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}, Label: label})
	if err != nil {
		self.t.Fatal(err)
	}
	defer flow.Close()
	redirect, err := self.google.SignIn(ctx, flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		self.t.Fatal(err)
	}
	result, err := flow.Complete(ctx, redirect.Url)
	if err != nil {
		self.t.Fatalf("the iPhone's sign-in: %v", err)
	}
	return result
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

// An Android phone's AuthorizationClient behind its host, as the fake's: answering for the phone's own Google account,
// whichever the request names, or for none.
type testConnectAuthorizer struct {
	connect *testConnect
	// the phone's Google account; empty for none
	user string
}

// See sidecar.ConnectAuthorizer.
func (self *testConnectAuthorizer) Authorize(ctx context.Context, request *sidecar.ConnectAuthorizeRequest) (*sidecar.ConnectAuthorization, error) {
	if self.user == "" {
		return nil, sidecar.ErrConnectAccountMissing
	}
	answer, err := self.connect.google.AuthorizeAndroid(&computetest.FakeGoogleAndroidRequest{User: self.user, Scopes: request.Scopes, Consent: request.Interactive})
	if err != nil {
		return nil, err
	}
	if !answer.Granted {
		if answer.ConsentShown && !request.Interactive {
			return nil, sidecar.ErrConnectConsentRequired
		}
		return nil, sidecar.ErrConnectDeclined
	}
	return &sidecar.ConnectAuthorization{
		AccessToken: []byte(answer.AccessToken),
		ExpiresIn:   answer.ExpiresAt.Sub(self.connect.world.Clock().Now()),
		Scopes:      answer.Scopes,
	}, nil
}

// How many requests issuer's userinfo endpoint took.
func testConnectUserinfoCount(issuer *computetest.FakeOauthIssuer) int {
	count := 0
	for _, request := range issuer.Requests() {
		if request.Endpoint == computetest.FakeOauthEndpointUserinfo {
			count += 1
		}
	}
	return count
}

// An Android phone of the member uses a desktop's Google connection: a tool's first call meets Google's consent and
// answers connect_on_device; the person's Use on this device shows it and checks the account's sub at userinfo; later
// calls take the held token; a restarted process reads the sub again at its first token. A phone whose Google account
// is another is refused as account_mismatch; one with no such account is told so.
func TestUseHereAndroidSubjectChecked(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid,
		Authorizer: &testConnectAuthorizer{connect: connect, user: testConnectUser}})
	ctx := testConnectContext(t)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId

	if _, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectOnDevice {
		t.Fatalf("a tool's first call before consent: %v", err)
	}
	used, err := phone.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId})
	if err != nil || !used.Usable || used.Flow != nil {
		t.Fatalf("the phone's Use on this device: %+v %v", used, err)
	}
	if count := testConnectUserinfoCount(connect.google); count != 1 {
		t.Fatalf("userinfo read %d times at the first token", count)
	}
	held, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("a tool's call once usable: %v", err)
	}
	held.Clear()
	if count := testConnectUserinfoCount(connect.google); count != 1 {
		t.Fatalf("userinfo read again within the process: %d", count)
	}
	phone.Restart()
	fresh, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId})
	if err != nil {
		t.Fatalf("a restarted process's first token: %v", err)
	}
	fresh.Clear()
	if count := testConnectUserinfoCount(connect.google); count != 2 {
		t.Fatalf("a restarted process read userinfo %d times in all", count)
	}
	if connection := connect.world.Connection(repoId); connection.TokenFor(sidecar.DeviceSealPlatformAndroid) != nil || len(connection.Tokens) != 1 {
		t.Fatalf("an Android phone wrote a token: %+v", connection.Tokens)
	}

	other := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid,
		Authorizer: &testConnectAuthorizer{connect: connect, user: testConnectOtherUser}})
	if _, err := other.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeAccountMismatch {
		t.Fatalf("a phone of another account: %v", err)
	}
	missing := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid,
		Authorizer: &testConnectAuthorizer{connect: connect}})
	if _, err := missing.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId}); !errors.Is(err, sidecar.ErrConnectAccountMissing) {
		t.Fatalf("a phone with no such account: %v", err)
	}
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

// A tool's call on an Android phone that meets Google's consent asks the person, whose Use on this device answers it
// while the call waits, and the call goes on with a token: the person's act takes nothing the waiting call holds.
func TestUseHereAndroidAnswersAToolsAsk(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformAndroid,
		Authorizer: &testConnectAuthorizer{connect: connect, user: testConnectUser}})
	ctx := testConnectContext(t)
	repoId := connect.connectGoogle(desktop, "personal").Entry.RepoId
	asked := 0
	ask := func(askCtx context.Context, request *sidecar.HarnessUiRequest) (*sidecar.HarnessUiResponse, error) {
		asked += 1
		used, err := phone.Client.UseHere(askCtx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId})
		if err != nil {
			return nil, err
		}
		confirmed := used.Usable
		return &sidecar.HarnessUiResponse{Id: request.Id, Confirmed: &confirmed}, nil
	}
	access, err := phone.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: repoId, Ask: ask})
	if err != nil {
		t.Fatalf("a tool's call answered by Use on this device: %v", err)
	}
	access.Clear()
	if asked != 1 {
		t.Fatalf("the person was asked %d times", asked)
	}
}
