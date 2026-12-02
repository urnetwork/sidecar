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
