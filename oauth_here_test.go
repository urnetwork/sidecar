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
