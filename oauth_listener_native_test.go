//go:build !ios_extension && !sidecar_http && (!js || !sidecar_page)

// The native synthetic API retains the loopback test listener.
package sidecar_test

import (
	"context"
	"net"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A loopback listener on a port the system picks, which every fake dial reaches whatever address it was asked for. TCP
// buffers both handshake flights even when the caller aborts while the server writes.
type testServiceListener struct {
	net.Listener
}

// Bind just this fixture.
func newTestServiceListener(t *testing.T) *testServiceListener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &testServiceListener{Listener: listener}
}

// A new connection to the listener.
func (self *testServiceListener) dial(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", self.Addr().String())
}

// Native fixtures exercise the complete desktop flow.
func newTestPageServiceCalls(t *testing.T) *testServiceCalls {
	t.Helper()
	return newTestServiceCalls(t, nil)
}

// A real synthetic desktop flow binds the platform-specific client.
func testPageGoogleGrant(t *testing.T, connect *testConnect, desktop *sidecar.ConnectDeviceForTest) sidecar.Id {
	t.Helper()
	return connect.connectGoogle(desktop, "personal").Entry.RepoId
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

// The iPhone's Use on this device for repoId's Google connection, signed in as the test user.
func (self *testConnect) useHereOnIphone(ctx context.Context, phone *sidecar.ConnectDeviceForTest, repoId sidecar.Id) error {
	self.t.Helper()
	used, err := phone.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: repoId})
	if err != nil {
		return err
	}
	defer used.Flow.Close()
	redirect, err := self.google.SignIn(ctx, used.Flow.AuthorizationUrl(), &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		return err
	}
	_, err = used.Flow.Complete(ctx, redirect.Url)
	return err
}
