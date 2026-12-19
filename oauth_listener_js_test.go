//go:build js && sidecar_page && !ios_extension && !sidecar_http

// The Worker has no socket listener, even in the OAuth fixtures.
package sidecar_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// Bind all production HTTP and TLS handling to the synthetic endpoint.
type testServiceListener struct {
	net.Listener
	dial func(context.Context) (net.Conn, error)
}

// Give every service its own route. Never send a browser request.
func newTestServiceListener(t *testing.T) *testServiceListener {
	t.Helper()
	listener, dial := computetest.NewWorkerServiceListener()
	return &testServiceListener{Listener: listener, dial: dial}
}

// Begin is closed throughout the page build, even for a synthetic
// desktop. Only the issuer's preexisting grant is input to the test.
func TestServicePageSignInRefusal(t *testing.T) {
	connect := newTestConnect(t, nil)
	for _, platform := range []sidecar.DeviceSealPlatform{sidecar.DeviceSealPlatformPage, sidecar.DeviceSealPlatformDesktop} {
		device := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: platform})
		flow, err := device.Connector.Begin(testConnectContext(t), &sidecar.ConnectArgs{
			Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}, Label: "work",
		})
		if flow != nil || !errors.Is(err, sidecar.ErrConnectRefused) ||
			len(connect.microsoft.Authorizations()) != 0 || len(connect.microsoft.Requests()) != 0 {
			t.Fatal("the page attempted a new sign-in", platform, err)
		}
	}
}

// Write a prior connection with the test desktop's real sealer, key and
// verified definition. No page credential or callback enters this step.
func testPageExistingGrant(t *testing.T, connect *testConnect, desktop *sidecar.ConnectDeviceForTest,
	issuer *computetest.FakeOauthIssuer, service, label string, features ...string) sidecar.Id {
	t.Helper()
	definitions, err := connect.definitions.ServiceDefinitions()
	if err != nil {
		t.Fatal(err)
	}
	definition := definitions.Get(service)
	if definition == nil || definition.Client(sidecar.ServicePlatformDesktop) == nil {
		t.Fatal("missing desktop client")
	}
	client := definition.Client(sidecar.ServicePlatformDesktop)
	scopes, err := definition.Scopes(features)
	if err != nil {
		t.Fatal(err)
	}
	user, ok := issuer.User(testConnectUser)
	if !ok {
		t.Fatal("missing synthetic account")
	}
	iss, err := issuer.IdTokenIssuer(user.Name)
	if err != nil {
		t.Fatal(err)
	}
	token := issuer.ExistingDesktopGrant(user.Name, client.ClientId, scopes)
	if len(token) == 0 {
		t.Fatal("missing synthetic grant")
	}
	defer clear(token)
	saved, err := desktop.Store.Save(testConnectContext(t), &sidecar.ConnectionSaveArgs{
		Confirmed: true, Label: label, ServiceId: service, Iss: iss,
		Account: &sidecar.ConnectionAccount{Name: user.Email, Tenant: user.TenantId}, Subject: user.Subject,
		Features: features, Scopes: scopes, RefreshToken: token,
	})
	if err != nil || saved == nil || len(issuer.Authorizations()) != 0 {
		t.Fatal("could not seed the desktop's sealed record", err)
	}
	return saved.RepoId
}

// The desktop and the page share the policy's per-client grant.
func newTestPageServiceCalls(t *testing.T) *testServiceCalls {
	t.Helper()
	return newTestServiceCalls(t, &testServiceCallsArgs{existing: func(calls *testServiceCalls) {
		testPageExistingGrant(t, calls.testConnect, calls.desktop, calls.microsoft, "microsoft", "work", "calendar", "notes")
	}})
}

// The platform-specific grant remains unreadable to the page.
func testPageGoogleGrant(t *testing.T, connect *testConnect, desktop *sidecar.ConnectDeviceForTest) sidecar.Id {
	t.Helper()
	return testPageExistingGrant(t, connect, desktop, connect.google, "google", "personal", "calendar")
}
