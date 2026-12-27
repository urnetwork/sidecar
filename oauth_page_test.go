//go:build !ios_extension && !sidecar_http

// Real sealed connections with synthetic issuers and the test carrier.
// Only the enrolled Worker's service-purpose sealer can use a token.
package sidecar_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The desktop's per-client secret reaches the Worker's own ReaderKey,
// rotates through service egress and writes back to the same record.
func TestServiceCallOnPageLeg(t *testing.T) {
	calls := newTestPageServiceCalls(t)
	ctx := testConnectContext(t)
	entries, err := calls.desktop.Store.List(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatal("missing desktop connection", err)
	}
	repo := entries[0].RepoId
	member := calls.testConnect.world
	page := member.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformPage})
	calls.share(repo, calls.desktop, page)
	member.Advance(8 * 24 * time.Hour)
	page.NewReaderKey()
	calls.world = sidecar.NewServiceWorldForTest(t, page, &sidecar.ServiceWorldArgsForTest{})
	calls.api.handle(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Error("missing access token at the synthetic API")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"note":"page test"}`))
	})
	result := calls.must(`{"connection":"work","method":"GET","path":"/v1.0/me/notes/1"}`)
	if !strings.Contains(result.Text, "page test") || strings.Contains(result.Text, "Bearer ") {
		t.Fatal("missing response or exposed authorization")
	}
	saved := member.Connection(repo)
	if saved.Tokens[0].Generation != 2 || saved.Saved.WrittenBy != page.Id || testConnectRefreshCount(calls.microsoft) != 1 {
		t.Fatal("the Worker did not refresh and write back the desktop's connection")
	}
}

// A desktop-only token is kept exclusively for Disconnect. It can
// never reach a service call or be used to refresh on the page.
func TestServicePageDisconnectOnly(t *testing.T) {
	connect := newTestConnect(t, nil)
	ctx := testConnectContext(t)
	desktop := connect.world.Device(nil)
	page := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformPage})
	id := testPageGoogleGrant(t, connect, desktop)
	connect.share(id, desktop, page)
	if _, err := page.Client.Token(ctx, &sidecar.ConnectionTokenArgs{RepoId: id}); sidecar.ServiceErrorCodeOf(err) != sidecar.ServiceCodeConnectOnDevice {
		t.Fatal("page used a desktop-only credential", err)
	}
	if _, err := page.Store.Open(ctx, id); !errors.Is(err, sidecar.ErrConnectionRefused) {
		t.Fatal("opened a desktop-only credential", err)
	}
	if _, err := testDisconnect(ctx, page.Lifecycle(), id, false); err != nil {
		t.Fatal(err)
	}
	if testConnectRefreshCount(connect.google) != 0 {
		t.Fatal("a platform-specific refresh left the Worker")
	}
}

// A service that has no client for the page is named to the agent as one to connect elsewhere, and no sign-in to it begins.
func TestConnectionRequestOnPageNamesWhereToConnect(t *testing.T) {
	connect := newTestConnect(t, nil)
	ctx := testConnectContext(t)
	page := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformPage})
	world := newTestConnectionRequestAttached(t, page)
	_, err := world.Request(ctx, testConnectionRequestGoogle)
	if err == nil || !strings.Contains(err.Error(), "the app") || !strings.Contains(err.Error(), "ur connect") {
		t.Fatal("missing instructions for another device", err)
	}
	if _, err := page.Connector.Begin(ctx, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "google", Features: []string{"calendar"}}); !errors.Is(err, sidecar.ErrConnectionService) {
		t.Fatal("a page opened a browser flow", err)
	}
	if len(connect.google.Presentations()) != 0 {
		t.Fatal("a sign-in reached an issuer")
	}
}
