//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A desktop's app or ur replaces a connection a lost device could read through the daemon (§25.7's A lost device): with no
// caller to open the sign-in's page nothing is ended; with one, the lost device's token is ended at the provider before
// the page is sent, the redirect the page brings back completes the sign-in as the same account, and the offer goes. At a
// provider that ends no single token the page the caller is sent names where the person removes the app first.
func TestDaemonConnectionsReplaceSignsInAgain(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	lifecycle := desktop.Lifecycle()
	ctx := testConnectContext(t)
	google := connect.connectGoogle(desktop, "personal").Entry.RepoId
	made, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"},
		Label: "outlook"}, connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	microsoft := made.Entry.RepoId
	token := testConnectCurrentToken(t, connect.google, 0)
	connect.world.Revoke(connect.world.Device(nil), nil)
	lifecycle.Step(ctx)
	if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, []string{"outlook stood", "personal stood"}) {
		t.Fatalf("offered %v", offers)
	}

	if _, err := lifecycle.DaemonReplace(ctx, google, nil); !errors.Is(err, sidecar.ErrConnectRefused) {
		t.Fatalf("no caller to open the page: %v", err)
	}
	if testGrant(t, connect.google, token).Ended {
		t.Fatal("a replacement no one could finish ended the token")
	}

	// the person's browser, which brings the redirect back to the daemon's loopback
	browser := func(issuer *computetest.FakeOauthIssuer, seen *[]*sidecar.DaemonConnectionBrowser) func(*sidecar.DaemonConnectionBrowser) error {
		return func(page *sidecar.DaemonConnectionBrowser) error {
			*seen = append(*seen, page)
			redirect, err := issuer.SignIn(ctx, page.Url, &computetest.FakeOauthConsent{User: testConnectUser})
			if err != nil {
				return err
			}
			_, err = issuer.Deliver(ctx, redirect)
			return err
		}
	}
	pages := []*sidecar.DaemonConnectionBrowser{}
	signIn := browser(connect.google, &pages)
	connected, err := lifecycle.DaemonReplace(ctx, google, func(page *sidecar.DaemonConnectionBrowser) error {
		if !testGrant(t, connect.google, token).Ended {
			t.Error("the page was sent with the lost device's token standing")
		}
		return signIn(page)
	})
	if err != nil || connected.Connection == nil || connected.Connection.RepoId != google || connected.Connection.Label != "personal" ||
		connected.Connection.State != sidecar.ConnectionStateActive || len(connected.FeaturesOff) != 0 {
		t.Fatalf("the replacement: %+v, %v", connected, err)
	}
	if len(pages) != 1 || pages[0].RedirectUri == "" || pages[0].ExpiresAtMs <= 0 || len(pages[0].Pages) != 0 {
		t.Fatalf("Google's page was sent as %+v", pages)
	}
	if offers := testOffers(t, ctx, lifecycle); !slices.Equal(offers, []string{"outlook stood"}) {
		t.Fatalf("offered after the replacement: %v", offers)
	}

	pages = nil
	if _, err := lifecycle.DaemonReplace(ctx, microsoft, browser(connect.microsoft, &pages)); err != nil {
		t.Fatalf("Microsoft's replacement: %v", err)
	}
	if len(pages) != 1 || len(pages[0].Pages) == 0 || pages[0].Pages[0].Url != "https://myapps.microsoft.example" {
		t.Fatalf("Microsoft's page was sent as %+v", pages)
	}
	if offers := testOffers(t, ctx, lifecycle); len(offers) != 0 {
		t.Fatalf("offered after both: %v", offers)
	}
}
