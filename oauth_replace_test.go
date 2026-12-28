//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// What a removed device could still sign in to, over the daemon's own socket as an app asks it (DESIGN-COMPUTE §25.7's and
// §23.6's A lost device): the list, a sign-in that ends the old one first, and the person's word that a calendar's old
// password is gone.

package sidecar_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// What the device's daemon lists, in its order.
func testDaemonReplaces(t *testing.T, client *sidecar.DaemonClient) []*sidecar.ConnectionReplaceView {
	t.Helper()
	views := []*sidecar.ConnectionReplaceView{}
	if err := client.Call(testConnectContext(t), sidecar.DaemonMethodConnectionsReplaceLs, &sidecar.DaemonConnectionsParams{}, false, &views); err != nil {
		t.Fatal(err)
	}
	return views
}

// After a lost device is removed, the apps list the Google sign-in and the calendar whose app password it held. Replacing
// the first ends the old sign-in at Google before the page of the new one opens, and the offer goes once the person signed
// in. The calendar's stays through a removal of the link, since its password still works, until the person says otherwise.
func TestDaemonReplacesWhatALostDeviceHeld(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	google := connect.connectGoogle(desktop, "personal").Entry.RepoId
	lifecycle := desktop.Lifecycle()
	calendar, err := lifecycle.Links.Save(ctx, &sidecar.CalendarLinkSaveArgs{
		Confirmed: true, Label: "own", Form: sidecar.CalendarLinkFormCaldav, Url: "https://caldav.calendar.example/dav/person/", Username: "person@mail.example",
		Secret: []byte("app-password-of-the-person"), Calendar: &sidecar.CalendarLinkCalendar{Name: "Own"}, Account: "https://caldav.calendar.example/dav/principals/person/", Writable: true, TimeZone: "Europe/Amsterdam",
	})
	if err != nil {
		t.Fatal(err)
	}
	lost := connect.world.Device(nil)
	connect.share(google, desktop, lost)
	daemon := desktop.Daemon(t)
	client := daemon.Dial(sidecar.DaemonModeControl, "")
	lifecycle.Step(ctx)
	if views := testDaemonReplaces(t, client); len(views) != 0 {
		t.Fatalf("listed before any device was removed: %+v", views[0])
	}

	connect.world.Revoke(lost, &sidecar.ConnectRevokeArgsForTest{Compromise: true, KeepEntries: true})
	lifecycle.Step(ctx)
	views := testDaemonReplaces(t, client)
	if len(views) != 2 {
		t.Fatalf("listed %d", len(views))
	}
	first, second := views[0], views[1]
	if first.Kind != sidecar.ReplaceKindConnection || first.RepoId != google || first.Service != "google" || first.Account != testConnectUser+"@oauth.example" ||
		first.SidecarId != lost.Id || !first.Compromise || !first.Here || first.Page != "" || first.Reason != "held" {
		t.Fatalf("the sign-in: %+v", first)
	}
	if second.Kind != sidecar.ReplaceKindCalendar || second.RepoId != calendar.RepoId || second.Label != "own" || second.Form != sidecar.CalendarLinkFormCaldav ||
		second.Host != "caldav.calendar.example" || second.SidecarId != lost.Id || !second.Compromise || second.Here || second.Gone || second.Revoke == "" {
		t.Fatalf("the calendar: %+v", second)
	}

	// neither an unconfirmed call nor a session of an agent takes one from the person's sight
	var rpcErr *sidecar.DaemonRpcError
	params := &sidecar.DaemonConnectionReplaceDismissParams{RepoId: google}
	if err := client.Call(ctx, sidecar.DaemonMethodConnectionsReplaceDismiss, params, false, nil); !errors.As(err, &rpcErr) || rpcErr.Code != sidecar.DaemonRpcConfirmationRequired {
		t.Fatalf("an unconfirmed word: %v", err)
	}
	refused := &sidecar.DaemonConnectionRefusalReply{}
	if err := daemon.Dial(sidecar.DaemonModeControl, "coder").Call(ctx, sidecar.DaemonMethodConnectionsReplaceDismiss, params, true, refused); err != nil ||
		refused.Refusal == nil || refused.Refusal.Code != sidecar.DaemonConnectionCodeRefused {
		t.Fatalf("an agent's word: %+v %v", refused.Refusal, err)
	}
	if views := testDaemonReplaces(t, client); len(views) != 2 {
		t.Fatalf("%d are left after two refusals", len(views))
	}

	// another member's app ends nothing here
	member, other := connect.world.Member, sidecar.NewId()
	old := testConnectCurrentToken(t, connect.google, 0)
	startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, ""), &sidecar.DaemonConnectionConnectParams{
		Purpose: sidecar.ConnectPurposeReplace, ExpectedMemberId: &other, RepoId: &google,
	}, true).refused(sidecar.DaemonConnectionCodeOtherMember)
	if testGrant(t, connect.google, old).Ended {
		t.Fatal("a refused replacement ended the sign-in")
	}
	replacing := startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, ""), &sidecar.DaemonConnectionConnectParams{
		Purpose: sidecar.ConnectPurposeReplace, ExpectedMemberId: &member, RepoId: &google,
	}, true)
	page := replacing.page()
	if !testGrant(t, connect.google, old).Ended {
		t.Fatal("the page opened while the old sign-in stood")
	}
	if views := testDaemonReplaces(t, client); len(views) != 2 {
		t.Fatalf("the offer went before the person signed in: %d", len(views))
	}
	connect.browse(page)
	if view := replacing.connected().Connection; view.RepoId != google || view.State != sidecar.ConnectionStateActive {
		t.Fatalf("replaced as %+v", view)
	}
	if views := testDaemonReplaces(t, client); len(views) != 1 || views[0].Kind != sidecar.ReplaceKindCalendar {
		t.Fatalf("after the sign-in: %d", len(views))
	}

	if err := lifecycle.Links.Remove(ctx, calendar.RepoId, true); err != nil {
		t.Fatal(err)
	}
	if views := testDaemonReplaces(t, client); len(views) != 1 || !views[0].Gone || views[0].Label != "own" {
		data, _ := json.Marshal(views)
		t.Fatalf("after the link's removal: %s", data)
	}
	if err := client.Call(ctx, sidecar.DaemonMethodConnectionsReplaceDismiss, &sidecar.DaemonConnectionReplaceDismissParams{RepoId: calendar.RepoId}, true, nil); err != nil {
		t.Fatal(err)
	}
	lifecycle.Restart()
	lifecycle.Step(ctx)
	if offers, err := lifecycle.Replace().LinkOffers(ctx); err != nil || len(offers) != 0 {
		t.Fatalf("offered again after the person's word: %+v %v", offers, err)
	}
}

// Where the person declines on the page, the answer says that the old sign-ins ended, as the page's own message said
// before; the offer stays. A service of the person's own that names no way to end a
// sign-in is listed as one that keeps it, and nothing says that the old one ended.
func TestDaemonReplaceTellsThatTheOldSignInsEnded(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	google := connect.connectGoogle(desktop, "personal").Entry.RepoId
	definition, err := connect.discoverOwn(connect.strict, false)
	if err != nil {
		t.Fatal(err)
	}
	definition.Revocation, definition.Issuer.Endpoints.Revocation = &sidecar.ServiceRevocation{Kind: sidecar.ServiceRevocationNone}, ""
	made, err := connect.connectDesktop(desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, OwnDefinition: definition, Features: []string{"access"}, Label: "own"},
		connect.strict, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	own := made.Entry.RepoId
	lost := connect.world.Device(nil)
	connect.share(google, desktop, lost)
	connect.share(own, desktop, lost)
	lifecycle := desktop.Lifecycle()
	daemon := desktop.Daemon(t)
	client := daemon.Dial(sidecar.DaemonModeControl, "")
	lifecycle.Step(ctx)
	connect.world.Revoke(lost, &sidecar.ConnectRevokeArgsForTest{KeepEntries: true})
	lifecycle.Step(ctx)
	keepsOld := map[sidecar.Id]bool{}
	for _, view := range testDaemonReplaces(t, client) {
		if view.Page != "" || !view.Here {
			t.Fatalf("listed as %+v", view)
		}
		keepsOld[view.RepoId] = view.KeepsOld
	}
	if len(keepsOld) != 2 || keepsOld[google] || !keepsOld[own] {
		t.Fatalf("which services keep the old sign-in: %v", keepsOld)
	}

	// the person leaves the page without signing in
	left := func(issuer *computetest.FakeOauthIssuer, params *sidecar.DaemonConnectionConnectParams, wantEnded bool) {
		t.Helper()
		asked := startTestDaemonConnect(t, daemon.Dial(sidecar.DaemonModeControl, ""), params, true)
		page := asked.page()
		redirect, err := issuer.SignIn(ctx, page.Url, &computetest.FakeOauthConsent{Refusal: &computetest.FakeOauthRefusal{Error: "access_denied"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := issuer.Deliver(ctx, redirect); err != nil {
			t.Fatal(err)
		}
		end := asked.end()
		reply := &sidecar.DaemonConnectionRefusalReply{}
		if end.err != nil || json.Unmarshal(end.raw, reply) != nil || reply.Refusal == nil || reply.Refusal.Code != sidecar.DaemonConnectionCodeDeclined ||
			page.OldEnded != wantEnded || reply.OldEnded != wantEnded {
			t.Fatalf("the page says that the old ones ended %t, and the end %s %v", page.OldEnded, end.raw, end.err)
		}
	}
	member := connect.world.Member
	googleToken, ownToken := testConnectCurrentToken(t, connect.google, 0), testConnectCurrentToken(t, connect.strict, 0)
	left(connect.google, testGoogleConnectParams(member), false)
	if testGrant(t, connect.google, googleToken).Ended {
		t.Fatal("another sign-in ended the old one")
	}
	left(connect.google, &sidecar.DaemonConnectionConnectParams{Purpose: sidecar.ConnectPurposeReplace, ExpectedMemberId: &member, RepoId: &google}, true)
	left(connect.strict, &sidecar.DaemonConnectionConnectParams{Purpose: sidecar.ConnectPurposeReplace, ExpectedMemberId: &member, RepoId: &own}, false)
	if !testGrant(t, connect.google, googleToken).Ended || testGrant(t, connect.strict, ownToken).Ended {
		t.Fatal("what ended is not what was told")
	}
	if views := testDaemonReplaces(t, client); len(views) != 2 {
		t.Fatalf("%d are listed after nobody signed in again", len(views))
	}
}

// Where a Replace can begin (D-CONN-12): an iPhone lists a connection that a desktop made, whose record holds no token of
// an iPhone's, as one it replaces itself, and one of a service with no client for an iPhone as another device's to replace,
// also where its record's token serves the iPhone.
func TestReplaceViewsSayWhereAReplacementBegins(t *testing.T) {
	connect := newTestConnect(t, nil)
	desktop := connect.world.Device(nil)
	ctx := testConnectContext(t)
	google, own := connect.connectGoogle(desktop, "personal").Entry.RepoId, connect.connectOwn(desktop).Entry.RepoId
	phone := connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	lost := connect.world.Device(nil)
	for _, repoId := range []sidecar.Id{google, own} {
		connect.share(repoId, desktop, phone)
		connect.share(repoId, desktop, lost)
	}
	if connect.world.Connection(google).TokenFor(sidecar.DeviceSealPlatformIos) != nil {
		t.Fatal("the desktop's sign-in wrote an iPhone's token")
	}
	// the one client of the person's own issuer has one token for every device: whether an iPhone holds one says nothing of
	// where a sign-in can begin
	if connect.world.Connection(own).TokenFor(sidecar.DeviceSealPlatformIos) == nil {
		t.Fatal("the token at the person's own issuer serves no iPhone")
	}
	lifecycle := phone.Lifecycle()
	lifecycle.Step(ctx)
	connect.world.Revoke(lost, &sidecar.ConnectRevokeArgsForTest{KeepEntries: true})
	lifecycle.Step(ctx)
	views, err := lifecycle.Replace().Views(ctx)
	if err != nil {
		t.Fatal(err)
	}
	here := map[sidecar.Id]bool{}
	for _, view := range views {
		here[view.RepoId] = view.Here
	}
	if len(here) != 2 || !here[google] || here[own] {
		t.Fatalf("on the iPhone a replacement begins for %v, want %s alone of %s and %s", here, google, google, own)
	}
}
