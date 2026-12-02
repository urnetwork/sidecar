//go:build !ios_extension && !sidecar_http

// A member who leaves the network or is removed from it (DESIGN-COMPUTE §25.7's A member who leaves row, DESIGN F9;
// CONN-M13-09) on computetest.FakeOauthIssuer, a member's devices on the seal's test world, each with its connection
// lifecycle (oauth_lifecycle_export_test.go): each device ends the tokens it can open from its own copy, at once for a leave
// and for a removal the verified log holds, once a refusal has stood for its hold, Microsoft's page and the calendar links'
// app passwords listed; a device revoked alone ends nothing.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A member's world for leaving: a desktop and an iPhone with one Google connection each uses, a Microsoft one, and an app
// password's calendar link.
type testLeaving struct {
	connect      *testConnect
	desktop      *sidecar.ConnectDeviceForTest
	phone        *sidecar.ConnectDeviceForTest
	google       sidecar.Id
	microsoft    sidecar.Id
	desktopToken string
	iosToken     string
	link         sidecar.Id
}

// The world, each device's own copies kept.
func newTestLeaving(t *testing.T, ctx context.Context, settings *sidecar.OauthSettings, log sidecar.Logger) *testLeaving {
	t.Helper()
	connect := newTestConnect(t, nil)
	leaving := &testLeaving{
		connect: connect,
		desktop: connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Settings: settings, Log: log}),
		phone:   connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos, Settings: settings}),
	}
	leaving.google = connect.connectGoogle(leaving.desktop, "personal").Entry.RepoId
	leaving.desktopToken = testConnectCurrentToken(t, connect.google, 0)
	used, err := leaving.phone.Client.UseHere(ctx, &sidecar.ConnectionUseHereArgs{Origin: sidecar.SidecarActConfirmed, RepoId: leaving.google})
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
	leaving.iosToken = testConnectCurrentToken(t, connect.google, 1)
	microsoft, err := connect.connectDesktop(leaving.desktop, &sidecar.ConnectArgs{Origin: sidecar.SidecarActConfirmed, ServiceId: "microsoft", Features: []string{"calendar"}},
		connect.microsoft, &computetest.FakeOauthConsent{User: testConnectUser})
	if err != nil {
		t.Fatal(err)
	}
	leaving.microsoft = microsoft.Entry.RepoId
	link, err := leaving.desktop.Lifecycle().Links.Save(ctx, &sidecar.CalendarLinkSaveArgs{
		Confirmed: true, Label: "own", Form: sidecar.CalendarLinkFormCaldav, Url: "https://caldav.icloud.com/dav/person/", Username: "person@mail.example",
		Secret: []byte(testLeavingAppPassword), Calendar: &sidecar.CalendarLinkCalendar{Name: "Own"}, Account: "https://caldav.icloud.com/dav/principals/person/", Writable: true, TimeZone: "Europe/Amsterdam",
	})
	if err != nil {
		t.Fatal(err)
	}
	leaving.link = link.RepoId
	for _, device := range []*sidecar.ConnectDeviceForTest{leaving.desktop, leaving.phone} {
		device.Lifecycle().SyncAll(ctx)
	}
	// the phone asked for its entries: the desktop's keeper answers, and the phone reads them
	for _, device := range []*sidecar.ConnectDeviceForTest{leaving.desktop, leaving.phone} {
		device.Lifecycle().SyncAll(ctx)
		device.Lifecycle().Step(ctx)
		device.Lifecycle().TakeWake()
	}
	return leaving
}

// The link's app password, which no list, note or log may hold.
const testLeavingAppPassword = "app-password-canary-7b21"

// What became of each connection on device, by label: its tokens' platforms and outcomes, and its page where one is named.
func testLeavingOutcomes(leaving *sidecar.ConnectionLeaving) map[string][]string {
	outcomes := map[string][]string{}
	for _, connection := range leaving.Connections {
		texts := []string{}
		for _, token := range connection.Tokens {
			texts = append(texts, string(token.Platform)+" "+string(token.Outcome))
		}
		for _, page := range connection.Pages {
			texts = append(texts, page.Url)
		}
		outcomes[connection.Label] = texts
	}
	return outcomes
}

// A member leaves: on the device they say so on, its platform's token is ended at once from its own copy, through the
// connection's exit; Microsoft's page and the link's app password, with the page that revokes it, are listed; the iPhone's
// token stands until the iPhone learns, which then ends it from its own. Nothing of the list, the notes or the log holds a
// credential, and the list stays until the person dismisses it. A person who stays keeps their connections once they
// dismiss it.
func TestMemberLeaveRevokesFromOwnCopy(t *testing.T) {
	ctx := testConnectContext(t)
	log := &sidecar.ServiceLogForTest{}
	world := newTestLeaving(t, ctx, nil, log)
	connect := world.connect
	desktop, phone := world.desktop.Lifecycle(), world.phone.Lifecycle()
	for _, holder := range []struct {
		lifecycle *sidecar.ConnectionLifecycleForTest
		id        sidecar.Id
	}{{lifecycle: desktop, id: world.desktop.Id}, {lifecycle: phone, id: world.phone.Id}} {
		for _, repoId := range []sidecar.Id{world.google, world.microsoft} {
			if holders := holder.lifecycle.CopyHolders(repoId); !slices.Equal(holders, []sidecar.Id{holder.id}) {
				t.Fatalf("%s's copy is sealed to %v", holder.id, holders)
			}
		}
	}
	if none, err := desktop.Leave().Leaving(ctx); err != nil || none != nil {
		t.Fatalf("leaving before the person said so: %+v %v", none, err)
	}

	leaving, err := desktop.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed})
	if err != nil {
		t.Fatalf("leaving: %v", err)
	}
	outcomes := testLeavingOutcomes(leaving)
	if leaving.Reason != sidecar.ConnectionLeaveLeft || leaving.Pending || !slices.Equal(outcomes["personal"], []string{"desktop ended", "ios elsewhere"}) ||
		!slices.Equal(outcomes["microsoft"], []string{"any page", "https://myapps.microsoft.example"}) {
		t.Fatalf("leaving: %+v %v", leaving, outcomes)
	}
	if len(leaving.Links) != 1 || leaving.Links[0].Link.RepoId != world.link || leaving.Links[0].Reason != sidecar.CalendarReplaceReasonLeaving || leaving.Links[0].Revoke == "" {
		t.Fatalf("the links to revoke: %+v", leaving.Links)
	}
	if grant := testGrant(t, connect.google, world.desktopToken); !grant.Ended || grant.EndReason != computetest.FakeOauthGrantRevoked {
		t.Fatalf("the desktop's token: %+v", grant)
	}
	if testGrant(t, connect.google, world.iosToken).Ended {
		t.Fatal("the desktop ended the iPhone's token")
	}
	exit := connect.world.Connection(world.google).Exit
	if windows := connect.google.Egress().Windows(); exit == nil || windows[len(windows)-1].ClientId != exit.ClientId {
		t.Fatalf("the revocation left through %+v", windows[len(windows)-1])
	}
	if events := desktop.Events(); len(events) != 0 {
		t.Fatalf("the person who leaves is told of it: %v", events)
	}

	// the iPhone learns from the verified log
	phone.RemoveMember()
	if wait := phone.Step(ctx); wait != 0 {
		t.Fatalf("a token that ended is tried again in %s", wait)
	}
	if grant := testGrant(t, connect.google, world.iosToken); !grant.Ended || grant.EndReason != computetest.FakeOauthGrantRevoked {
		t.Fatalf("the iPhone's token: %+v", grant)
	}
	if events := phone.Events(); !slices.Equal(events, []string{"connection_leave"}) {
		t.Fatalf("the iPhone's events: %v", events)
	}
	phoneLeaving, err := phone.Leave().Leaving(ctx)
	if err != nil || phoneLeaving == nil || phoneLeaving.Reason != sidecar.ConnectionLeaveRemoved || len(phoneLeaving.Links) != 1 ||
		!slices.Equal(testLeavingOutcomes(phoneLeaving)["personal"], []string{"desktop elsewhere", "ios ended"}) {
		t.Fatalf("the iPhone's list: %+v %v", phoneLeaving, err)
	}

	for _, shown := range []any{leaving, phoneLeaving} {
		content, err := json.Marshal(shown)
		if err != nil {
			t.Fatal(err)
		}
		testLeavingHoldsNoCredential(t, world, content)
	}
	for _, device := range []*sidecar.ConnectDeviceForTest{world.desktop, world.phone} {
		for _, content := range device.Notes.Everything() {
			testLeavingHoldsNoCredential(t, world, content)
		}
	}
	for _, line := range log.Lines() {
		testLeavingHoldsNoCredential(t, world, []byte(line))
	}

	// the list stays across a restart, and goes at the person's word; a person who stayed keeps their connections
	desktop.Restart()
	if again, err := desktop.Leave().Leaving(ctx); err != nil || again == nil || len(again.Connections) != 2 {
		t.Fatalf("after a restart: %+v %v", again, err)
	}
	if err := desktop.Leave().Dismiss(ctx, sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	if names := desktop.NoteNames(); len(names) != 0 {
		t.Fatalf("dismissed, and kept: %v", names)
	}
	desktop.SyncAll(ctx)
	desktop.Step(ctx)
	if holders := desktop.CopyHolders(world.microsoft); !slices.Equal(holders, []sidecar.Id{world.desktop.Id}) {
		t.Fatalf("a person who stayed keeps no copy: %v", holders)
	}
}

// Fails on content that holds one of the world's credentials.
func testLeavingHoldsNoCredential(t *testing.T, world *testLeaving, content []byte) {
	t.Helper()
	for _, secret := range []string{world.desktopToken, world.iosToken, testLeavingAppPassword} {
		if bytes.Contains(content, []byte(secret)) {
			t.Fatalf("a credential is shown: %s", content)
		}
	}
}

// A member removed, learned from the verified log: each device ends its own platform's token at once from its own copy,
// though it can no longer read the repo, and a try the provider did not answer is made again each interval until it ends.
func TestMemberRemovedRevokesOnLearning(t *testing.T) {
	ctx := testConnectContext(t)
	settings := sidecar.DefaultOauthSettings()
	world := newTestLeaving(t, ctx, settings, nil)
	connect := world.connect
	desktop := world.desktop.Lifecycle()

	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointRevocation, Status: http.StatusServiceUnavailable})
	connect.world.Revoke(world.desktop, nil)
	desktop.RemoveMember()
	if !desktop.TakeWake() {
		t.Fatal("the entry woke nothing")
	}
	if wait := desktop.Step(ctx); wait != settings.LifecycleRetryInterval {
		t.Fatalf("a try that failed waits %s", wait)
	}
	leaving, err := desktop.Leave().Leaving(ctx)
	if err != nil || !leaving.Pending || !slices.Equal(testLeavingOutcomes(leaving)["personal"], []string{"desktop failed", "ios elsewhere"}) {
		t.Fatalf("after a try that failed: %+v %v", leaving, err)
	}
	if err := desktop.Leave().Dismiss(ctx, sidecar.SidecarActConfirmed, false); !errors.Is(err, sidecar.ErrConnectionNotRevoked) {
		t.Fatalf("a list with a token still to end was dismissed: %v", err)
	}
	desktop.Restart()
	connect.world.Advance(settings.LifecycleRetryInterval - time.Second)
	if wait := desktop.Step(ctx); wait != time.Second || len(testRevocationRequests(connect.google)) != 1 {
		t.Fatalf("before its time: waits %s after %d revocations", wait, len(testRevocationRequests(connect.google)))
	}
	connect.world.Advance(time.Second)
	if wait := desktop.Step(ctx); wait != 0 {
		t.Fatalf("a token that ended waits %s", wait)
	}
	if !testGrant(t, connect.google, world.desktopToken).Ended || testGrant(t, connect.google, world.iosToken).Ended {
		t.Fatal("the desktop's token stands, or the iPhone's ended")
	}
	if events := desktop.Events(); !slices.Equal(events, []string{"connection_leave"}) {
		t.Fatalf("the desktop's events: %v", events)
	}
	if holders := desktop.CopyHolders(world.google); holders == nil || len(holders) != 0 {
		t.Fatalf("an ended token's copy holds %v", holders)
	}

	// the list goes at the person's word, and nothing begins it again
	if err := desktop.Leave().Dismiss(ctx, sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	desktop.Step(ctx)
	if again, err := desktop.Leave().Leaving(ctx); err != nil || again != nil || len(desktop.Events()) != 1 {
		t.Fatalf("dismissed, and begun again: %+v %v", again, err)
	}
}

// A refused client's token is no signed word (I-4): nothing is ended until the refusal has stood for its hold, across
// restarts; a client admitted again in between clears it; past it the device takes it for a removal and ends its own, and a
// client admitted again after keeps its connections, the list gone. A device that keeps nothing holds nothing, and one
// whose session ended, whose credential expired or whose state is not read does nothing.
func TestMemberRemovedByRefusalAfterItsHold(t *testing.T) {
	ctx := testConnectContext(t)
	settings := sidecar.DefaultOauthSettings()
	world := newTestLeaving(t, ctx, settings, nil)
	connect := world.connect
	desktop := world.desktop.Lifecycle()

	desktop.SetRefused(true)
	if wait := desktop.Step(ctx); wait != settings.LeaveRefusedHold {
		t.Fatalf("a refusal waits %s", wait)
	}
	connect.world.Advance(settings.LeaveRefusedHold - time.Hour)
	desktop.Restart()
	if wait := desktop.Step(ctx); wait != time.Hour {
		t.Fatalf("a restarted device waits %s", wait)
	}
	desktop.SetRefused(false)
	if wait := desktop.Step(ctx); wait != 0 {
		t.Fatalf("a client admitted again waits %s", wait)
	}
	desktop.SetRefused(true)
	if wait := desktop.Step(ctx); wait != settings.LeaveRefusedHold || len(testRevocationRequests(connect.google)) != 0 {
		t.Fatalf("a second refusal waits %s", wait)
	}
	desktop.SetUnverified(true)
	connect.world.Advance(settings.LeaveRefusedHold)
	if wait := desktop.Step(ctx); wait != 0 || len(testRevocationRequests(connect.google)) != 0 {
		t.Fatalf("a device with no verified state waits %s", wait)
	}
	desktop.SetUnverified(false)
	if wait := desktop.Step(ctx); wait != 0 {
		t.Fatalf("past its hold: waits %s", wait)
	}
	if !testGrant(t, connect.google, world.desktopToken).Ended {
		t.Fatal("a refusal past its hold ended nothing")
	}
	leaving, err := desktop.Leave().Leaving(ctx)
	if err != nil || leaving.Reason != sidecar.ConnectionLeaveRefused || !slices.Equal(desktop.Events(), []string{"connection_leave"}) {
		t.Fatalf("the list: %+v %v", leaving, err)
	}
	desktop.SetRefused(false)
	desktop.Step(ctx)
	if again, err := desktop.Leave().Leaving(ctx); err != nil || again != nil {
		t.Fatalf("admitted again, and leaving: %+v %v", again, err)
	}

	none := connect.world.Device(nil).Lifecycle()
	none.SetRefused(true)
	if wait := none.Step(ctx); wait != 0 || len(none.NoteNames()) != 0 {
		t.Fatalf("a device that keeps nothing waits %s", wait)
	}
}

// The person says the refusal is a removal: their word ends this device's tokens at once. With no exit to leave by, a
// removed member's device ends nothing until the person says to go direct, or the setting does; then the provider is
// reached from the device's own address.
func TestMemberRemovedWithNoExitGoesDirectOnThePersonsWord(t *testing.T) {
	ctx := testConnectContext(t)
	settings := sidecar.DefaultOauthSettings()
	world := newTestLeaving(t, ctx, settings, nil)
	connect := world.connect
	desktop := world.desktop.Lifecycle()
	noExit, err := sidecar.NewServiceEgress(&sidecar.ServiceEgressArgs{
		Dialer: &testNoExitDialer{ServiceEgressDialer: connect.google.Egress()}, RootCAs: connect.google.RootCAs(), Clock: connect.world.Clock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	connect.world.SetEgress(noExit)
	desktop.SetRefused(true)
	leaving, err := desktop.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed})
	if err != nil || !leaving.Pending || testLeavingOutcomes(leaving)["personal"][0] != "desktop failed" || len(testRevocationRequests(connect.google)) != 0 {
		t.Fatalf("with no exit: %+v %v", leaving, err)
	}
	leaving, err = desktop.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, Direct: true})
	if err != nil || leaving.Pending || testLeavingOutcomes(leaving)["personal"][0] != "desktop ended" {
		t.Fatalf("direct, on the person's word: %+v %v", leaving, err)
	}
	if windows := connect.google.Egress().Windows(); windows[len(windows)-1].Egress != sidecar.AclComputeEgressDirect {
		t.Fatalf("the revocation left by %+v", windows[len(windows)-1])
	}

	// the setting, on another device of the member
	settings.LeaveRevokeDirect = true
	phone := world.phone.Lifecycle()
	phone.RemoveMember()
	if wait := phone.Step(ctx); wait != 0 || !testGrant(t, connect.google, world.iosToken).Ended {
		t.Fatalf("direct, by the setting: waits %s", wait)
	}
}

// A dialer with no exits: auto and exits open no window, direct does.
type testNoExitDialer struct {
	sidecar.ServiceEgressDialer
}

// See sidecar.ServiceEgressDialer.
func (self *testNoExitDialer) Session(ctx context.Context, args *sidecar.ServiceEgressDialArgs) (sidecar.ServiceEgressDialSession, error) {
	if args.Egress != sidecar.AclComputeEgressDirect {
		return nil, sidecar.ErrServiceEgressUnavailable
	}
	return self.ServiceEgressDialer.Session(ctx, args)
}

// A calendar link that was removed is no longer listed to a leaving member.
func TestMemberLeaveListsNoRemovedLink(t *testing.T) {
	ctx := testConnectContext(t)
	world := newTestLeaving(t, ctx, nil, nil)
	phone := world.phone.Lifecycle()
	kept := slices.Contains(phone.NoteNames(), "link-"+world.link.String())
	if err := world.desktop.Lifecycle().Links.Remove(ctx, world.link, true); err != nil {
		t.Fatal(err)
	}
	phone.Step(ctx)
	if !kept || slices.Contains(phone.NoteNames(), "link-"+world.link.String()) {
		t.Fatalf("the removed link's view: %v", phone.NoteNames())
	}
	phone.RemoveMember()
	phone.Step(ctx)
	leaving, err := phone.Leave().Leaving(ctx)
	if err != nil || leaving == nil || len(leaving.Links) != 0 || len(leaving.Connections) != 2 {
		t.Fatalf("leaving: %+v %v", leaving, err)
	}
}

// A device revoked alone, its member standing, ends nothing at the provider: its copies, the links' views and its offers go.
func TestDeviceRevokedAloneEndsNothing(t *testing.T) {
	ctx := testConnectContext(t)
	world := newTestLeaving(t, ctx, nil, nil)
	connect := world.connect
	desktop := world.desktop.Lifecycle()
	connect.world.Revoke(connect.world.Device(nil), nil)
	desktop.Step(ctx)
	if len(testOffers(t, ctx, desktop)) == 0 || len(desktop.NoteNames()) == 0 {
		t.Fatal("nothing to lose before the revocation")
	}
	connect.world.Revoke(world.desktop, nil)
	desktop.RevokeSelf()
	if wait := desktop.Step(ctx); wait != 0 {
		t.Fatalf("a revoked device waits %s", wait)
	}
	for _, name := range desktop.NoteNames() {
		if name != "revocations-listed" {
			t.Fatalf("a revoked device keeps %s", name)
		}
	}
	if len(testRevocationRequests(connect.google)) != 0 || testGrant(t, connect.google, world.desktopToken).Ended {
		t.Fatal("a device revoked alone ended a token of its member's")
	}
	desktop.SetRefused(true)
	connect.world.Advance(sidecar.DefaultOauthSettings().LeaveRefusedHold * 2)
	if wait := desktop.Step(ctx); wait != 0 || len(testRevocationRequests(connect.google)) != 0 {
		t.Fatalf("a revoked device's refusal waits %s", wait)
	}
}
