//go:build !ios_extension && !sidecar_http

// A member who leaves the network by their own act (DESIGN-COMPUTE §25.7's A member who leaves row as QD-1629 amends it,
// DESIGN F9; CONN-M13-09) on computetest.FakeOauthIssuer, a member's devices on the seal's test world, each with its
// connection lifecycle (oauth_lifecycle_export_test.go): the person's Leave disconnects each connection, the calendar links
// that name one with it, and lists the app passwords the other links hold; nothing else ends a connection as its member
// goes, a removal by others and a device's own revocation ending nothing at a provider.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A member's world for leaving: a desktop and an iPhone with one Google connection each uses, a Microsoft one, a calendar
// link naming the Google one, and an app password's calendar link; each device holds every token (QD-1659).
type testLeaving struct {
	connect      *testConnect
	desktop      *sidecar.ConnectDeviceForTest
	phone        *sidecar.ConnectDeviceForTest
	google       sidecar.Id
	microsoft    sidecar.Id
	desktopToken string
	iosToken     string
	naming       sidecar.Id
	caldav       sidecar.Id
}

// The world, the desktop's log log.
func newTestLeaving(t *testing.T, ctx context.Context, log sidecar.Logger) *testLeaving {
	t.Helper()
	connect := newTestConnect(t, nil)
	leaving := &testLeaving{
		connect: connect,
		desktop: connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Log: log}),
		phone:   connect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos}),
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
	desktop := leaving.desktop.Lifecycle()
	leaving.naming = testNamingLink(t, ctx, desktop, "calendar", leaving.google)
	link, err := desktop.Links.Save(ctx, &sidecar.CalendarLinkSaveArgs{
		Confirmed: true, Label: "own", Form: sidecar.CalendarLinkFormCaldav, Url: "https://caldav.icloud.example/dav/person/", Username: "person@mail.example",
		Secret: []byte(testLeavingAppPassword), Calendar: &sidecar.CalendarLinkCalendar{Name: "Own"}, Account: "https://caldav.icloud.example/dav/principals/person/", Writable: true, TimeZone: "Europe/Amsterdam",
	})
	if err != nil {
		t.Fatal(err)
	}
	leaving.caldav = link.RepoId
	connect.share(leaving.google, leaving.desktop, leaving.phone)
	connect.share(leaving.google, leaving.phone, leaving.desktop)
	connect.share(leaving.microsoft, leaving.desktop, leaving.phone)
	leaving.phone.Lifecycle()
	return leaving
}

// The link's app password, which no plan, result, note or log may hold.
const testLeavingAppPassword = "app-password-canary-7b21"

// How each connection's tokens would end, by label: each token's platform and how.
func testLeavingPlanned(plan *sidecar.ConnectionLeavePlan) map[string][]string {
	planned := map[string][]string{}
	for _, connection := range plan.Connections {
		texts := []string{}
		for _, token := range connection.Tokens {
			texts = append(texts, string(token.Platform)+" "+string(token.How))
		}
		planned[connection.Label] = texts
	}
	return planned
}

// The calendar links naming a connection that plan shows, which the person's confirmation lists.
func testLeavingNamingLinks(plan *sidecar.ConnectionLeavePlan) []sidecar.Id {
	repoIds := []sidecar.Id{}
	for _, connection := range plan.Connections {
		for _, link := range connection.Links {
			repoIds = append(repoIds, link.RepoId)
		}
	}
	return repoIds
}

// What became of each connection, by label: its tokens' platforms and outcomes, and its page where one is named.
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

// Fails on content that holds one of the world's credentials.
func testLeavingHoldsNoCredential(t *testing.T, world *testLeaving, content []byte) {
	t.Helper()
	for _, secret := range []string{world.desktopToken, world.iosToken, testLeavingAppPassword} {
		if bytes.Contains(content, []byte(secret)) {
			t.Fatalf("a credential is shown: %s", content)
		}
	}
}

// The person leaves: the plan shows each connection as its Disconnect would go, the link that names the Google one first,
// and the app password's link to revoke at its provider; the Leave ends both of Google's tokens, the desktop's and the
// iPhone's, through the connection's exit, names Microsoft's page, deletes both repos and the naming link, and lists the app
// password's link, which stays for the network's leave to take. The iPhone, learning of the removal, does nothing and keeps
// nothing (QD-1629). No plan, result, note or log line holds a credential.
func TestMemberLeaveDisconnectsEachConnection(t *testing.T) {
	ctx := testConnectContext(t)
	log := &sidecar.ServiceLogForTest{}
	world := newTestLeaving(t, ctx, log)
	connect := world.connect
	desktop, phone := world.desktop.Lifecycle(), world.phone.Lifecycle()

	plan, err := desktop.Leave().Plan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	planned := testLeavingPlanned(plan)
	if len(plan.Connections) != 2 || !slices.Equal(planned["personal"], []string{"desktop here", "ios here"}) || !slices.Equal(planned["microsoft"], []string{"any page"}) {
		t.Fatalf("the plan: %v", planned)
	}
	linkRepoIds := testLeavingNamingLinks(plan)
	if !slices.Equal(linkRepoIds, []sidecar.Id{world.naming}) {
		t.Fatalf("the plan's naming links: %v", linkRepoIds)
	}
	if len(plan.Links) != 1 || plan.Links[0].Link.RepoId != world.caldav || plan.Links[0].Reason != sidecar.CalendarReplaceReasonLeaving || plan.Links[0].Revoke == "" {
		t.Fatalf("the links to revoke: %+v", plan.Links)
	}

	exit := connect.world.Connection(world.google).Exit
	leaving, err := desktop.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, LinkRepoIds: linkRepoIds})
	if err != nil {
		t.Fatalf("leaving: %v", err)
	}
	outcomes := testLeavingOutcomes(leaving)
	if len(leaving.Connections) != 2 || !slices.Equal(outcomes["personal"], []string{"desktop ended", "ios ended"}) ||
		!slices.Equal(outcomes["microsoft"], []string{"any page", "https://myapps.microsoft.example"}) {
		t.Fatalf("leaving: %v", outcomes)
	}
	for _, disconnected := range leaving.Connections {
		if !disconnected.Deleted {
			t.Fatalf("%s stands", disconnected.Label)
		}
	}
	if len(leaving.Links) != 1 || leaving.Links[0].Link.RepoId != world.caldav || leaving.Links[0].Revoke == "" {
		t.Fatalf("the links to revoke: %+v", leaving.Links)
	}
	for _, repoId := range []sidecar.Id{world.google, world.microsoft, world.naming} {
		if !connect.world.Deleted(repoId) {
			t.Fatalf("%s stands", repoId)
		}
	}
	if connect.world.Deleted(world.caldav) {
		t.Fatal("the app password's link was removed")
	}
	if grant := testGrant(t, connect.google, world.desktopToken); !grant.Ended || grant.EndReason != computetest.FakeOauthGrantRevoked {
		t.Fatalf("the desktop's token: %+v", grant)
	}
	if grant := testGrant(t, connect.google, world.iosToken); !grant.Ended || len(testRevocationRequests(connect.google)) != 2 {
		t.Fatalf("the iPhone's token: %+v", grant)
	}
	if windows := connect.google.Egress().Windows(); exit == nil || windows[len(windows)-1].ClientId != exit.ClientId {
		t.Fatalf("the revocation left through %+v, the connection's exit being %+v", windows[len(windows)-1], exit)
	}

	// the iPhone learns of the removal, and does nothing
	connect.world.Revoke(world.phone, nil)
	phone.RemoveMember()
	phone.Step(ctx)
	if len(testRevocationRequests(connect.google)) != 2 {
		t.Fatal("the iPhone sent a revocation on learning of the removal")
	}
	for _, lifecycle := range []*sidecar.ConnectionLifecycleForTest{desktop, phone} {
		if names, events := lifecycle.NoteNames(), lifecycle.Events(); len(names) != 0 || len(events) != 0 {
			t.Fatalf("a leaving member's device keeps %v and raised %v", names, events)
		}
	}

	for _, shown := range []any{plan, leaving} {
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
}

// A calendar link naming a connection that the confirmation did not list refuses the Leave before anything ends. A token
// the provider did not end keeps its connection's repo and its link, its record removed and its tools off, every other
// connection gone on with; the person's next Leave takes up where it stopped, ending what is left.
func TestMemberLeaveKeepsWhatWasNotEnded(t *testing.T) {
	ctx := testConnectContext(t)
	world := newTestLeaving(t, ctx, nil)
	connect := world.connect
	desktop := world.desktop.Lifecycle()
	plan, err := desktop.Leave().Plan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	linkRepoIds := testLeavingNamingLinks(plan)

	since := testNamingLink(t, ctx, desktop, "since", world.microsoft)
	requests := len(connect.google.Requests())
	if _, err := desktop.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, LinkRepoIds: linkRepoIds}); !errors.Is(err, sidecar.ErrConnectionDisconnectChanged) {
		t.Fatalf("a link the confirmation did not list: %v", err)
	}
	if len(connect.google.Requests()) != requests || connect.world.Connection(world.google).State != sidecar.ConnectionStateActive ||
		connect.world.Connection(world.microsoft).State != sidecar.ConnectionStateActive || connect.world.Deleted(since) {
		t.Fatal("a refused Leave did something")
	}

	if _, err := desktop.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, RepoIds: []sidecar.Id{world.google},
		LinkRepoIds: append(slices.Clone(linkRepoIds), since)}); !errors.Is(err, sidecar.ErrConnectionDisconnectChanged) {
		t.Fatalf("a connection the confirmation did not list: %v", err)
	}
	if len(connect.google.Requests()) != requests || connect.world.Connection(world.google).State != sidecar.ConnectionStateActive {
		t.Fatal("a Leave refused for a connection did something")
	}

	linkRepoIds = append(linkRepoIds, since)
	connect.google.FailNext(&computetest.FakeOauthFailure{Endpoint: computetest.FakeOauthEndpointRevocation, Status: http.StatusServiceUnavailable})
	leaving, err := desktop.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, LinkRepoIds: linkRepoIds})
	if !errors.Is(err, sidecar.ErrConnectionNotRevoked) || leaving == nil || len(leaving.Connections) != 2 {
		t.Fatalf("a token the provider did not end: %+v %v", leaving, err)
	}
	deleted := map[string]bool{}
	for _, disconnected := range leaving.Connections {
		deleted[disconnected.Label] = disconnected.Deleted
	}
	if deleted["personal"] || !deleted["microsoft"] || connect.world.Deleted(world.google) || connect.world.Deleted(world.naming) ||
		!connect.world.Deleted(world.microsoft) || !connect.world.Deleted(since) {
		t.Fatalf("what went: %v", deleted)
	}
	if connection := connect.world.Connection(world.google); connection.State != sidecar.ConnectionStateRemoved {
		t.Fatalf("the kept connection is %s", connection.State)
	}

	leaving, err = desktop.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, LinkRepoIds: linkRepoIds})
	if err != nil || len(leaving.Connections) != 1 || !leaving.Connections[0].Deleted || !connect.world.Deleted(world.google) || !connect.world.Deleted(world.naming) {
		t.Fatalf("leaving again: %+v %v", leaving, err)
	}
	if !testGrant(t, connect.google, world.desktopToken).Ended || !testGrant(t, connect.google, world.iosToken).Ended {
		t.Fatal("a token of Google's stands")
	}
}

// Nothing but the person's own acts ends a connection (QD-1629): a device revoked alone, its member standing, ends nothing
// and is offered nothing; after the member's removal by others each device, learning of it, does nothing to a token, keeps
// nothing and raises nothing, and the person's acts are refused there. The tokens lapse unused at the provider.
func TestMemberRemovedEndsNothing(t *testing.T) {
	ctx := testConnectContext(t)
	world := newTestLeaving(t, ctx, nil)
	connect := world.connect
	desktop, phone := world.desktop.Lifecycle(), world.phone.Lifecycle()

	connect.world.Revoke(world.phone, nil)
	phone.RevokeSelf()
	phone.Step(ctx)
	if offers, err := phone.Replace().Offers(ctx); err == nil || len(offers) != 0 {
		t.Fatalf("a revoked device is offered %v: %v", offers, err)
	}

	connect.world.Revoke(world.desktop, nil)
	for _, lifecycle := range []*sidecar.ConnectionLifecycleForTest{desktop, phone} {
		lifecycle.RemoveMember()
		lifecycle.Step(ctx)
		if names, events := lifecycle.NoteNames(), lifecycle.Events(); len(names) != 0 || len(events) != 0 {
			t.Fatalf("a removed member's device keeps %v and raised %v", names, events)
		}
	}
	if len(testRevocationRequests(connect.google)) != 0 || testGrant(t, connect.google, world.desktopToken).Ended || testGrant(t, connect.google, world.iosToken).Ended {
		t.Fatal("a removal ended a token")
	}
	if _, err := desktop.Leave().Leave(ctx, &sidecar.ConnectionLeaveArgs{Origin: sidecar.SidecarActConfirmed, Anyway: true}); !errors.Is(err, sidecar.ErrConnectRefused) {
		t.Fatalf("a removed device's Leave: %v", err)
	}
	if _, err := desktop.Disconnect().Disconnect(ctx, &sidecar.ConnectionDisconnectRunArgs{Origin: sidecar.SidecarActConfirmed, RepoId: world.google, Anyway: true}); err == nil {
		t.Fatal("a removed device disconnected")
	}
	if connect.world.Deleted(world.google) || connect.world.Deleted(world.microsoft) || len(testRevocationRequests(connect.google)) != 0 {
		t.Fatal("a refused act did something")
	}
}
