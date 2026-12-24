//go:build !ios_extension && !sidecar_http && !js

// The windows an egress keeps (fetch_egress_kept.go; DESIGN-THIRD-PASS §53.6, finding D3): what is counted is links
// opened and closed, over fetch_egress_test.go's in-process exits.

package sidecar_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A session of egress kept for keep.
func testKeptSession(t *testing.T, egress *sidecar.SidecarEgress, keep sidecar.Id) *sidecar.SidecarEgressSession {
	t.Helper()
	session, err := egress.Session(t.Context(), &sidecar.SidecarEgressSessionArgs{Keep: &keep})
	if err != nil {
		t.Fatal(err)
	}
	return session
}

// Sessions for one Keep use one window, one after another and at once; another Keep's, one with no Keep and one that
// chooses a fresh exit never do. The window outlasts its last session by EgressWindowIdleTimeout, counted from the
// last, and never closes while one uses it.
func TestEgressKeptWindowOutlastsItsSessions(t *testing.T) {
	world := newTestEgressWorld(t)
	world.site("page.example", netip.MustParseAddr("192.0.2.80"), "a page")
	egress := world.egress(nil, nil)
	idleTimeout := egress.Settings().EgressWindowIdleTimeout
	run, otherRun := sidecar.NewId(), sidecar.NewId()
	for range 3 {
		session := testKeptSession(t, egress, run)
		response, err := world.client(session).Get("https://page.example/")
		if err != nil {
			t.Fatal(err)
		}
		if body, err := io.ReadAll(response.Body); err != nil || string(body) != "a page" {
			t.Fatalf("read %q, %v", body, err)
		}
		response.Body.Close()
		session.Close()
		world.clock.Advance(idleTimeout - time.Second)
	}
	if opened := world.links.openedLinks(); len(opened) != 1 || opened[0].isClosed() {
		t.Fatalf("three sessions for one run opened %d windows", len(opened))
	}
	first := testKeptSession(t, egress, run)
	second := testKeptSession(t, egress, run)
	testKeptSession(t, egress, otherRun).Close()
	for _, args := range []*sidecar.SidecarEgressSessionArgs{{}, {Keep: &run, Fresh: true}, {Keep: &run, Avoid: &otherRun}} {
		session, err := egress.Session(t.Context(), args)
		if err != nil {
			t.Fatal(err)
		}
		session.Close()
	}
	opened := world.links.openedLinks()
	if len(opened) != 5 {
		t.Fatalf("%d windows opened, not one more for each session that shares none", len(opened))
	}
	if opened[1].isClosed() || !opened[2].isClosed() || !opened[3].isClosed() || !opened[4].isClosed() {
		t.Errorf("the other run's window is kept, and one with no Keep ends with its session")
	}
	first.Close()
	world.clock.Advance(10 * idleTimeout)
	if opened[0].isClosed() || !opened[1].isClosed() {
		t.Fatal("a window closes unused, and never in use")
	}
	second.Close()
	world.clock.Advance(idleTimeout - time.Nanosecond)
	if opened[0].isClosed() {
		t.Fatal("the window closed early")
	}
	world.clock.Advance(time.Nanosecond)
	if !opened[0].isClosed() {
		t.Fatal("the window stayed open past its idle time")
	}
	testKeptSession(t, egress, run).Close()
	if count := len(world.links.openedLinks()); count != 6 {
		t.Errorf("%d windows opened after the kept one closed", count)
	}
}

// Sessions that ask at once wait for one opening. One that gives up leaves the others theirs, the first to ask too,
// and once all have, the opening ends and its place among the windows is free.
func TestEgressKeptWindowOpensOnce(t *testing.T) {
	world := newTestEgressWorld(t)
	world.links.held = make(chan struct{})
	egress := world.egress(func(settings *sidecar.FetchSettings) { settings.EgressWindowMaxCount = 1 }, nil)
	run := sidecar.NewId()
	type answer struct {
		session *sidecar.SidecarEgressSession
		err     error
	}
	ask := func(ctx context.Context, answers chan *answer) {
		session, err := egress.Session(ctx, &sidecar.SidecarEgressSessionArgs{Keep: &run})
		answers <- &answer{session: session, err: err}
	}
	firstCtx, leaveFirst := context.WithCancel(t.Context())
	defer leaveFirst()
	firstAnswers, answers := make(chan *answer, 1), make(chan *answer, 20)
	go ask(firstCtx, firstAnswers)
	sidecar.AwaitKeptEgressSessionsForTest(t, egress, run, 1)
	for range cap(answers) {
		go ask(t.Context(), answers)
	}
	sidecar.AwaitKeptEgressSessionsForTest(t, egress, run, 21)
	leaveFirst()
	if answer := <-firstAnswers; sidecar.SidecarEgressCodeOf(answer.err) != sidecar.SidecarEgressCodeTimeout {
		t.Fatalf("the one that gave up: %v", answer.err)
	}
	close(world.links.held)
	for range cap(answers) {
		answer := <-answers
		if answer.err != nil {
			t.Fatal(answer.err)
		}
		defer answer.session.Close()
	}
	if count := len(world.links.askedArgs()); count != 1 {
		t.Fatalf("%d windows opened for one run", count)
	}

	// all give up
	world = newTestEgressWorld(t)
	world.links.held = make(chan struct{})
	egress = world.egress(func(settings *sidecar.FetchSettings) { settings.EgressWindowMaxCount = 1 }, nil)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	for range 3 {
		go ask(ctx, answers)
	}
	sidecar.AwaitKeptEgressSessionsForTest(t, egress, run, 3)
	leave()
	for range 3 {
		if answer := <-answers; answer.err == nil {
			t.Fatal("a session for one that gave up")
		}
	}
	close(world.links.held)
	other := testKeptSession(t, egress, sidecar.NewId())
	defer other.Close()
	// a window that opened as they left closed before the next took its place
	opened := world.links.openedLinks()
	for index, link := range opened {
		if last := index == len(opened)-1; link.isClosed() == last {
			t.Errorf("window %d of %d: closed %t", index, len(opened), link.isClosed())
		}
	}
	if len(opened) == 0 || 2 < len(opened) {
		t.Errorf("%d windows opened", len(opened))
	}
}

// Each session over a kept window is held to the network's addresses and names as they read when it opened, and to the
// exit's own addresses the same way: one the exit doesn't answer is refused, and the next has another window.
func TestEgressKeptWindowChecksAreEachSessions(t *testing.T) {
	world := newTestEgressWorld(t)
	dialer := newTestEgressExitDialer(world)
	dialer.answer([]netip.Addr{netip.MustParseAddr("192.0.2.1")})
	egress := world.egress(nil, dialer)
	keep := sidecar.NewId()
	open := func() (*sidecar.SidecarEgressSession, error) {
		return egress.Session(t.Context(), &sidecar.SidecarEgressSessionArgs{Egress: sidecar.AclComputeEgressExits, Exit: "tag:exit", Keep: &keep})
	}
	resolve := func(session *sidecar.SidecarEgressSession, name string) string {
		_, err := session.Resolve(t.Context(), name)
		return string(sidecar.SidecarEgressCodeOf(err))
	}
	first, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if code := resolve(first, "192.0.2.1"); code != string(sidecar.SidecarEgressCodeAddressRefused) {
		t.Errorf("the exit's own address: %q", code)
	}
	// the network routes a subnet more, adds a name, and the exit moves
	world.network.stateLock.Lock()
	world.network.prefixes = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	world.network.suffixes = []string{"home.example"}
	world.network.stateLock.Unlock()
	dialer.answer([]netip.Addr{netip.MustParseAddr("192.0.2.2")})
	second, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if count := dialer.openCount(); count != 1 {
		t.Fatalf("%d windows opened", count)
	}
	for _, refused := range []string{"192.0.2.2", "198.51.100.7"} {
		if code := resolve(second, refused); code != string(sidecar.SidecarEgressCodeAddressRefused) {
			t.Errorf("%s in the second session: %q", refused, code)
		}
	}
	if code := resolve(second, "nas.home.example"); code != string(sidecar.SidecarEgressCodeNameRefused) {
		t.Errorf("a private name in the second session: %q", code)
	}
	if code := resolve(first, "192.0.2.2"); code != "" {
		t.Errorf("the first session is held to what it opened on: %q", code)
	}
	dialer.stateLock.Lock()
	dialer.answered = false
	dialer.stateLock.Unlock()
	if _, err := open(); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeExitUnknown {
		t.Fatalf("an exit that no longer answers: %v", err)
	}
	dialer.answer(nil)
	third, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if count := dialer.openCount(); count != 2 {
		t.Errorf("%d windows opened after the first's exit failed to answer", count)
	}
}

// A session pinned to the kept window's exit shares it. One that excludes that exit, or asks another country, opens the
// next, which later sessions share, and the first window closes with its last session.
func TestEgressKeptWindowReplaced(t *testing.T) {
	world := newTestEgressWorld(t)
	exitA, exitB := sidecar.NewId(), sidecar.NewId()
	world.links.exits = []sidecar.Id{exitA, exitB}
	egress := world.egress(nil, nil)
	keep := sidecar.NewId()
	open := func(args *sidecar.SidecarEgressSessionArgs) *sidecar.SidecarEgressSession {
		t.Helper()
		args.Keep = &keep
		session, err := egress.Session(t.Context(), args)
		if err != nil {
			t.Fatal(err)
		}
		return session
	}
	first := open(&sidecar.SidecarEgressSessionArgs{})
	open(&sidecar.SidecarEgressSessionArgs{ClientId: &exitA}).Close()
	if count := len(world.links.openedLinks()); count != 1 {
		t.Fatalf("a session pinned to the window's exit opened one of %d", count)
	}
	replaced := open(&sidecar.SidecarEgressSessionArgs{Exclude: []sidecar.Id{exitA}})
	defer replaced.Close()
	if clientId, _ := replaced.Exit(); clientId != exitB {
		t.Fatalf("the replacement leaves by %s", clientId)
	}
	open(&sidecar.SidecarEgressSessionArgs{ClientId: &exitB}).Close()
	opened := world.links.openedLinks()
	if len(opened) != 2 || opened[0].isClosed() {
		t.Fatalf("%d windows opened, the first in use still", len(opened))
	}
	first.Close()
	if !opened[0].isClosed() || opened[1].isClosed() {
		t.Error("the replaced window closes with its last session, its replacement stays")
	}
	world.links.stateLock.Lock()
	world.links.country = "CA"
	world.links.stateLock.Unlock()
	open(&sidecar.SidecarEgressSessionArgs{Country: "ca"}).Close()
	if count := len(world.links.openedLinks()); count != 3 {
		t.Errorf("a session that needs a country shared a window of any: %d opened", count)
	}
}

// A window a dial failed through carries no later session, so the next may leave by another exit.
func TestEgressKeptWindowFailedCarriesNoMore(t *testing.T) {
	world := newTestEgressWorld(t)
	egress := world.egress(nil, nil)
	keep := sidecar.NewId()
	first := testKeptSession(t, egress, keep)
	// an address the fake web has no site at
	if connection, err := first.DialPinned(t.Context(), "gone.example", 443, []netip.Addr{netip.MustParseAddr("192.0.2.99")}); err == nil {
		connection.Close()
		t.Fatal("a dial of no site answered")
	}
	second := testKeptSession(t, egress, keep)
	defer second.Close()
	opened := world.links.openedLinks()
	if len(opened) != 2 || opened[0].isClosed() {
		t.Fatalf("%d windows opened, the failed one in use still", len(opened))
	}
	first.Close()
	if !opened[0].isClosed() {
		t.Error("the failed window outlasted its session")
	}
}

// An unused window makes room for a call that waits for one, the longest unused first, and one in use as soon as its
// last session ends.
func TestEgressKeptWindowMakesRoom(t *testing.T) {
	world := newTestEgressWorld(t)
	egress := world.egress(func(settings *sidecar.FetchSettings) { settings.EgressWindowMaxCount = 2 }, nil)
	first, second, third, fourth := sidecar.NewId(), sidecar.NewId(), sidecar.NewId(), sidecar.NewId()
	testKeptSession(t, egress, first).Close()
	inUse := testKeptSession(t, egress, second)
	defer testKeptSession(t, egress, third).Close()
	opened := world.links.openedLinks()
	if len(opened) != 3 || !opened[0].isClosed() || opened[1].isClosed() {
		t.Fatalf("%d windows opened, and the unused one makes room", len(opened))
	}
	waited := make(chan error, 1)
	go func() {
		session, err := egress.Session(t.Context(), &sidecar.SidecarEgressSessionArgs{Keep: &fourth})
		if err == nil {
			session.Close()
		}
		waited <- err
	}()
	sidecar.AwaitEgressWindowsForTest(t, egress, 1)
	inUse.Close()
	if err := <-waited; err != nil {
		t.Fatalf("a call that waited for a window: %v", err)
	}
	if !opened[1].isClosed() {
		t.Error("a window stayed open unused while a call waited for one")
	}
}

// A session's end ends its connections, over a window that carries another's on; the egress's end ends the kept
// windows, used and unused.
func TestEgressKeptWindowSessionEndsItsConnections(t *testing.T) {
	world := newTestEgressWorld(t)
	addr := netip.MustParseAddr("192.0.2.80")
	world.site("page.example", addr, "a page")
	egress := world.egress(nil, nil)
	keep := sidecar.NewId()
	first, second := testKeptSession(t, egress, keep), testKeptSession(t, egress, keep)
	dial := func(session *sidecar.SidecarEgressSession) net.Conn {
		t.Helper()
		connection, err := session.DialPinned(t.Context(), "page.example", 443, []netip.Addr{addr})
		if err != nil {
			t.Fatal(err)
		}
		return connection
	}
	ended, open := dial(first), dial(second)
	first.Close()
	if _, err := ended.Write([]byte("x")); err == nil {
		t.Error("a connection outlasted its session")
	}
	if _, err := open.Write([]byte("x")); err != nil {
		t.Errorf("another session's connection: %v", err)
	}
	if _, err := first.Resolve(t.Context(), "page.example"); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a lookup of an ended session: %v", err)
	}
	testKeptSession(t, egress, sidecar.NewId()).Close()
	egress.Close()
	for index, link := range world.links.openedLinks() {
		if !link.isClosed() {
			t.Errorf("window %d outlasted the egress", index)
		}
	}
	if _, err := egress.Session(t.Context(), &sidecar.SidecarEgressSessionArgs{Keep: &keep}); sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeUnavailable {
		t.Errorf("a session of a closed egress: %v", err)
	}
}

// A call past the windows waits for one, and past half its time is refused as busy with when to try again.
func TestEgressWindowWaits(t *testing.T) {
	world := newTestEgressWorld(t)
	egress := world.egress(func(settings *sidecar.FetchSettings) { settings.EgressWindowMaxCount = 1 }, nil)
	first, err := egress.Session(t.Context(), &sidecar.SidecarEgressSessionArgs{})
	if err != nil {
		t.Fatal(err)
	}
	ask := func() chan error {
		answered := make(chan error, 1)
		go func() {
			session, err := egress.Session(t.Context(), &sidecar.SidecarEgressSessionArgs{})
			if err == nil {
				session.Close()
			}
			answered <- err
		}()
		sidecar.AwaitEgressWindowsForTest(t, egress, 1)
		return answered
	}
	answered := ask()
	world.clock.Advance(egress.Settings().EgressWindowOpenTimeout / 2)
	if err := <-answered; sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeBusy {
		t.Fatalf("past its time to wait: %v", err)
	}
	answered = ask()
	first.Close()
	if err := <-answered; err != nil {
		t.Fatalf("once a window closed: %v", err)
	}
}

// A model call shares no kept window and closes none (§53.7): with every window of its kind in use it waits for a model
// call to end, while a run's unused window stays kept, and past half its time it is refused.
func TestEgressModelCallLeavesKeptWindows(t *testing.T) {
	world := newTestEgressWorld(t)
	egress := world.egress(func(settings *sidecar.FetchSettings) {
		settings.EgressWindowMaxCount, settings.EgressModelWindowMaxCount = 1, 1
	}, nil)
	run := sidecar.NewId()
	testKeptSession(t, egress, run).Close()
	modelArgs := &sidecar.SidecarEgressSessionArgs{Keep: &run, Model: true}
	model, err := egress.Session(t.Context(), modelArgs)
	if err != nil {
		t.Fatal(err)
	}
	ask := func() chan error {
		answered := make(chan error, 1)
		go func() {
			session, err := egress.Session(t.Context(), modelArgs)
			if err == nil {
				session.Close()
			}
			answered <- err
		}()
		sidecar.AwaitEgressModelWindowsForTest(t, egress, 1)
		return answered
	}
	answered := ask()
	world.clock.Advance(egress.Settings().EgressWindowOpenTimeout / 2)
	if err := <-answered; sidecar.SidecarEgressCodeOf(err) != sidecar.SidecarEgressCodeBusy {
		t.Fatalf("a model call past its time to wait: %v", err)
	}
	answered = ask()
	if opened := world.links.openedLinks(); len(opened) != 2 || opened[0].isClosed() || opened[1].isClosed() {
		t.Fatalf("%d windows opened, the run's kept beside the model call's", len(opened))
	}
	model.Close()
	if err := <-answered; err != nil {
		t.Fatalf("a model call once another ended: %v", err)
	}
	testKeptSession(t, egress, run).Close()
	if opened := world.links.openedLinks(); len(opened) != 3 || opened[0].isClosed() || !opened[1].isClosed() || !opened[2].isClosed() {
		t.Fatalf("%d windows opened: the run's is kept through every model call, and a model call's ends with it", len(opened))
	}
}

// Fetches of one run leave through its one kept window, whichever agent makes them; another run's leave through their
// own, and one that is no run's through a window that ends with it.
func TestEgressKeptWindowIsOneRunsFetches(t *testing.T) {
	world := newTestEgressWorld(t)
	world.site("page.example", netip.MustParseAddr("192.0.2.80"), "a page")
	egress := world.egress(nil, nil)
	settings := sidecar.DefaultFetchSettings()
	settings.DeviceFetchSecondMaxCount = 1000
	client, err := sidecar.NewFetchClient(&sidecar.FetchClientArgs{Settings: settings, RootCAs: world.web.RootCAs(), Clock: world.clock})
	if err != nil {
		t.Fatal(err)
	}
	open := sidecar.SidecarEgressFetchOpener(egress, &sidecar.ComputeRoutePolicy{Enabled: true, Egress: sidecar.AclComputeEgressAuto})
	fetch := func(ctx context.Context) {
		t.Helper()
		page, err := client.GetOpening(ctx, "https://page.example/", open)
		if err != nil || page.Text != "a page" {
			t.Fatalf("a fetch read %+v, %v", page, err)
		}
	}
	run, otherRun := sidecar.NewId(), sidecar.NewId()
	for _, runId := range []sidecar.Id{run, run, otherRun, run, otherRun} {
		ctx, end := sidecar.DeviceCallContextForTest(t.Context(), sidecar.NewId(), runId, settings.FetchTimeout, world.clock)
		fetch(ctx)
		end()
	}
	opened := world.links.openedLinks()
	if len(opened) != 2 || opened[0].isClosed() || opened[1].isClosed() {
		t.Fatalf("two runs' fetches opened %d windows", len(opened))
	}
	fetch(t.Context())
	if opened := world.links.openedLinks(); len(opened) != 3 || !opened[2].isClosed() {
		t.Fatalf("a fetch of no run opened %d windows more", len(opened)-2)
	}
	world.clock.Advance(egress.Settings().EgressWindowIdleTimeout)
	if !opened[0].isClosed() || !opened[1].isClosed() {
		t.Error("the runs' windows stayed open past their idle time")
	}
}
