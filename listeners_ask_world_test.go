//go:build !ios_extension && !sidecar_http && !js

// The live ask end to end at one host and its viewers (LSTN-M13-12; DESIGN-COMPUTE §26.8, §19.1's M13a exit): a viewer
// refreshing another member's desktop gets its list at once over control-class contracts, with no own-view or hidden
// entry, while the desktop's own person's device gets both; a list the ask finds changed is written on the schedule;
// and the viewer's Refresh, RefreshOwn and Open ask whom §26.8 says, the own view only of the person's own devices.

package sidecar_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Whom a test's host answers and gives its own view, by asker.
type testListenersAskAuthority struct {
	stands  map[sidecar.Id]bool
	ownView map[sidecar.Id]bool
}

func (self *testListenersAskAuthority) Stands(askerId sidecar.Id, now time.Time) (bool, error) {
	return self.stands[askerId], nil
}

func (self *testListenersAskAuthority) SeesOwnView(askerId sidecar.Id, hostId sidecar.Id) bool {
	return self.ownView[askerId]
}

// The ports of a device's view's entries, its own-view ones apart.
func testListenersViewPorts(deviceView *sidecar.ListenersDeviceView) (listed []uint32, own []uint32) {
	listed, own = []uint32{}, []uint32{}
	for _, entry := range deviceView.Entries {
		if entry.Entry.GetOwnView() == protocol.ListenersOwnView_LISTENERS_OWN_VIEW_UNSPECIFIED {
			listed = append(listed, entry.Entry.GetPort())
		} else {
			own = append(own, entry.Entry.GetPort())
		}
	}
	return listed, own
}

// §19.1's exit case: Refresh asks another member's desktop, which has written no file yet, and gets its list at once,
// over control-class contracts both ways, with no own-view or hidden entry; the desktop's own person's laptop asking the
// same gets its loopback socket and its hidden entry too.
func TestListenersRefreshAsksAnotherMembersDesktopAtOnce(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{
		desktop: true,
		ack:     testListenersPersonAck,
		sockets: []*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 5432, "postgres"),
			testListenersProgramSocket("127.0.0.1", 6379, "redis-server"), testListenersProgramSocket("0.0.0.0", 8080, "node")},
	})
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	if err := world.component.Confirm(sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	if err := world.component.Hide(tcp, 8080); err != nil {
		t.Fatal(err)
	}
	world.sync()

	member, otherMember := sidecar.NewId(), sidecar.NewId()
	phone, laptop := sidecar.NewId(), sidecar.NewId()
	server, err := sidecar.NewListenersAskServer(&sidecar.ListenersAskServerArgs{
		HostId:    func() (sidecar.Id, bool) { return world.sidecarId, true },
		Dump:      world.component.DumpNow,
		Authority: &testListenersAskAuthority{stands: map[sidecar.Id]bool{phone: true, laptop: true}, ownView: map[sidecar.Id]bool{laptop: true}},
		Settings:  world.settings,
		Clock:     world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	net := sidecar.NewListenersAskNetForTest(t, world.sidecarId, server)
	desktop := &sidecar.ListenersViewDevice{SidecarId: world.sidecarId, ClientName: "desktop", PrivateName: "desktop.net.ur.example",
		MemberId: otherMember, Address: netip.MustParseAddr("100.64.0.4")}
	viewerOf := func(viewerId sidecar.Id, viewerMember sidecar.Id, name string) *sidecar.ListenersViewer {
		t.Helper()
		viewer, err := sidecar.NewListenersViewer(&sidecar.ListenersViewerArgs{
			ViewerId: func() (sidecar.Id, bool) { return viewerId, true },
			Settings: world.settings,
			Clock:    world.clock,
			Network: &testListenersViewNetwork{config: &sidecar.ListenersViewConfig{
				ViewerMemberId: viewerMember,
				Zone:           "net.ur.example",
				Devices: []*sidecar.ListenersViewDevice{desktop, {SidecarId: viewerId, ClientName: name, MemberId: viewerMember,
					Address: netip.MustParseAddr("100.64.0.2")}},
			}},
			// the desktop has written no file yet: what the viewer shows comes by the ask alone
			Files: newTestListenersViewFiles(),
			Ask:   net.Asker(viewerId),
		})
		if err != nil {
			t.Fatal(err)
		}
		return viewer
	}

	// another member's phone
	world.advanceTo(world.clock.Now().Add(world.settings.DumpMinInterval))
	phoneViewer := viewerOf(phone, member, "phone")
	if err := phoneViewer.Refresh(t.Context(), world.sidecarId); err != nil {
		t.Fatalf("the phone's refresh: %v", err)
	}
	view, err := phoneViewer.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	desktopView := testListenersDeviceIn(t, view, desktop)
	if listed, own := testListenersViewPorts(desktopView); !desktopView.Listed || !slices.Equal(listed, []uint32{5432}) || len(own) != 0 {
		t.Fatalf("the phone sees %v and own view %v (listed %t)", listed, own, desktopView.Listed)
	}
	if desktopView.Withheld != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED || desktopView.Badge.Kind == sidecar.ListenersBadgeOffline ||
		desktopView.Badge.Kind == sidecar.ListenersBadgeWaiting || time.Minute <= desktopView.Age {
		t.Errorf("the desktop's view: %+v", desktopView)
	}
	if endpoint := desktopView.Entries[0].Endpoint; endpoint != "100.64.0.4:5432" {
		t.Errorf("the entry's endpoint %q, the config's address", endpoint)
	}

	// the desktop's own person's laptop asks for its own view, and gets it
	world.advanceTo(world.clock.Now().Add(world.settings.DumpMinInterval))
	laptopViewer := viewerOf(laptop, otherMember, "laptop")
	if err := laptopViewer.Refresh(t.Context(), world.sidecarId); err != nil {
		t.Fatalf("the laptop's refresh: %v", err)
	}
	view, err = laptopViewer.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	listed, own := testListenersViewPorts(testListenersDeviceIn(t, view, desktop))
	slices.Sort(own)
	if !slices.Equal(listed, []uint32{5432}) || !slices.Equal(own, []uint32{6379, 8080}) {
		t.Fatalf("the laptop sees %v and own view %v", listed, own)
	}
	if counts := server.Counts(); counts.Dumped != 2 || counts.OwnViews != 1 || counts.Refused != 0 {
		t.Errorf("the host's counts %+v", counts)
	}
}

// A list an ask finds changed is answered at once and written on the publisher's schedule: the hook takes the addition
// only with that write.
func TestListenersAskWritesAChangedListOnTheSchedule(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{
		desktop: true,
		ack:     testListenersPersonAck,
		sockets: []*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 5432, "postgres")},
	})
	start := world.clock.Now()
	world.expect("write")
	if err := world.component.Confirm(sidecar.SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.expectClaim()
	// the confirmation's build is taken at the clock's start, before the clock moves
	world.sync()
	world.advanceTo(start.Add(world.settings.PublishMinInterval))
	world.expect("write")
	world.expect("set")

	asker := sidecar.NewId()
	server, err := sidecar.NewListenersAskServer(&sidecar.ListenersAskServerArgs{
		HostId:    func() (sidecar.Id, bool) { return world.sidecarId, true },
		Dump:      world.component.DumpNow,
		Authority: &testListenersAskAuthority{stands: map[sidecar.Id]bool{asker: true}},
		Settings:  world.settings,
		Clock:     world.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	net := sidecar.NewListenersAskNetForTest(t, world.sidecarId, server)
	world.discoverer.set([]*sidecar.ListenersSocket{testListenersProgramSocket("0.0.0.0", 5432, "postgres"),
		testListenersProgramSocket("0.0.0.0", 8080, "node")}, nil)
	// past the poll's least interval since its last dump, so the ask's dumps at once
	world.advanceTo(world.clock.Now().Add(world.settings.DumpMinInterval))
	asked := world.clock.Now()
	result, err := net.Asker(asker).Ask(t.Context(), world.sidecarId, false)
	if err != nil {
		t.Fatal(err)
	}
	file, err := sidecar.ParseListenersFile(result.GetFile(), world.sidecarId, world.settings)
	if err != nil || !slices.Equal(testListenersFilePorts(file), []uint32{5432, 8080}) {
		t.Fatalf("the answer at once: %v %v", file, err)
	}
	// nothing is written, and the hook takes nothing, before the schedule's minute since the last write
	world.sync()
	world.expectNothing(2)
	world.advanceTo(asked.Add(world.settings.PublishMinInterval))
	if write := world.expect("write"); !slices.Equal(testListenersFilePorts(write.file), []uint32{5432, 8080}) {
		t.Fatalf("the write after the ask: %v", write.file)
	}
	if set := world.expect("set"); !slices.Equal(set.ports, testListenersTcpPorts(5432, 8080)) {
		t.Fatalf("the hook took %v", set.ports)
	}
}

// One ask a test's asker saw.
type testListenersAsked struct {
	hostId  sidecar.Id
	ownView bool
}

// A viewer's asker in a test: each ask logged, then answered with a file for the host listing port, and an own-view
// loopback entry where the own view was asked; or refused for a host in refuse.
type testListenersFakeAsker struct {
	t        *testing.T
	settings *sidecar.ListenersSettings
	updated  time.Time
	asks     chan testListenersAsked

	stateLock sync.Mutex
	refuse    map[sidecar.Id]bool
}

func (self *testListenersFakeAsker) Ask(ctx context.Context, hostId sidecar.Id, includeOwnView bool) (*protocol.ListenersResult, error) {
	self.asks <- testListenersAsked{hostId: hostId, ownView: includeOwnView}
	refused := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.refuse[hostId]
	}()
	if refused {
		return nil, errors.New("the host did not answer")
	}
	data, err := sidecar.MarshalListenersFile(&protocol.ListenersFile{V: sidecar.ListenersFileVersion, Sidecar: hostId.Bytes(),
		Updated: self.updated.UnixMilli(), Entries: []*protocol.ListenersEntry{testListenersViewSocket(3000, "node")}}, self.settings)
	if err != nil {
		self.t.Error(err)
		return nil, err
	}
	result := &protocol.ListenersResult{File: data}
	if includeOwnView {
		result.OwnViewEntries = []*protocol.ListenersEntry{{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET,
			Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 9229, Bind: "127.0.0.1", Desc: "node",
			DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM, OwnView: protocol.ListenersOwnView_LISTENERS_OWN_VIEW_LOOPBACK}}
	}
	return result, nil
}

// The viewer world's viewer again with asker and a dump of its own counted, the world's server sponsored by its member.
func testListenersAskingViewer(t *testing.T, world *testListenersViewWorld, asker sidecar.ListenersAsker, dumps *int) *sidecar.ListenersViewer {
	t.Helper()
	world.server.SponsorId = world.member
	viewer, err := sidecar.NewListenersViewer(&sidecar.ListenersViewerArgs{
		ViewerId: func() (sidecar.Id, bool) { return world.phone.SidecarId, true },
		Settings: world.settings,
		Clock:    world.clock,
		Network:  world.network,
		Files:    world.files,
		Ask:      asker,
		DumpOwn: func(ctx context.Context) error {
			*dumps += 1
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return viewer
}

// The next ask, which a bounded wait must see.
func testListenersNextAsk(t *testing.T, asks chan testListenersAsked) testListenersAsked {
	t.Helper()
	select {
	case asked := <-asks:
		return asked
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		t.Fatal("no ask")
		return testListenersAsked{}
	}
}

// A list's time is written to the minute, so a Refresh in the minute of the host's last write must still show what the
// host answered, whether or not the viewer had read that write; and a write of the same minute that lands after the
// answer, such as a hide, stands over it.
func TestListenersViewerRefreshShowsTheAnswerOfTheLastWritesMinute(t *testing.T) {
	world := newTestListenersViewWorld(t)
	minute := world.clock.Now().Truncate(time.Minute)
	asker := &testListenersFakeAsker{t: t, settings: world.settings, updated: minute.Add(20 * time.Second), asks: make(chan testListenersAsked, 16)}
	dumps := 0
	viewer := testListenersAskingViewer(t, world, asker, &dumps)
	requireListed := func(when string, ports ...uint32) {
		t.Helper()
		view, err := viewer.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if listed, _ := testListenersViewPorts(testListenersDeviceIn(t, view, world.desktop)); !slices.Equal(listed, ports) {
			t.Fatalf("%s the desktop lists %v, want %v", when, listed, ports)
		}
	}
	write := func(at time.Time, entries ...*protocol.ListenersEntry) {
		world.files.write(world.desktop.SidecarId, world.desktop.SidecarId, world.file(world.desktop, at, 0, entries...))
	}

	write(minute.Add(10*time.Second), testListenersViewSocket(3000, "node"), testListenersViewSocket(5432, "postgres"))
	if err := viewer.Refresh(t.Context(), world.desktop.SidecarId); err != nil {
		t.Fatal(err)
	}
	requireListed("after a Refresh by a viewer that had not read the write,", 3000)
	write(minute.Add(30*time.Second), testListenersViewSocket(8080, "docs"))
	requireListed("once a later write of the minute landed,", 8080)
	if err := viewer.Refresh(t.Context(), world.desktop.SidecarId); err != nil {
		t.Fatal(err)
	}
	requireListed("after another Refresh,", 3000)
}

// §26.8's Refresh: one device asked, its own view too only where it is another of the viewer's person's devices or a
// tagged one they sponsor; a refresh of this device dumps its own tables; a device the config does not hold is not
// found; with no asker none is sent.
func TestListenersViewerRefreshAsksTheOwnViewOfThePersonsDevicesAlone(t *testing.T) {
	world := newTestListenersViewWorld(t)
	asker := &testListenersFakeAsker{t: t, settings: world.settings, updated: world.clock.Now(), asks: make(chan testListenersAsked, 16)}
	dumps := 0
	viewer := testListenersAskingViewer(t, world, asker, &dumps)
	for _, c := range []struct {
		device  *sidecar.ListenersViewDevice
		ownView bool
	}{
		{device: world.laptop, ownView: true},
		{device: world.desktop},
		{device: world.server, ownView: true},
		{device: world.nowhere},
	} {
		if err := viewer.Refresh(t.Context(), c.device.SidecarId); err != nil {
			t.Fatalf("%s: %v", c.device.ClientName, err)
		}
		if asked := testListenersNextAsk(t, asker.asks); asked.hostId != c.device.SidecarId || asked.ownView != c.ownView {
			t.Errorf("%s asked %+v, want own view %t", c.device.ClientName, asked, c.ownView)
		}
	}
	view, err := viewer.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if listed, own := testListenersViewPorts(testListenersDeviceIn(t, view, world.laptop)); !slices.Equal(listed, []uint32{3000}) || !slices.Equal(own, []uint32{9229}) {
		t.Errorf("the laptop's view after its refresh: %v %v", listed, own)
	}
	if listed, own := testListenersViewPorts(testListenersDeviceIn(t, view, world.desktop)); !slices.Equal(listed, []uint32{3000}) || len(own) != 0 {
		t.Errorf("the desktop's view after its refresh: %v %v", listed, own)
	}
	// this device's refresh dumps its own tables, and asks no one
	if err := viewer.Refresh(t.Context(), world.phone.SidecarId); err != nil || dumps != 1 {
		t.Errorf("this device's refresh: %v, %d dumps", err, dumps)
	}
	if err := viewer.Refresh(t.Context(), sidecar.NewId()); !errors.Is(err, sidecar.ErrListenersDeviceNotFound) {
		t.Errorf("a device the config does not hold: %v", err)
	}
	select {
	case asked := <-asker.asks:
		t.Errorf("asked %+v", asked)
	default:
	}
	unwired := testListenersAskingViewer(t, world, nil, &dumps)
	if err := unwired.Refresh(t.Context(), world.laptop.SidecarId); !errors.Is(err, sidecar.ErrListenersAskUnavailable) {
		t.Errorf("no asker: %v", err)
	}
}

// §26.8's opening ask: opening a view asks every other device of the viewer's person live, with its own view, in the
// background, and calls the view once the answers are taken; a host that does not answer leaves the rest standing.
func TestListenersViewerOpenAsksThePersonsOtherDevices(t *testing.T) {
	world := newTestListenersViewWorld(t)
	asker := &testListenersFakeAsker{t: t, settings: world.settings, updated: world.clock.Now(), asks: make(chan testListenersAsked, 16)}
	dumps := 0
	// a second device of the person's that does not answer
	tablet := &sidecar.ListenersViewDevice{SidecarId: sidecar.NewId(), ClientName: "tablet", MemberId: world.member,
		Address: netip.MustParseAddr("100.64.0.6")}
	world.network.config.Devices = append(world.network.config.Devices, tablet)
	asker.refuse = map[sidecar.Id]bool{tablet.SidecarId: true}
	viewer := testListenersAskingViewer(t, world, asker, &dumps)
	changed := make(chan struct{}, 16)
	closeView, err := viewer.Open(func() { changed <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	defer closeView()
	asked := []testListenersAsked{testListenersNextAsk(t, asker.asks), testListenersNextAsk(t, asker.asks)}
	slices.SortFunc(asked, func(a testListenersAsked, b testListenersAsked) int { return a.hostId.Cmp(b.hostId) })
	want := []testListenersAsked{{hostId: world.laptop.SidecarId, ownView: true}, {hostId: tablet.SidecarId, ownView: true}}
	slices.SortFunc(want, func(a testListenersAsked, b testListenersAsked) int { return a.hostId.Cmp(b.hostId) })
	if !slices.Equal(asked, want) {
		t.Fatalf("asked %+v, want %+v", asked, want)
	}
	select {
	case <-changed:
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		t.Fatal("the view was not called after the answers")
	}
	view, err := viewer.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, own := testListenersViewPorts(testListenersDeviceIn(t, view, world.laptop)); !slices.Equal(own, []uint32{9229}) {
		t.Errorf("the laptop's own view after the opening ask: %v", own)
	}
	// nobody else was asked: not another member's device, not a tagged one, not this device
	select {
	case extra := <-asker.asks:
		t.Errorf("asked %+v", extra)
	default:
	}
}

// RefreshOwn asks the person's other devices side by side and joins each failure, taking the answers that came; a
// tagged viewer has no person, and asks no one.
func TestListenersViewerRefreshOwnJoinsFailures(t *testing.T) {
	world := newTestListenersViewWorld(t)
	asker := &testListenersFakeAsker{t: t, settings: world.settings, updated: world.clock.Now(), asks: make(chan testListenersAsked, 16),
		refuse: map[sidecar.Id]bool{world.laptop.SidecarId: true}}
	dumps := 0
	viewer := testListenersAskingViewer(t, world, asker, &dumps)
	if err := viewer.RefreshOwn(t.Context()); err == nil {
		t.Fatal("a refused ask was not reported")
	}
	if asked := testListenersNextAsk(t, asker.asks); asked.hostId != world.laptop.SidecarId || !asked.ownView {
		t.Errorf("asked %+v", asked)
	}
	world.network.config.ViewerMemberId = sidecar.Id{}
	if err := viewer.RefreshOwn(t.Context()); err != nil {
		t.Errorf("a tagged viewer's RefreshOwn: %v", err)
	}
	select {
	case asked := <-asker.asks:
		t.Errorf("a tagged viewer asked %+v", asked)
	default:
	}
}
