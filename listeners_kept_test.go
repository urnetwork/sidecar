//go:build !ios_extension && !sidecar_http && !js

// The publisher's pace while its repo keeps every version, and how a viewer learns that a device is there without a
// write (DESIGN-COMPUTE §26.6's When, §26.8).

package sidecar_test

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What one kept write stores at most: the signed statement, the file's version and its parents' (ListenersSettings).
const testListenersKeptWriteByteCount = 7 * 1024

// Moves the world on by step with its maps at ports, and takes what that did; the writes it began.
func (self *testListenersWorld) stepChanged(step time.Duration, ports ...uint32) uint64 {
	self.t.Helper()
	before := self.component.PublishCounts().Writes
	self.setMaps(ports...)
	self.advanceTo(self.clock.Now().Add(step))
	begun := self.component.PublishCounts().Writes - before
	if begun != 0 {
		self.settle()
		self.sync()
	}
	for {
		select {
		case <-self.events:
			continue
		default:
		}
		return begun
	}
}

// A device whose ports change every 5 minutes for 10 days: kept, a month of its writes stays under 5 MB; with only the
// newest version there, every change is written.
func TestListenersPublishKeepsAMonthOfChangesUnderFiveMegabytes(t *testing.T) {
	const step, dayStepCount = 5 * time.Minute, 24 * 12
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	world.files.keep(true)
	days := []uint64{}
	for day := range 10 {
		count := uint64(0)
		for index := range dayStepCount {
			count += world.stepChanged(step, uint32(3000+(day*dayStepCount+index)%2))
		}
		days = append(days, count)
	}
	month := days[0] + 29*slices.Max(days[1:])
	if month*testListenersKeptWriteByteCount >= 5_000_000 || days[0] < uint64(world.settings.PublishKeptDayCount) {
		t.Fatalf("the days' writes %v make %d in a month, %d bytes", days, month, month*testListenersKeptWriteByteCount)
	}

	world.files.keep(false)
	count := uint64(0)
	for index := range dayStepCount {
		count += world.stepChanged(step, uint32(3000+index%2))
	}
	if count != dayStepCount {
		t.Fatalf("with one version there, %d of %d changes were written", count, dayStepCount)
	}
}

// A hide goes out at once, however many lists the day holds already.
func TestListenersPublishWritesAHideAtOnceWhileListsAreKept(t *testing.T) {
	world := newTestListenersWorld(t, &testListenersDevice{ack: testListenersPersonAck})
	world.files.keep(true)
	for index := range world.settings.PublishKeptDayCount {
		if begun := world.stepChanged(2*time.Minute, 8000, uint32(9000+index%2)); begun != 1 {
			t.Fatalf("change %d began %d writes", index, begun)
		}
	}
	if begun := world.stepChanged(2*time.Minute, 8000, 9100); begun != 0 {
		t.Fatalf("a change past the day's lists began %d writes", begun)
	}
	if err := world.component.Hide(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 8000); err != nil {
		t.Fatal(err)
	}
	for {
		event := world.next()
		if event.kind != "write" {
			continue
		}
		if !slices.Equal(testListenersFilePorts(event.file), []uint32{9100}) {
			t.Fatalf("the hide's write: %v", event.file)
		}
		return
	}
}

// A list as old as its last change says nothing of its device: ListSeen asks each device whose list is past half of
// OfflineAge, whoever's it is, for the list alone, and shows the one that answers as there and the other as offline.
// Each is asked once a SeenAskInterval at most, and one that answered not again while its answer is young.
func TestListenersViewAsksWhetherTheDeviceOfAnOldListIsThere(t *testing.T) {
	world := newTestListenersViewWorld(t)
	written := world.clock.Now().Truncate(time.Minute)
	for _, device := range []*sidecar.ListenersViewDevice{world.desktop, world.server} {
		world.files.write(device.SidecarId, device.SidecarId, world.file(device, written, 0, testListenersViewSocket(3000, "node")))
	}
	world.clock.Advance(72 * time.Hour)
	asker := &testListenersFakeAsker{t: t, settings: world.settings, updated: world.clock.Now(), asks: make(chan testListenersAsked, 16),
		refuse: map[sidecar.Id]bool{world.server.SidecarId: true}}
	dumps := 0
	viewer := testListenersAskingViewer(t, world, asker, &dumps)
	requireAsked := func(when string, want ...sidecar.Id) {
		t.Helper()
		asked := []sidecar.Id{}
		for {
			select {
			case ask := <-asker.asks:
				if ask.ownView && ask.hostId != world.server.SidecarId {
					t.Fatalf("%s: another member's device was asked its own view", when)
				}
				asked = append(asked, ask.hostId)
				continue
			default:
			}
			break
		}
		slices.SortFunc(asked, sidecar.Id.Cmp)
		slices.SortFunc(want, sidecar.Id.Cmp)
		if !slices.Equal(asked, want) {
			t.Fatalf("%s: asked %v, want %v", when, asked, want)
		}
	}
	requireShown := func(when string) {
		t.Helper()
		view, err := viewer.ListSeen(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if desktop := testListenersDeviceIn(t, view, world.desktop); desktop.Badge.Kind == sidecar.ListenersBadgeOffline || world.settings.OfflineAge < desktop.Age {
			t.Fatalf("%s: the device that answers shows %+v", when, desktop)
		}
		if server := testListenersDeviceIn(t, view, world.server); server.Badge.Kind != sidecar.ListenersBadgeOffline {
			t.Fatalf("%s: the device that doesn't answer shows %+v", when, server)
		}
	}
	requireShown("at first")
	requireAsked("at first", world.desktop.SidecarId, world.server.SidecarId)
	requireShown("at once again")
	requireAsked("at once again")
	world.clock.Advance(world.settings.SeenAskInterval)
	requireShown("an interval later")
	requireAsked("an interval later", world.server.SidecarId)
}

// While a view is open List asks in the background and the view is called; with none open it asks nobody.
func TestListenersViewAsksInTheBackgroundOnlyWhileOpen(t *testing.T) {
	world := newTestListenersViewWorld(t)
	written := world.clock.Now().Truncate(time.Minute)
	world.files.write(world.desktop.SidecarId, world.desktop.SidecarId, world.file(world.desktop, written, 0, testListenersViewSocket(3000, "node")))
	world.clock.Advance(72 * time.Hour)
	asker := &testListenersFakeAsker{t: t, settings: world.settings, updated: world.clock.Now(), asks: make(chan testListenersAsked, 16),
		refuse: map[sidecar.Id]bool{world.laptop.SidecarId: true}}
	dumps := 0
	viewer := testListenersAskingViewer(t, world, asker, &dumps)
	if _, err := viewer.List(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case ask := <-asker.asks:
		t.Fatalf("with no view open %+v was asked", ask)
	default:
	}
	changed := make(chan struct{}, 16)
	closeView, err := viewer.Open(func() { changed <- struct{}{} })
	if err != nil {
		t.Fatal(err)
	}
	defer closeView()
	if _, err := viewer.List(t.Context()); err != nil {
		t.Fatal(err)
	}
	for testListenersNextAsk(t, asker.asks).hostId != world.desktop.SidecarId {
		// the opening's own ask of the person's laptop
	}
	select {
	case <-changed:
	case <-time.After(sidecar.ScaledForTest(30 * time.Second)):
		t.Fatal("the view was not called after the answer")
	}
	view, err := viewer.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if desktop := testListenersDeviceIn(t, view, world.desktop); desktop.Badge.Kind == sidecar.ListenersBadgeOffline {
		t.Fatalf("the device that answered shows %+v", desktop)
	}
}
