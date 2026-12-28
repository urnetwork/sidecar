//go:build !ios_extension && !sidecar_http && !js

// How a viewer learns that a device is there without a write (DESIGN-COMPUTE §26.8).

package sidecar_test

import (
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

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
