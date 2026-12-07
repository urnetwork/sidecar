//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestListenersSupportLogDistinguishesJoinedDiscoveryHides(t *testing.T) {
	const hidden = protocol.ListenersWithheld_LISTENERS_WITHHELD_HIDDEN
	newHost := func(t *testing.T) (*SupportLog, *BridgeDiscoveryComponent, *testListenersSupportHost) {
		t.Helper()
		log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
		discovery, _, _ := newTestListenersDiscovery(t, false)
		host := newTestListenersSupportHost(t, log, false, func(own *ListenersLabels) ListenersLabelStore {
			return &listenersDiscoveryLabels{own: own, discovery: discovery}
		})
		return log, discovery, host
	}

	t.Run("unread and corrupt", func(t *testing.T) {
		log, discovery, host := newHost(t)
		host.clock.advance(host.settings.PublishDelay)
		host.sync()
		publication := host.component.currentBinding().publisher.Current()
		if publication.ready || publication.withheld() != hidden || host.component.PublishCounts().Writes != 0 {
			t.Fatal("an unread Discovery hide set must hold all writes")
		}
		assertListenersSupportEvents(t, log)

		store := newDiscoveryTestStore()
		writer, err := store.Create(bridgeDiscoveryStateName)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		if _, err := writer.Write([]byte("corrupt sealed settings")); err != nil {
			t.Fatal(err)
		}
		if err := writer.Commit(); err != nil {
			t.Fatal(err)
		}
		discovery.loadState(store)
		file := host.nextWrite(0)
		if file.GetWithheld() != hidden || len(file.GetEntries()) != 0 {
			t.Fatal("a corrupt Discovery hide set must write a withheld file with no entries")
		}
		host.finishWrite(nil)
		assertListenersSupportEvents(t, log)

		labels := host.component.currentBinding().labels.(*listenersDiscoveryLabels)
		if err := labels.own.SetDeviceHidden(true); err != nil {
			t.Fatal(err)
		}
		host.sync()
		assertListenersSupportEvents(t, log, "withheld_hidden")
	})

	t.Run("in-memory hide", func(t *testing.T) {
		log, discovery, host := newHost(t)
		discovery.loadState(nil)
		if err := discovery.Set(DaemonBridgeDiscoveryHide, DaemonBridgeDiscoveryDevice, false); err != nil {
			t.Fatal(err)
		}
		file := host.nextWrite(host.settings.PublishDelay)
		if file.GetWithheld() != hidden || len(file.GetEntries()) != 0 {
			t.Fatal("an in-memory Discovery device hide must withhold the list")
		}
		host.finishWrite(nil)
		assertListenersSupportEvents(t, log)
	})

	t.Run("verified visible and hidden", func(t *testing.T) {
		log, discovery, host := newHost(t)
		discovery.loadState(newDiscoveryTestStore())
		host.sync()
		file := host.nextWrite(host.settings.PublishDelay)
		if file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED || len(file.GetEntries()) == 0 {
			t.Fatal("a verified visible set must allow the listeners list")
		}
		host.finishWrite(nil)
		assertListenersSupportEvents(t, log, "published")

		if err := discovery.Set(DaemonBridgeDiscoveryHide, DaemonBridgeDiscoveryDevice, false); err != nil {
			t.Fatal(err)
		}
		file = host.nextWrite(0)
		if file.GetWithheld() != hidden || len(file.GetEntries()) != 0 {
			t.Fatal("a committed Discovery device hide must withhold the list")
		}
		host.finishWrite(nil)
		host.sync()
		assertListenersSupportEvents(t, log, "published", "withheld_hidden")
	})
}
