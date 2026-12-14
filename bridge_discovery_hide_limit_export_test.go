//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What bridge_discovery_hide_limit_test.go, in sidecar_test, reaches of discovery's sealed settings and of the daemon's
// join of the listeners' labels with discovery's one hide set (QD-1585).

package sidecar

import (
	"io"
)

// Reads the sealed settings from store, as the first generation's Attach does.
func (self *BridgeDiscoveryComponent) LoadStateForTest(store SidecarStore) {
	self.loadState(store)
}

// The sealed settings' bytes as the component's store holds them.
func (self *BridgeDiscoveryComponent) SealedStateForTest() ([]byte, error) {
	store := func() SidecarStore {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.store
	}()
	reader, err := store.Open(bridgeDiscoveryStateName)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// The labels BindListenersDaemon binds component's host to: component's own labels, discovery's one hide set.
func NewListenersDaemonLabelsForTest(component *ListenersComponent, discovery *BridgeDiscoveryComponent) ListenersLabelStore {
	return &listenersDiscoveryLabels{own: component.ownLabels(), discovery: discovery}
}
