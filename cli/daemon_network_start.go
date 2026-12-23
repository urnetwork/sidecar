// ur daemon's side of a network's start by a desktop app (INTEGRATION.md START-1; owner decision 1148): it registers the
// core's network.start, and says in status where each network stands, which is all an app reads of it.

package main

import (
	"encoding/hex"

	"github.com/urnetwork/sidecar"
)

const (
	// urNetworkStatus.NetworkStart where the network's log stands and this device has nothing left to do for its start.
	// The core's own values are "", which says that the log was not read yet, absent, asked and return.
	urNetworkStarted = "started"
	// urNetworkStatus.RecoveryKeyHash where the person is known to have no recovery code.
	urRecoveryKeyNone = "none"
	// urNetworkStatus.NetworkStartStore: where the network's first record would go.
	urNetworkStoreHosted = "hosted"
	urNetworkStoreOwn    = "own"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		network, ok := target.(*urDaemonNetwork)
		if !ok || network.daemon == nil {
			return nil
		}
		return []*sidecar.DaemonMethod{network.daemon.NetworkStartMethod()}
	})
}

// Says where running's network stands, for an app's set-up page: ids, a hash of a public key and words, nothing secret.
func (self *urNetworkStatus) setNetworkStart(running *sidecar.Sidecar) {
	self.NetworkStart, self.OnlyDevice = string(running.NetworkStart()), string(running.OnlyDevice())
	self.NetworkStartRefused = running.NetworkStartRefused()
	if self.NetworkStart == "" {
		if _, err := running.Anchor(); err == nil {
			self.NetworkStart = urNetworkStarted
		}
	}
	if starterId, ok := running.NetworkStarter(); ok {
		self.NetworkStarter = starterId.String()
	}
	if keySha256, known := running.CurrentRecoveryKey(); known {
		self.RecoveryKeyHash = urRecoveryKeyNone
		if len(keySha256) != 0 {
			self.RecoveryKeyHash = hex.EncodeToString(keySha256)
		}
	}
	switch mode, open := running.NetworkStartStore(); {
	case open && mode == sidecar.StorageModeHosted:
		self.NetworkStartStore = urNetworkStoreHosted
	case open && mode == sidecar.StorageModeIsland:
		self.NetworkStartStore = urNetworkStoreOwn
	}
}
