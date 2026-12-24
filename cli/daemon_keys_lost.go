// ur daemon's keychain.recover, keychain.start_over with its admission, and keychain.start_over.take_back, the core's own
// methods (daemon_keys_lost.go in the root package).

package main

import (
	"fmt"

	"github.com/urnetwork/sidecar"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		network, ok := target.(*urDaemonNetwork)
		if !ok || network.daemon == nil {
			return nil
		}
		return network.daemon.KeysLostMethods(network.reopen)
	})
}

// The networks a daemon hosts from its start: those it is enrolled in, and those that started over and wait for their new
// device, which only a Sidecar of their own can enroll, or take back.
func urHostedNetworkIds(instance *sidecar.SidecarInstance) []sidecar.Id {
	var networkIds []sidecar.Id
	for _, record := range instance.Networks() {
		networkIds = append(networkIds, record.NetworkId)
	}
	for _, pending := range instance.PendingStartOverNetworks() {
		networkIds = append(networkIds, pending.NetworkId)
	}
	return networkIds
}

// Hosts another Sidecar for a network whose own closed, as the daemon's start does.
func (self *urDaemonNetwork) reopen(networkId sidecar.Id) (*sidecar.Sidecar, error) {
	self.enrollLock.Lock()
	defer self.enrollLock.Unlock()
	if self.start == nil {
		return nil, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	if removed := self.daemon.RemoveSidecar(networkId); removed != nil && self.stop != nil {
		self.stop(removed)
		if self.bridges != nil {
			// the device that closed serves nothing on
			self.bridges.endStale(networkId)
		}
	}
	running, err := self.start(&networkId)
	if err != nil {
		return nil, err
	}
	if err := self.addSidecar(networkId, running); err != nil {
		if self.stop != nil {
			self.stop(running)
		}
		return nil, err
	}
	return running, nil
}
