// ur daemon's keychain.recover and keychain.start_over, the core's own methods (daemon_keys_lost.go in the root package).

package main

import "github.com/urnetwork/sidecar"

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, func(target urDaemonTarget) []*sidecar.DaemonMethod {
		network, ok := target.(*urDaemonNetwork)
		if !ok || network.daemon == nil {
			return nil
		}
		return network.daemon.KeysLostMethods()
	})
}
