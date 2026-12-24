//go:build !js && !ios_extension

// The native backend's half of a deleted account's erase (identity_erase.go) outside net/: the directories other parts
// of the instance keep for one network, each under the network's own id.

package sidecar

import "strings"

// <state>/store/ holds the store this device keeps, at <network_id>/, and a second one while a migration runs, at
// <network_id>-<g8>/ (StorageStoreDirectoryName). ur daemon keeps a network's client certificates at
// <state>/tls/<network_id>/ and its bridge's posture at <state>/bridge/<network_id>/ (cli's daemon_desktop_tls.go and
// bridge_wire.go), and what its Go apps' builds keep, their compiled packages, at <state>/goapps/<network_id>/
// (goappbuilder's desktop.go).
var networkEraseTreeNames = []string{storeTreeName, "tls", "bridge", "goapps"}

// Removes every directory of networkId under those trees, and nothing of another network's. A tree that is not there
// holds nothing.
func (self *osStoreBackend) eraseNetworkDirectories(networkId Id) error {
	if networkId == (Id{}) {
		return ErrSidecarStoreName
	}
	name := networkId.String()
	for _, treeName := range networkEraseTreeNames {
		var matches func(entry string) bool
		if treeName == storeTreeName {
			matches = func(entry string) bool { return strings.HasPrefix(entry, name+"-") }
		}
		if err := self.removeUnderTreeWithSync(treeName, matches, name, syncLogoutDirectory); err != nil {
			return err
		}
	}
	return nil
}
