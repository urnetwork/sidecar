//go:build !js && !ios_extension

// The native backend's half of a deleted account's erase (identity_erase.go) outside net/: the directories other parts
// of the instance keep for one network, each under the network's own id.

package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// <state>/store/ holds the store this device keeps, at <network_id>/, and a second one while a migration runs, at
// <network_id>-<g8>/ (StorageStoreDirectoryName). ur daemon keeps a network's client certificates at
// <state>/tls/<network_id>/ and its bridge's posture at <state>/bridge/<network_id>/ (cli's daemon_desktop_tls.go and
// bridge_wire.go).
var networkEraseTreeNames = []string{storeTreeName, "tls", "bridge"}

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

// Whether networkId has a directory under one of those trees.
func (self *osStoreBackend) keepsNetworkDirectory(networkId Id) (bool, error) {
	if networkId == (Id{}) {
		return false, ErrSidecarStoreName
	}
	name := networkId.String()
	for _, treeName := range networkEraseTreeNames {
		entries, err := os.ReadDir(filepath.Join(self.directory, treeName))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, storeFault(err)
		}
		if slices.ContainsFunc(entries, func(entry fs.DirEntry) bool {
			return entry.Name() == name || treeName == storeTreeName && strings.HasPrefix(entry.Name(), name+"-")
		}) {
			return true, nil
		}
	}
	return false, nil
}
