//go:build !js && !ios_extension

// The native backend's half of a network's erase (identity_erase.go) outside net/: the directories other parts of the
// instance keep for one network, each under the network's own id.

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
// bridge_wire.go), and what its Go apps' builds keep, their compiled packages, at <state>/goapps/<network_id>/
// (goappbuilder's desktop.go).
var networkEraseTreeNames = []string{storeTreeName, "tls", "bridge", "goapps"}

// Removes every directory of networkId under those trees but its stores where keepStores says so, and nothing of another
// network's. A tree that is not there holds nothing.
func (self *osStoreBackend) eraseNetworkDirectories(networkId Id, keepStores bool) error {
	return self.removeNetworkDirectories(networkId, slices.DeleteFunc(slices.Clone(networkEraseTreeNames), func(treeName string) bool {
		return keepStores && treeName == storeTreeName
	}))
}

// Removes the stores of networkId alone, once a person deletes ones that a sign-out left (identity_left_storage.go).
func (self *osStoreBackend) eraseNetworkStores(networkId Id) error {
	return self.removeNetworkDirectories(networkId, []string{storeTreeName})
}

func (self *osStoreBackend) removeNetworkDirectories(networkId Id, treeNames []string) error {
	if networkId == (Id{}) {
		return ErrSidecarStoreName
	}
	name := networkId.String()
	for _, treeName := range treeNames {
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

// Removes the one store of networkId at placeId's place, and no other.
func (self *osStoreBackend) eraseNetworkStoreAt(networkId Id, placeId Id) error {
	if networkId == (Id{}) {
		return ErrSidecarStoreName
	}
	return self.removeUnderTreeWithSync(storeTreeName, nil, storePlaceName(networkId, placeId), syncLogoutDirectory)
}

// The sizes of networkId's stores' files, by their names alone. A link counts as itself and isn't followed.
func (self *osStoreBackend) networkStoresByteCount(networkId Id) int64 {
	name := networkId.String()
	entries, err := os.ReadDir(filepath.Join(self.directory, storeTreeName))
	if err != nil {
		return 0
	}
	byteCount := int64(0)
	for _, entry := range entries {
		if entry.Name() == name || strings.HasPrefix(entry.Name(), name+"-") {
			byteCount += self.storeByteCount(entry.Name())
		}
	}
	return byteCount
}

// See networkStoresByteCount.
func (self *osStoreBackend) networkStoreByteCountAt(networkId Id, placeId Id) int64 {
	return self.storeByteCount(storePlaceName(networkId, placeId))
}

func (self *osStoreBackend) storeByteCount(name string) int64 {
	byteCount := int64(0)
	filepath.WalkDir(filepath.Join(self.directory, storeTreeName, name), func(_ string, file fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, err := file.Info(); err == nil && !file.IsDir() {
			byteCount += info.Size()
		}
		return nil
	})
	return byteCount
}
