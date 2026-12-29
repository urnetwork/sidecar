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
	"time"
)

// <state>/store/ holds the store this device keeps, at <network_id>/, and a second one while a migration runs, at
// <network_id>-<g8>/ (StorageStoreDirectoryName). ur daemon keeps a network's client certificates at
// <state>/tls/<network_id>/ and its bridge's posture at <state>/bridge/<network_id>/, and for a store of a device's own at
// <network_id>-<mode>-<genesis>/ (cli's daemon_desktop_tls.go and bridge_wire.go), and what its Go apps' builds keep, their compiled packages, at <state>/goapps/<network_id>/
// (goappbuilder's desktop.go). A phone keeps the files it shares by link at <state>/shared/<network_id>/
// (socket_share_app.go).
var networkEraseTreeNames = []string{storeTreeName, "tls", bridgePostureTreeName, "goapps", sharedFilesTreeName}

const bridgePostureTreeName = "bridge"

// Whether entry is a network's directory under the tree, whose own is called name: the stores and the bridge's postures of
// one network are several.
func isNetworkDirectory(treeName string, entry string, name string) bool {
	return entry == name || (treeName == storeTreeName || treeName == bridgePostureTreeName) && strings.HasPrefix(entry, name+"-")
}

// Removes every directory of networkId under those trees but its stores where keepStores says so, and nothing of another
// network's. A tree that is not there holds nothing.
func (self *osStoreBackend) eraseNetworkDirectories(networkId Id, keepStores bool) error {
	return self.removeNetworkDirectories(networkId, slices.DeleteFunc(slices.Clone(networkEraseTreeNames), func(treeName string) bool {
		return keepStores && treeName == storeTreeName
	}))
}

// Removes the stores of networkId alone, once a person deletes ones that a sign-out left (identity_left_storage.go).
// Those at inUse's places are a device's here.
func (self *osStoreBackend) eraseNetworkStores(networkId Id, inUse []Id) error {
	if len(inUse) == 0 {
		return self.removeNetworkDirectories(networkId, []string{storeTreeName})
	}
	names, err := self.networkStoreNames(networkId, inUse)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := self.removeUnderTreeWithSync(storeTreeName, nil, name, syncLogoutDirectory); err != nil {
			return err
		}
	}
	return nil
}

// The directories of networkId's stores but those at inUse's places.
func (self *osStoreBackend) networkStoreNames(networkId Id, inUse []Id) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(self.directory, storeTreeName))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, storeFault(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return networkStoreNamesOf(names, networkId, inUse), nil
}

// Removes a network's directory under each named tree, and from the store and bridge trees each of its own.
func (self *osStoreBackend) removeNetworkDirectories(networkId Id, treeNames []string) error {
	if networkId == (Id{}) {
		return ErrSidecarStoreName
	}
	name := networkId.String()
	for _, treeName := range treeNames {
		var matches func(entry string) bool
		if treeName == storeTreeName || treeName == bridgePostureTreeName {
			matches = func(entry string) bool { return isNetworkDirectory(treeName, entry, name) }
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
			return isNetworkDirectory(treeName, entry.Name(), name)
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

// See sidecarEraseBackend: false only where the directory isn't there, or reads whole and holds none.
func (self *osStoreBackend) hasNetworkStoreAt(networkId Id, placeId Id) (bool, error) {
	has := false
	err := filepath.WalkDir(filepath.Join(self.directory, storeTreeName, storePlaceName(networkId, placeId)), func(_ string, file fs.DirEntry, err error) error {
		if err == nil && !file.IsDir() {
			var info fs.FileInfo
			if info, err = file.Info(); err == nil && 0 < info.Size() {
				has = true
				return fs.SkipAll
			}
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	})
	if err != nil {
		return false, storeFault(err)
	}
	return has, nil
}

// The sizes of the files of networkId's stores but those at inUse's places, by their names alone. A link counts as itself
// and isn't followed.
func (self *osStoreBackend) networkStoresByteCount(networkId Id, inUse []Id) int64 {
	names, _ := self.networkStoreNames(networkId, inUse)
	byteCount := int64(0)
	for _, name := range names {
		storeByteCount, _ := self.storeUse(name)
		byteCount += storeByteCount
	}
	return byteCount
}

// See sidecarEraseBackend.
func (self *osStoreBackend) networkStoresChangedAt(networkId Id) time.Time {
	names, _ := self.networkStoreNames(networkId, nil)
	changedAt := time.Time{}
	for _, name := range names {
		if _, storeChangedAt := self.storeUse(name); changedAt.Before(storeChangedAt) {
			changedAt = storeChangedAt
		}
	}
	return changedAt
}

// See networkStoresByteCount.
func (self *osStoreBackend) networkStoreByteCountAt(networkId Id, placeId Id) int64 {
	byteCount, _ := self.storeUse(storePlaceName(networkId, placeId))
	return byteCount
}

// What the files of the store in the directory name take, and when one was written last.
func (self *osStoreBackend) storeUse(name string) (byteCount int64, changedAt time.Time) {
	filepath.WalkDir(filepath.Join(self.directory, storeTreeName, name), func(_ string, file fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if info, err := file.Info(); err == nil && !file.IsDir() {
			byteCount += info.Size()
			if changedAt.Before(info.ModTime()) {
				changedAt = info.ModTime()
			}
		}
		return nil
	})
	return byteCount, changedAt
}
