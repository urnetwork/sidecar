//go:build !ios_extension && !js

// The storage in a state that no Sidecar has open, for whoever is signed in on the device now (owner decision 1255). A phone
// keeps a state for each person and network, and one whose person signed out of the app alone still has its storage and its
// keys. Another person sees that there is one, its size and since when, and no more: the answer names no network, no person
// and no device.

package sidecar

import (
	"errors"
	"slices"
	"time"
)

// One network's storage in a closed state.
type SidecarStateStorage struct {
	ByteCount int64
	// When one of its files was written last, so about when it was used last.
	ChangedAt time.Time
	// Its keys are here too, so its person finds it again after signing in. False for what a sign-out left without them.
	KeysKept bool
}

// The storage that the state behind args keeps, by sidecar.json and the names and sizes of the files alone: no key is read
// and nothing is written, so whoever has the state open isn't disturbed. None for a state that isn't there.
func SidecarStateStorages(args *SidecarInstanceArgs) ([]SidecarStateStorage, error) {
	if args == nil || args.Backend == nil || args.Settings == nil || args.Settings.KeychainSettings == nil {
		return nil, errInvalidSettings
	}
	backend, ok := args.Backend.(sidecarEraseBackend)
	if !ok {
		return nil, ErrSidecarStorageElsewhere
	}
	encoded, err := readBackendFile(args.Backend, stateJsonPath, args.Settings.KeychainSettings.StateJsonMaxByteCount)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	document, err := decodeStateDocument(encoded)
	if err != nil {
		return nil, err
	}
	withKeys := []Id{}
	for _, record := range document.NetworkRecords {
		withKeys = append(withKeys, record.NetworkId)
	}
	for _, retained := range document.RetainedNetworks {
		withKeys = append(withKeys, retained.NetworkId)
	}
	networkIds := slices.Clone(withKeys)
	for _, left := range document.LeftStores {
		networkIds = append(networkIds, left.NetworkId)
	}
	storages := []SidecarStateStorage{}
	for i, networkId := range networkIds {
		left, keysKept := document.leftStoresIndex(networkId), slices.Contains(withKeys, networkId) && !document.erasesNetwork(networkId)
		// what an erase or the person's delete is taking isn't left here
		if slices.Contains(networkIds[:i], networkId) || !keysKept && (left < 0 || !document.LeftStores[left].Kept) {
			continue
		}
		if byteCount := backend.networkStoresByteCount(networkId, nil); 0 < byteCount {
			storages = append(storages, SidecarStateStorage{
				ByteCount: byteCount, ChangedAt: backend.networkStoresChangedAt(networkId), KeysKept: keysKept,
			})
		}
	}
	return storages, nil
}
