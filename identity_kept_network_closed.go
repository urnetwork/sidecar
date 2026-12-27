//go:build !ios_extension && !js

// Whether a desktop's instance has anything of a network, asked while nothing has its state open: an app where nobody is
// signed in starts the ur services for a deleted network's erase only where there is something to erase.

package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// Whether sidecar.json of instance names networkId as one this computer is in, or as one whose erase isn't finished. Only
// that file is read: no key, nothing is made or written, and whoever has the state open isn't disturbed. False for an
// instance that never ran.
func SidecarInstanceKeepsNetwork(instance string, networkId Id) (bool, error) {
	directory, err := SidecarStateDirectory(instance)
	if err != nil {
		return false, err
	}
	file, err := os.Open(filepath.Join(directory, stateJsonPath))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, storeFault(err)
	}
	defer file.Close()
	maxByteCount := int64(DefaultSidecarSettings().KeychainSettings.StateJsonMaxByteCount)
	encoded, err := io.ReadAll(io.LimitReader(file, maxByteCount+1))
	if err != nil {
		return false, storeFault(err)
	}
	if maxByteCount < int64(len(encoded)) {
		return false, ErrSidecarStoreFailed
	}
	document, err := decodeStateDocument(encoded)
	if err != nil {
		return false, err
	}
	return document.recordsNetwork(networkId) || document.erasesNetwork(networkId), nil
}
