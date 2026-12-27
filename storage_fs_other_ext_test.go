//go:build js && !sidecar_http && !ios_extension

// The system's file calls are not there in a browser, so nothing opens on them: ur.io's page Worker brings a StorageFs
// of its own for its island (§11.13.1's runs row; D-SDK-36).

package sidecar_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestStorageBackendOpensNoStoreOnJs(t *testing.T) {
	storageFs, err := sidecar.NewStorageOsFs("/state/store")
	if !errors.Is(err, sidecar.ErrStorageUnsupported) || storageFs != nil {
		t.Fatalf("a store on js: %v, %v", storageFs, err)
	}
}
