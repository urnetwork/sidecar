//go:build js && !sidecar_http && !sidecar_page && !ios_extension

// A browser holds no local store until the page Worker's islands at M13a (§11.13.1's runs row): the system's file calls
// are not there, so nothing opens.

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
