//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// A cross-log source run cannot open clients before the host supplies a fence and a grant writer.
func TestStorageMigrationScopedMergeRequiresSourceAuthority(t *testing.T) {
	var running *Sidecar
	open := running.ScopedStorageMigrationAccess(StorageMigrationMergeAuthority{})
	holder := evsTestId("migration source holder")
	source := StorageStoreRef{Mode: StorageModeIsland, HolderId: &holder, GenesisSha256: evsTestBytes("source Genesis", 32)}
	destination := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: evsTestBytes("destination Genesis", 32)}
	access, err := open(t.Context(), source, destination, true)
	if access != nil || !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("a missing source fence or grant writer: %v, %v", access, err)
	}
	destination.GenesisSha256 = source.GenesisSha256
	access, err = open(t.Context(), source, destination, false)
	if access != nil || !errors.Is(err, ErrStorageMigrationIncomplete) {
		t.Fatalf("a same-Genesis request on the cross-log route: %v, %v", access, err)
	}
}
