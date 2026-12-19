//go:build !ios_extension && !sidecar_http

// A share host needs current serving evidence before it can be advertised.
package sidecar

import (
	"crypto/sha256"
	"testing"
)

// A share created on a local store retains its exact link. A hosted
// migration does not silently assign a different member hash to it.
func TestProgramShareHostNeedsCurrentEvidence(t *testing.T) {
	member := NewId()
	digest := sha256.Sum256([]byte("synthetic local program store"))
	island := StorageStoreRef{Mode: StorageModeIsland, GenesisSha256: digest[:]}
	network := StorageStoreRef{Mode: StorageModeNetwork, GenesisSha256: digest[:]}
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	historical, err := ProgramCommunityShareHost(member, island, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := ProgramCommunityShareHost(member, hosted, nil)
	if err != nil {
		t.Fatal(err)
	}
	if programShareHostProved(island, member, historical) || programShareHostProved(network, member, current) ||
		programShareHostProved(hosted, member, historical) || programShareHostProved(hosted, NewId(), current) {
		t.Fatal("accepted a missing binding")
	}
	if !programShareHostProved(hosted, member, current) || !programShareHostProved(hosted, member, current+".design") {
		t.Fatal("lost the verified member's current host")
	}
}
